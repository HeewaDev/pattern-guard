//! Walks a request (path, query, headers, cookies, body) and scores every value.
//!
//! [`Inspector`] is the folder's face, with the public types and entry points. A request
//! goes through the files beside it: `request.rs` walks its parts, `body/` reads a body by
//! its shape, `value.rs` cuts a value into windows and `score/` scores one window (the
//! decodings tried, the indicators and analysers run on them). `inert/` clears the
//! look-alikes, `session.rs` finds session fixation, and `limits.rs` and `scan.rs` hold
//! one request's budget and state.

use std::cell::RefCell;
use std::collections::hash_map::RandomState;

use regex::{Regex, RegexSet, RegexSetBuilder};

use crate::crlf::Crlf;
use crate::exclusion::Exclusion;
use crate::indicators::AttackClass::{self, *};
use crate::indicators::indicators;
use crate::ldap::Ldap;
use crate::lexicon::Lexicons;
use crate::scanner::Scanners;
use crate::shell::Shell;
use crate::sql::Sql;
use crate::ssrf::Ssrf;
use scan::Scan;

mod body;
mod inert;
mod limits;
mod request;
mod scan;
mod score;
mod session;
#[cfg(test)]
mod tests;
mod text;
mod value;

pub use limits::{InspectLimits, SAMPLE_BYTES};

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
}
