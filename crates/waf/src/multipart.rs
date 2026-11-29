//! `multipart/form-data` parsing (RFC 7578): splits a body into parts with their field
//! names, file names and content types, and reports structural evasions (OWASP CRS 922).

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

/// One part of a multipart body.
pub(crate) struct Part<'a> {
    pub name: String,
    pub filename: Option<String>,
    /// `filename` when `filename*` was preferred and differs: a server may store either.
    pub alt_filename: Option<String>,
    pub content_type: Option<String>,
    pub body: &'a [u8],
}

impl Part<'_> {
    /// A file upload. A part whose file name is empty is a field: Go's `mime/multipart`
    /// and ASP.NET Core give it to the application as an ordinary value (PHP and busboy
    /// treat it as a file), so it is inspected as one. When `filename*` and `filename`
    /// disagree on whether there is a name, the stricter reading wins.
    pub fn is_file(&self) -> bool {
        self.filename.as_deref().is_some_and(|f| !f.is_empty())
            && self.alt_filename.as_deref().is_none_or(|f| !f.is_empty())
    }
}

/// Fields (parts that are not files) parsed at most; more are not parsed, and the body
/// is reported as `truncated`.
pub(crate) const MAX_FIELDS: usize = 256;
/// Parts parsed at most, files included (Go's default limit is 1 000, ASP.NET Core's
/// 1 024): an upload of a few hundred photos is parsed whole.
pub(crate) const MAX_PARTS: usize = 1024;
/// A part's header block is read up to this many bytes; a longer one is reported as
/// `headers_cut`. Field and file names come from it, so they are bounded too.
pub(crate) const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Bytes of a `_charset_` field read.
const MAX_CHARSET_FIELD: usize = 64;

/// The parts of a multipart body, parsed one at a time (nothing is kept from a part once
/// the caller has moved on), and the evasion indicators found in their headers.
pub(crate) struct Parts<'a> {
    body: &'a [u8],
    delim_len: usize,
    delims: AhoCorasick,
    /// Where the next part's raw bytes start (after its delimiter line).
    next: Option<usize>,
    parsed: usize,
    fields: usize,
    pub anomalies: Vec<(&'static str, f64)>,
    /// More than `MAX_PARTS` parts or `MAX_FIELDS` fields: the rest were not parsed.
    pub truncated: bool,
    /// A part's header block was longer than `MAX_HEADER_BYTES`: only its start was read.
    pub headers_cut: bool,
    /// The first delimiter line ended in CRLF: the body's lines do.
    crlf: bool,
}

/// Charsets a part may declare. Anything else (UTF-7, UTF-16, Shift-JIS, ...) is how
/// payloads are hidden from WAFs that read the bytes as UTF-8.
const ALLOWED_CHARSETS: &[&str] = &[
    "utf-8",
    "utf8",
    "us-ascii",
    "ascii",
    "iso-8859-1",
    "iso-8859-15",
    "latin1",
    "windows-1252",
];

/// The `boundary` parameter of a `multipart/*` Content-Type.
pub(crate) fn boundary(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let v = v.trim().trim_matches('"');
        (!v.is_empty() && v.len() <= 200).then(|| v.to_string())
    })
}

/// The body's parts, or `None` when it has no delimiter at all (not multipart).
pub(crate) fn parse<'a>(body: &'a [u8], boundary: &str) -> Option<Parts<'a>> {
    let delim = format!("--{boundary}");
    // the body can be megabytes (file uploads): find the delimiter with a substring
    // searcher, not byte by byte
    let delims = AhoCorasick::new([delim.as_bytes()]).ok()?;
    let mut parts = Parts {
        body,
        delim_len: delim.len(),
        delims,
        next: None,
        parsed: 0,
        fields: 0,
        anomalies: Vec::new(),
        truncated: false,
        headers_cut: false,
        crlf: false,
    };
    parts.next = match parts.find_delim(0)? {
        (_, Delim::Part(start)) => {
            parts.crlf = start >= 2 && &body[start - 2..start] == b"\r\n";
            Some(start)
        }
        (at, Delim::Close) => parts.after_close(at),
    };
    Some(parts)
}

/// A delimiter line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delim {
    /// `--boundary`, transport padding and a line break: a part starts at this offset.
    Part(usize),
    /// `--boundary--`, or `--boundary` at the very end of the body.
    Close,
}

impl Parts<'_> {
    /// The first delimiter line at or after `from` (its offset and kind), per RFC 2046:
    /// `--boundary` at the start of the body or of a line, followed by `--` (the closing
    /// delimiter) or by transport padding (spaces, tabs) and a line break. `--boundary`
    /// in the middle of a line, or followed by anything else (`--boundaryx`), is content:
    /// Go, Werkzeug and busboy read it so, and PHP starts no part there either. (It used
    /// to end the part, so `x--boundary--` in a value hid the parts after it, and
    /// `\r\n--boundaryx\r\nx: <payload>` in a value read as a header block.)
    fn find_delim(&self, mut from: usize) -> Option<(usize, Delim)> {
        let b = self.body;
        loop {
            let at = self.delims.find(&b[from..])?.start() + from;
            from = at + 1;
            if at > 0 && b[at - 1] != b'\n' {
                continue;
            }
            let after = &b[at + self.delim_len..];
            if after.starts_with(b"--") || after.is_empty() {
                return Some((at, Delim::Close));
            }
            let pad = after
                .iter()
                .take_while(|&&c| c == b' ' || c == b'\t')
                .count();
            let start = at + self.delim_len + pad;
            match &after[pad..] {
                [] => return Some((at, Delim::Close)),
                [b'\r', b'\n', ..] => return Some((at, Delim::Part(start + 2))),
                [b'\n', ..] => return Some((at, Delim::Part(start + 1))),
                _ => {}
            }
        }
    }

    /// Where a part after the closing delimiter at `at` starts, if one does. RFC 2046
    /// calls what follows the closing delimiter an epilogue, and Go, Werkzeug and busboy
    /// ignore it, but PHP only looks for the next `--boundary` line and parses the parts
    /// after it: they are inspected too, and flagged as an anomaly.
    fn after_close(&mut self, at: usize) -> Option<usize> {
        let mut from = (at + self.delim_len + 2).min(self.body.len());
        loop {
            let (at, delim) = self.find_delim(from)?;
            self.check_line_ending(at);
            match delim {
                Delim::Part(start) => {
                    self.anomaly("multipart_part_after_close", 5.0);
                    return Some(start);
                }
                Delim::Close => from = (at + self.delim_len + 2).min(self.body.len()),
            }
        }
    }

    /// Records a delimiter line at `at` that a bare LF precedes in a body whose lines end in
    /// CRLF. Parsers disagree on it: PHP and this parser start a part there, Go's
    /// `mime/multipart` reads it as content. Either way one of them sees a part, or a
    /// header block, that the other reads as a value or as file content, which is how a
    /// payload is hidden; no client mixes line endings, and the boundary is random, so it
    /// is an evasion (7).
    fn check_line_ending(&mut self, at: usize) {
        if self.crlf && at > 0 && !(at >= 2 && self.body[at - 2] == b'\r') {
            self.anomaly("multipart_bare_lf_delimiter", 7.0);
        }
    }

    fn anomaly(&mut self, name: &'static str, w: f64) {
        if !self.anomalies.iter().any(|(n, _)| *n == name) {
            self.anomalies.push((name, w));
        }
    }
}

impl<'a> Iterator for Parts<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        let start = self.next.take()?;
        if self.parsed >= MAX_PARTS {
            // parts past the cap would go to the application uninspected
            self.truncated = true;
            return None;
        }
        let end = self.find_delim(start);
        if let Some((at, _)) = end {
            self.check_line_ending(at);
        }
        let raw = &self.body[start..end.map_or(self.body.len(), |(at, _)| at)];
        // strip the line break that belongs to the next delimiter
        let raw = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        let (head, content, cut) = split_head(raw);
        if cut {
            self.headers_cut = true;
            self.anomaly("multipart_header_too_large", 5.0);
        }
        let mut part = Part {
            name: String::new(),
            filename: None,
            alt_filename: None,
            content_type: None,
            body: content,
        };
        let mut dispositions = 0;
        for line in head.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                // a header line without a colon: malformed, but also what a part
                // without headers looks like
                self.anomaly("multipart_header_malformed", 4.0);
                continue;
            };
            let (hname, hval) = (&line[..colon], &line[colon + 1..]);
            // header names are RFC 7230 tokens: no controls, spaces or separators
            if hname.is_empty() || !hname.iter().all(|&b| is_token_byte(b)) {
                self.anomaly("multipart_header_invalid", 7.0);
            }
            let hname = String::from_utf8_lossy(hname).trim().to_ascii_lowercase();
            let hval = String::from_utf8_lossy(hval);
            let hval = hval.trim();
            match hname.as_str() {
                "content-disposition" => {
                    dispositions += 1;
                    let (ps, confusing) = params(hval);
                    if confusing {
                        self.anomaly("multipart_parameter_evasion", 7.0);
                    }
                    if let Some(n) = param(&ps, "name") {
                        part.name = n;
                    }
                    let star = param(&ps, "filename*");
                    let plain = param(&ps, "filename");
                    if let (Some(s), Some(p)) = (&star, &plain) {
                        if s != p {
                            part.alt_filename = Some(p.clone());
                        }
                    }
                    if let Some(f) = star.or(plain) {
                        part.filename = Some(f);
                    }
                }
                "content-type" => {
                    if let Some(cs) = param(&params(hval).0, "charset") {
                        let cs = cs.to_ascii_lowercase();
                        if !ALLOWED_CHARSETS.contains(&cs.as_str()) {
                            self.anomaly("multipart_part_charset", 7.0);
                        }
                    }
                    part.content_type = Some(hval.to_ascii_lowercase());
                }
                // deprecated by RFC 7578; some old HTTP client libraries still send it
                "content-transfer-encoding" => self.anomaly("multipart_transfer_encoding", 4.0),
                _ => {}
            }
        }
        if dispositions > 1 {
            self.anomaly("multipart_duplicate_disposition", 5.0);
        }
        // `_charset_` sets the charset of every other field
        if part.name.eq_ignore_ascii_case("_charset_") {
            let label = content.get(..MAX_CHARSET_FIELD + 1).unwrap_or(content);
            let cs = String::from_utf8_lossy(label).trim().to_ascii_lowercase();
            if !ALLOWED_CHARSETS.contains(&cs.as_str()) {
                self.anomaly("multipart_charset_field", 7.0);
            }
        }
        if !part.is_file() {
            if self.fields >= MAX_FIELDS {
                self.truncated = true;
                return None;
            }
            self.fields += 1;
        }
        self.parsed += 1;
        self.next = match end {
            Some((_, Delim::Part(next))) => Some(next),
            Some((at, Delim::Close)) => self.after_close(at),
            None => None,
        };
        Some(part)
    }
}

/// Splits a part at the first empty line into its header block and its content. The
/// header block is cut at `MAX_HEADER_BYTES` (`true` when it was); the content is found
/// whatever the header block's length.
fn split_head(raw: &[u8]) -> (&[u8], &[u8], bool) {
    // no headers at all: the part starts with the empty line
    if let Some(content) = raw
        .strip_prefix(b"\r\n")
        .or_else(|| raw.strip_prefix(b"\n"))
    {
        return (&[], content, false);
    }
    static BLANK: OnceLock<AhoCorasick> = OnceLock::new();
    let blank = BLANK.get_or_init(|| {
        AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostFirst)
            .build(["\n\r\n", "\n\n"])
            .expect("blank-line patterns compile")
    });
    let (head, content) = match blank.find(raw) {
        // the header block ends before the line break of its last line
        Some(m) => (&raw[..m.start()], &raw[m.end()..]),
        None => (raw, &raw[raw.len()..]),
    };
    if head.len() > MAX_HEADER_BYTES {
        (&head[..MAX_HEADER_BYTES], content, true)
    } else {
        (head, content, false)
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Parameters of a header value (`form-data; name="a"; filename="b"`), honouring
/// quotes and backslash escapes. The flag says whether a value contains characters
/// parsers disagree on (`;` `=` `"` `\` inside quotes): a classic way to make the WAF
/// and the application see different field or file names.
pub(crate) fn params(v: &str) -> (Vec<(String, String)>, bool) {
    // Byte by byte: every delimiter is ASCII, so each index the scan stops at is a
    // character boundary of `v`, and nothing is copied but the keys and values.
    let b = v.as_bytes();
    let mut out = Vec::new();
    let mut confusing = false;
    // skip the disposition type
    let mut i = b.iter().position(|&c| c == b';').map_or(b.len(), |p| p + 1);
    while i < b.len() {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b';') {
            i += 1;
        }
        let ks = i;
        while i < b.len() && b[i] != b'=' && b[i] != b';' {
            i += 1;
        }
        let key = v[ks..i].trim().to_ascii_lowercase();
        if i >= b.len() || b[i] == b';' {
            continue;
        }
        i += 1; // '='
        while i < b.len() && b[i] == b' ' {
            i += 1;
        }
        let mut val = String::new();
        if b.get(i) == Some(&b'"') {
            i += 1;
            // characters since the last `&` while they could still name an entity
            // (`&auml`, `&#228`), tracked as we go: rescanning `val` at every `;` was
            // quadratic in the value length
            let mut entity: Option<usize> = None;
            // start of the text not yet copied into `val` (escapes are dropped)
            let mut run = i;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' && i + 1 < b.len() {
                    confusing = true;
                    val.push_str(&v[run..i]);
                    i += 1;
                    run = i;
                }
                // (a `;` ending an HTML entity such as `&auml;` is not a trick)
                let ends_entity = entity.is_some_and(|n| (2..=10).contains(&n));
                if matches!(b[i], b'=' | b'"') || (b[i] == b';' && !ends_entity) {
                    confusing = true;
                }
                entity = match (b[i], entity) {
                    (b'&', _) => Some(0),
                    (c, Some(n)) if c.is_ascii_alphanumeric() || c == b'#' => Some(n + 1),
                    _ => None,
                };
                i += 1;
            }
            val.push_str(&v[run..i]);
            i += 1; // closing quote
        } else {
            let vs = i;
            while i < b.len() && b[i] != b';' {
                if matches!(b[i], b'"' | b'=' | b'\\') {
                    confusing = true;
                }
                i += 1;
            }
            val = v[vs..i].trim().to_string();
        }
        if key.ends_with('*') {
            // RFC 5987: charset'lang'percent-encoded
            let enc = val.rsplit('\'').next().unwrap_or(&val).to_string();
            val = crate::decode::percent_decode(&enc, false);
        }
        out.push((key, val));
    }
    (out, confusing)
}

pub(crate) fn param(ps: &[(String, String)], key: &str) -> Option<String> {
    ps.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

/// The file name a server is likely to store: lowercase, backslash escapes and
/// spaces around dots removed (`photo. php`, `1.j\s\p`), trailing dots, spaces and
/// slashes dropped (`shell.php/`, `shell.php.`), directory part removed.
pub(crate) fn normalize_filename(name: &str) -> String {
    let lower = name.to_ascii_lowercase().replace('\\', "");
    let mut out = String::with_capacity(lower.len());
    for (k, part) in lower.split('.').enumerate() {
        if k > 0 {
            out.push('.');
        }
        out.push_str(part.trim());
    }
    let out = out.trim_end_matches(['.', ' ', '/']);
    out.rsplit('/').next().unwrap_or(out).to_string()
}

/// Upload indicators for a file name.
pub(crate) fn filename_indicators(name: &str) -> Vec<(&'static str, f64)> {
    let mut out = Vec::new();
    let lower = name.to_ascii_lowercase();
    if lower.contains('\0') || lower.contains("%00") {
        out.push(("upload_null_byte", 8.0));
    }
    if lower.contains("../") || lower.contains("..\\") {
        out.push(("upload_path_traversal", 7.0));
    }
    if lower.starts_with('/') || lower.get(1..3) == Some(":\\") {
        out.push(("upload_absolute_path", 5.0));
    }
    let base = normalize_filename(&lower);
    let base = base.as_str();
    // PHP session files (sess_<id>) written to the session directory = code execution
    if base.starts_with("sess_") && base.len() >= 15 {
        out.push(("upload_php_session_file", 7.0));
    }
    if matches!(base, ".htaccess" | ".user.ini" | "web.config" | ".htpasswd") {
        out.push(("upload_server_config", 8.0));
    }
    let exts: Vec<&str> = base.split('.').skip(1).collect();
    let server_exec = |e: &str| {
        // php, php3 … php8 (not `phpinfo`, a name)
        e.strip_prefix("php")
            .is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit()))
            || matches!(
                e,
                "phtml"
                    | "phar"
                    | "pht"
                    | "phps"
                    | "asp"
                    | "aspx"
                    | "ascx"
                    | "ashx"
                    | "asmx"
                    | "asa"
                    | "cer"
                    | "jsp"
                    | "jspx"
                    | "jsw"
                    | "jsv"
                    | "jspf"
                    | "cgi"
                    | "shtml"
                    | "stm"
                    | "shtm"
            )
    };
    if let Some(last) = exts.last() {
        if server_exec(last) {
            out.push(("upload_server_script", 7.0));
        } else if matches!(
            *last,
            "py" | "pl" | "sh" | "rb" | "exe" | "dll" | "bat" | "ps1"
        ) {
            out.push(("upload_executable", 4.0));
        }
    }
    // shell.php.jpg: some servers execute by the first known extension
    if exts.len() >= 2 && exts[..exts.len() - 1].iter().any(|e| server_exec(e)) {
        out.push(("upload_double_extension", 6.0));
    }
    out
}

/// Whether file content is binary (images, archives): those are not text-inspected.
/// Text with a stray NUL or control byte is still text (one NUL at the start of a file
/// used to switch its inspection off); binary formats have many of them, or are not
/// UTF-8 at all.
pub(crate) fn is_binary(content: &[u8]) -> bool {
    let sample = &content[..content.len().min(4096)];
    // (a character cut at the end of the sample is still text)
    let utf8 = std::str::from_utf8(sample).map_or_else(|e| e.error_len().is_none(), |_| true);
    if utf8 {
        let controls = sample
            .iter()
            .filter(|&&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c)) || b == 0x7f)
            .count();
        return controls * 10 > sample.len();
    }
    let printable = sample
        .iter()
        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    printable * 10 < sample.len() * 7
}

/// Server-side code hidden in an uploaded file, e.g. PHP in an image (polyglot).
pub(crate) fn embedded_code(content: &[u8]) -> Option<&'static str> {
    let markers: [(&[u8], &str); 4] = [
        (b"<?php", "upload_embedded_php"),
        (b"<?=", "upload_embedded_php"),
        (b"<%@", "upload_embedded_server_code"),
        (b"<%=", "upload_embedded_server_code"),
    ];
    // the whole file, which can be megabytes: one case-insensitive pass, no copy
    static MARKERS: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = MARKERS.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(markers.iter().map(|(m, _)| m))
            .expect("upload markers compile")
    });
    ac.find(content).map(|m| markers[m.pattern().as_usize()].1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every part and the anomalies of `body`.
    fn parse_all<'a>(body: &'a [u8], boundary: &str) -> (Vec<Part<'a>>, Vec<&'static str>) {
        let mut m = parse(body, boundary).unwrap();
        let parts: Vec<Part> = m.by_ref().collect();
        (parts, m.anomalies.iter().map(|(n, _)| *n).collect())
    }

    #[test]
    fn entities_in_quoted_parameters_and_long_values() {
        let (_, confusing) = params("form-data; name=\"f\"; filename=\"caf&eacute;.txt\"");
        assert!(!confusing, "an HTML entity's `;` is not a trick");
        let (_, confusing) = params("form-data; name=\"f\"; filename=\"a;b.txt\"");
        assert!(confusing);
        let (_, confusing) = params("form-data; name=\"f\"; filename=\"&;.txt\"");
        assert!(confusing, "`&;` names no entity");
        // used to rescan the value at every `;`: quadratic (64 KiB took ~100 ms)
        let long = format!("form-data; name=\"f\"; filename=\"{}\"", ";".repeat(65_536));
        let (ps, confusing) = params(&long);
        assert!(confusing && ps.iter().any(|(k, _)| k == "filename"));
    }

    #[test]
    fn parses_fields_files_and_anomalies() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--b\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\x01\r\n--b\r\nContent-Disposition: form-data; name=\"bio\"\r\nContent-Type: text/plain; charset=utf-7\r\n\r\n+ADw-script+AD4-\r\n--b--\r\n";
        let (parts, anomalies) = parse_all(body, "b");
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].name, "user");
        assert_eq!(parts[0].body, b"alice");
        assert_eq!(parts[1].filename.as_deref(), Some("me.png"));
        assert!(is_binary(parts[1].body));
        assert!(anomalies.contains(&"multipart_part_charset"));
        assert_eq!(
            boundary("multipart/form-data; boundary=\"b\"").as_deref(),
            Some("b")
        );
    }

    #[test]
    fn invalid_header_names_and_charset_field() {
        let body = b"--b\r\n\x0eContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--b\nContent-disposition: form-data; name=\"_charset_\"\n\nutf-7\n--b--\n";
        let (_, names) = parse_all(body, "b");
        assert!(names.contains(&"multipart_header_invalid"), "{names:?}");
        assert!(names.contains(&"multipart_charset_field"), "{names:?}");
        // quotes and separators inside parameter values confuse parsers
        let tricky = b"--b\nContent-Disposition: form-data; name=\"f\"; filename=\"te;st.txt\"\n\nx\n--b--\n";
        let (parts, anomalies) = parse_all(tricky, "b");
        assert_eq!(parts[0].filename.as_deref(), Some("te;st.txt"));
        assert!(anomalies.contains(&"multipart_parameter_evasion"));
        // `!` and `~` are valid token characters
        let ok = b"--b\nContent~Disposition: form-data; name=\"f\"\n\nx\n--b--\n";
        assert!(parse_all(ok, "b").1.is_empty());
    }

    /// A part's header block is read up to 8 KiB: names are bounded, and a header block
    /// of megabytes (one huge `name`) costs no more than 8 KiB of parsing.
    #[test]
    fn header_blocks_are_cut_at_8_kib() {
        let mut body = b"--b\r\nContent-Disposition: form-data; name=\"".to_vec();
        body.extend(std::iter::repeat_n(0xFFu8, 1 << 20));
        body.extend_from_slice(b"\"\r\n\r\nafter the headers\r\n--b\r\n");
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"q\"\r\n\r\nnext\r\n--b--\r\n",
        );
        let mut m = parse(&body, "b").unwrap();
        let first = m.next().unwrap();
        // 8 KiB of header, each invalid byte read as U+FFFD (3 bytes)
        assert!(
            first.name.len() <= 3 * MAX_HEADER_BYTES,
            "{}",
            first.name.len()
        );
        assert_eq!(
            first.body, b"after the headers",
            "content found past the cut"
        );
        assert!(m.headers_cut);
        let second = m.next().unwrap();
        assert_eq!((second.name.as_str(), second.body), ("q", &b"next"[..]));
        assert!(m.next().is_none());
        assert!(
            m.anomalies
                .iter()
                .any(|(n, _)| *n == "multipart_header_too_large")
        );
        // an ordinary header block is not cut
        let (parts, anomalies) = parse_all(
            b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n",
            "b",
        );
        assert_eq!(parts[0].body, b"x");
        assert!(anomalies.is_empty());
        // a part without headers starts with the empty line
        let (parts, _) = parse_all(b"--b\r\n\r\nno headers\r\n--b--\r\n", "b");
        assert_eq!(
            (parts[0].name.as_str(), parts[0].body),
            ("", &b"no headers"[..])
        );
        // LF-only headers end at the first empty line, not at a CRLF CRLF in the content
        let (parts, _) = parse_all(
            b"--b\nContent-Disposition: form-data; name=\"a\"\n\nline\r\n\r\nmore\n--b--\n",
            "b",
        );
        assert_eq!(parts[0].body, b"line\r\n\r\nmore");
    }

    /// Files don't count against the 256-field cap: a few hundred photos parse whole.
    #[test]
    fn fields_and_parts_are_capped_separately() {
        let body = |n: usize, file: bool| {
            let mut b = String::new();
            for i in 0..n {
                let f = if file {
                    format!("; filename=\"p{i}.jpg\"")
                } else {
                    String::new()
                };
                b.push_str(&format!(
                    "--b\r\nContent-Disposition: form-data; name=\"f\"{f}\r\n\r\nx\r\n"
                ));
            }
            b.push_str("--b--\r\n");
            b
        };
        let count = |b: &str| {
            let mut m = parse(b.as_bytes(), "b").unwrap();
            let n = m.by_ref().count();
            (n, m.truncated)
        };
        assert_eq!(count(&body(300, true)), (300, false));
        assert_eq!(count(&body(MAX_PARTS, true)), (MAX_PARTS, false));
        assert_eq!(count(&body(MAX_PARTS + 1, true)), (MAX_PARTS, true));
        assert_eq!(count(&body(MAX_FIELDS, false)), (MAX_FIELDS, false));
        assert_eq!(count(&body(MAX_FIELDS + 1, false)), (MAX_FIELDS, true));
    }

    #[test]
    fn empty_file_names_are_fields() {
        let part = |disposition: &str| {
            let body = format!(
                "--b\r\nContent-Disposition: form-data; name=\"q\"{disposition}\r\n\r\nx\r\n--b--\r\n"
            );
            let (parts, _) = parse_all(body.as_bytes(), "b");
            parts[0].is_file()
        };
        assert!(part("; filename=\"a.txt\""));
        assert!(part("; filename*=UTF-8''a.txt"));
        assert!(!part(""));
        assert!(!part("; filename=\"\""));
        // `filename*` and `filename` disagree: the stricter reading (a field) wins
        assert!(!part("; filename*=UTF-8''; filename=\"a.txt\""));
        assert!(!part("; filename*=UTF-8''a.txt; filename=\"\""));
    }

    #[test]
    fn parameters_with_escapes_and_multibyte_text() {
        let (ps, confusing) = params("form-data; name=\"Grüße\"; filename=\"a\\\"b é.txt\"");
        assert!(confusing, "an escaped quote");
        assert_eq!(param(&ps, "name").as_deref(), Some("Grüße"));
        assert_eq!(param(&ps, "filename").as_deref(), Some("a\"b é.txt"));
        let (ps, confusing) = params("form-data; name=plain ; filename=\"\\é\"");
        assert!(confusing);
        assert_eq!(param(&ps, "name").as_deref(), Some("plain"));
        assert_eq!(param(&ps, "filename").as_deref(), Some("é"));
    }

    #[test]
    fn a_stray_nul_does_not_make_text_binary() {
        assert!(!is_binary(b"\0<script>alert(document.cookie)</script>"));
        assert!(!is_binary("Grüße, O'Brien\n".repeat(400).as_bytes()));
        assert!(is_binary(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\0"));
        assert!(is_binary(&[0u8; 64]));
        assert!(is_binary(b"\0\0\x01\0\x01\0\x10\x10\0\0\x01\0\x18\0"));
        // UTF-16 text without a byte-order mark: half its bytes are NUL
        let utf16: Vec<u8> = "plain text"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(is_binary(&utf16));
    }

    #[test]
    fn a_bare_lf_delimiter_in_a_crlf_body_is_an_evasion() {
        // Go reads `\n--b` in a CRLF body as content, PHP as a new part
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b\r\nX-Hide: ' OR 1=1 --\r\n\r\ny\r\n--b--\r\n";
        let (_, anomalies) = parse_all(body, "b");
        assert!(
            anomalies.contains(&"multipart_bare_lf_delimiter"),
            "{anomalies:?}"
        );
        // the same before the closing delimiter
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b--\r\n";
        assert!(
            parse_all(body, "b")
                .1
                .contains(&"multipart_bare_lf_delimiter")
        );
        // a body of LF lines throughout, or of CRLF lines throughout, is fine
        let lf = b"--b\nContent-Disposition: form-data; name=\"a\"\n\nx\n--b\nContent-Disposition: form-data; name=\"c\"\n\ny\n--b--\n";
        let crlf = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n";
        for body in [&lf[..], &crlf[..]] {
            assert!(
                !parse_all(body, "b")
                    .1
                    .contains(&"multipart_bare_lf_delimiter")
            );
        }
    }

    #[test]
    fn delimiters_only_at_the_start_of_a_line() {
        let field = |name: &str, value: &str| {
            format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
        };
        // `--b--` in the middle of a line is content: the part after it is still parsed
        let body = format!("{}{}--b--\r\n", field("a", "x--b--"), field("q", "payload"));
        let (parts, anomalies) = parse_all(body.as_bytes(), "b");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].body, b"x--b--");
        assert_eq!(
            (parts[1].name.as_str(), parts[1].body),
            ("q", &b"payload"[..])
        );
        assert!(anomalies.is_empty(), "{anomalies:?}");
        // `--bx` at the start of a line is not a delimiter: no header block starts there
        let body = format!("{}--b--\r\n", field("q", "hello\r\n--bx\r\nx: payload"));
        let (parts, _) = parse_all(body.as_bytes(), "b");
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].body, b"hello\r\n--bx\r\nx: payload");
        // transport padding after the boundary is allowed (RFC 2046), and LF line ends too
        let body = b"preamble --b\r\n--b \t\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b\nContent-Disposition: form-data; name=\"c\"\n\ny\n--b--\n";
        let (parts, _) = parse_all(body, "b");
        let got: Vec<(&str, &[u8])> = parts.iter().map(|p| (p.name.as_str(), p.body)).collect();
        assert_eq!(got, [("a", &b"x"[..]), ("c", &b"y"[..])]);
        // a part after the closing delimiter: PHP parses it, so it is inspected
        let body = format!(
            "{}--b--\r\n{}--b--\r\n",
            field("a", "x"),
            field("q", "payload")
        );
        let (parts, anomalies) = parse_all(body.as_bytes(), "b");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].body, b"payload");
        assert!(anomalies.contains(&"multipart_part_after_close"));
        // an epilogue without a delimiter line is ignored, and is no anomaly
        let body = format!("{}--b--\r\nthe end --b\r\n", field("a", "x"));
        let (parts, anomalies) = parse_all(body.as_bytes(), "b");
        assert_eq!(parts.len(), 1);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        // a delimiter at the very end, and a body with no delimiter line at all
        let body = format!("{}--b", field("a", "x"));
        let (parts, _) = parse_all(body.as_bytes(), "b");
        assert_eq!(parts[0].body, b"x");
        assert!(parse(b"text with --b in it", "b").is_none());
    }

    #[test]
    fn upload_names() {
        let n =
            |f: &str| -> Vec<&str> { filename_indicators(f).into_iter().map(|(n, _)| n).collect() };
        assert!(n("shell.php").contains(&"upload_server_script"));
        assert!(n("shell.PhTmL").contains(&"upload_server_script"));
        assert!(n("shell.php.jpg").contains(&"upload_double_extension"));
        assert!(n("shell.php%00.jpg").contains(&"upload_null_byte"));
        assert!(n(".htaccess").contains(&"upload_server_config"));
        assert!(n("../../etc/cron.d/x").contains(&"upload_path_traversal"));
        assert!(n("holiday photo.jpg").is_empty());
        assert!(n("report.final.pdf").is_empty());
        assert!(n("photo. php").contains(&"upload_server_script"));
        assert!(n("1.j\\s\\p").contains(&"upload_server_script"));
        assert!(n("something/dangerous.php/").contains(&"upload_server_script"));
        assert!(n("/tmp/sess_d8ew88tqmabdcokhumchy8htqm").contains(&"upload_php_session_file"));
        assert!(n("John's CV.pdf").is_empty());
        assert_eq!(
            embedded_code(b"\xff\xd8\xff GIF89a <?php system($_GET[c]); ?>"),
            Some("upload_embedded_php")
        );
        assert_eq!(embedded_code(b"\xff\xd8\xff\xe0 plain jpeg"), None);
    }
}
