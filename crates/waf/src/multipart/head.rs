//! A part's header block: where it ends, its header names, the parameters of its values
//! (`name`, `filename`, `charset`), and the charsets a part may declare.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

use super::MAX_HEADER_BYTES;

/// Charsets a part may declare. Anything else (UTF-7, UTF-16, Shift-JIS, ...) is how
/// payloads are hidden from WAFs that read the bytes as UTF-8.
pub(super) const ALLOWED_CHARSETS: &[&str] = &[
    "utf-8",
    "utf8",
    "us-ascii",
    "ascii",
    "iso-8859-1",
    "iso-8859-15",
    "latin1",
    "windows-1252",
];

/// Splits a part at the first empty line into its header block and its content. The
/// header block is cut at `MAX_HEADER_BYTES` (`true` when it was); the content is found
/// whatever the header block's length.
pub(super) fn split_head(raw: &[u8]) -> (&[u8], &[u8], bool) {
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

pub(super) fn is_token_byte(b: u8) -> bool {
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
