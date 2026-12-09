//! `multipart/form-data` parsing (RFC 7578): splits a body into parts with their field
//! names, file names and content types, and reports structural evasions (OWASP CRS 922).
//!
//! mod.rs holds a part and the state of a body's parts; `parser.rs` finds the delimiter
//! lines and yields the parts, `head.rs` reads a part's header block and the parameters of
//! its values, and `uploads.rs` judges a file's name and content.

use aho_corasick::AhoCorasick;

mod head;
mod parser;
#[cfg(test)]
mod tests;
mod uploads;

pub(crate) use head::{param, params};
pub(crate) use parser::parse;
pub(crate) use uploads::{embedded_code, filename_indicators, is_binary, normalize_filename};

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
