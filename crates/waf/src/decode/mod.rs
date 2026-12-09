//! Server- and browser-like decoding of inspected values.
//!
//! mod.rs holds [`decode`] and the decoding that keeps case; `escapes.rs` undoes URL, `%u`,
//! HTML-entity and JavaScript escapes, `iis.rs` URL escapes as the IIS 4/5 decoder did,
//! `encodings.rs` reads base64 and UTF-7, `lookalikes.rs` folds look-alike characters to
//! HTML and path syntax, and `path.rs` reads a value as a file API reads a path.

use escapes::{html_entities, js_escapes};

mod encodings;
mod escapes;
mod iis;
mod lookalikes;
mod path;
#[cfg(test)]
mod tests;

pub(crate) use encodings::{base64_variants, utf7_decode};
pub(crate) use escapes::percent_decode;
pub(crate) use lookalikes::{fold_html_lookalikes, fold_path_lookalikes};
pub(crate) use path::{ROOT_DIRS, canonical_path, from_root_dir, stripped_climb};

/// URL / `%u` / HTML-entity / JS-escape decoding (repeated), keeping case and whitespace.
pub(crate) fn decode_keep_case(raw: &str, form: bool) -> String {
    unescape(raw, form, percent_decode)
}

/// `raw` with URL escapes (undone by `percent`), HTML entities and JS escapes undone, again
/// until nothing changes (at most four times).
fn unescape(raw: &str, form: bool, percent: fn(&str, bool) -> String) -> String {
    let mut s = raw.to_string();
    for _ in 0..4 {
        let next = percent(&s, form);
        let next = html_entities(&next);
        let next = js_escapes(&next);
        if next == s {
            break;
        }
        s = next;
    }
    s
}

/// `raw` decoded as the IIS 4/5 decoder read it (`iis.rs`), in [`decode`]'s form, when
/// that differs from `decoded` ([`decode`] of `raw`): a reading for the path a file API
/// opens only.
pub(crate) fn decode_iis(raw: &str, form: bool, decoded: &str) -> Option<String> {
    if !iis::iis_differs(decoded) {
        return None;
    }
    let iis = normalise(&unescape(raw, form, iis::iis_percent_decode));
    (iis != decoded).then_some(iis)
}

/// Decodes like a permissive server/browser would, then lowercases and collapses whitespace.
pub fn decode(raw: &str, form: bool) -> String {
    normalise(&decode_keep_case(raw, form))
}

/// `s` lowercased, each run of white space one space, trimmed.
fn normalise(s: &str) -> String {
    let lower = s.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut prev_space = false;
    for c in lower.chars() {
        let space = c.is_whitespace() || c == '\u{0b}' || c == '\u{0c}';
        if space {
            if !prev_space {
                out.push(' ');
            }
        } else {
            out.push(c);
        }
        prev_space = space;
    }
    out.trim().to_string()
}
