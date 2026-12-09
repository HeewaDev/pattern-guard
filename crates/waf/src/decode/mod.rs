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
    let mut s = raw.to_string();
    for _ in 0..4 {
        let next = percent_decode(&s, form);
        let next = html_entities(&next);
        let next = js_escapes(&next);
        if next == s {
            break;
        }
        s = next;
    }
    s
}

/// The longest path a file API opens: Linux's `PATH_MAX` (`open` refuses a longer one);
/// the Windows that IIS 4/5 ran on took 260 characters.
const PATH_MAX: usize = 4096;

/// `raw` decoded as the IIS 4/5 decoder read it (`iis.rs`), in [`decode`]'s form, where
/// that decoder makes path syntax: more dots and separators than `decoded` ([`decode`] of
/// `raw`) holds, in no more than a path's length. A reading for the path a file API opens
/// only.
pub(crate) fn decode_iis(raw: &str, form: bool, decoded: &str) -> Option<String> {
    // an escape takes at most six characters (`%uXXXX`), and none of the four rounds
    // starts more escapes than `raw` has `%`: a longer value than this reads as no path
    let too_long = |n: usize| raw.len() > PATH_MAX + 4 * 6 * n;
    if too_long(0) && too_long(raw.matches('%').count()) || !iis::iis_differs(raw, decoded) {
        return None;
    }
    let iis = iis::iis_decode(raw, form);
    let path_syntax = |s: &str| -> usize {
        (s.bytes())
            .map(|b| usize::from(b == b'.') + usize::from(b == b'/') + usize::from(b == b'\\'))
            .sum()
    };
    (iis.len() <= PATH_MAX && path_syntax(&iis) > path_syntax(decoded)).then(|| normalise(&iis))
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
