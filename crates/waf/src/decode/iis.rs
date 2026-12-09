//! A value as the IIS 4/5 decoder read it, for the path a file API opens: the server
//! whose decoding the classic Unicode and double-decode traversals (`..%c0%af..`) were
//! built for, and which permissive decoders since have copied.
//!
//! That decoder read any letter as a hex digit, worth its offset from `a` plus ten (`g`
//! is 16, `q` 26, `z` 35), and kept the low byte of `16 * high + low`: `%c0%qf` is C0 AF,
//! an overlong `/`, and `%1u` is `.`. No client writes such an escape, and in text a
//! percent sign before letters (`100%sure`, `%username%`) reads as another byte, so this
//! reading is only for the traversal indicators and the lists of OS files, never for
//! what every analyser sees.

use super::escapes::{fold_overlong, percent_bytes};

/// A hex digit as the IIS 4/5 decoder read one: `0`-`9`, and any letter, worth its
/// offset from `a` plus ten.
fn iis_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'z' => Some(b - b'a' + 10),
        b'A'..=b'Z' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `%XX` and `%uXXXX` undone as the IIS 4/5 decoder undid them, overlong UTF-8 for ASCII
/// folded.
pub(super) fn iis_percent_decode(s: &str, form: bool) -> String {
    String::from_utf8_lossy(&fold_overlong(percent_bytes(s, form, iis_digit))).into_owned()
}

/// Whether the IIS 4/5 decoder may read a value otherwise than a strict one, from what the
/// strict one made of it (`decoded`): a `%` left before a letter past `f` in one of the
/// next two places (`%qf`, also once a `%25` is undone).
pub(super) fn iis_differs(decoded: &str) -> bool {
    let b = decoded.as_bytes();
    let past_f = |c: Option<&u8>| c.is_some_and(|c| matches!(c.to_ascii_lowercase(), b'g'..=b'z'));
    b.iter()
        .enumerate()
        .any(|(i, &c)| c == b'%' && (past_f(b.get(i + 1)) || past_f(b.get(i + 2))))
}
