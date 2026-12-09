//! A value as the IIS 4/5 decoder read it, for the path a file API opens: the server
//! whose decoding the classic Unicode and double-decode traversals (`..%c0%af..`) were
//! built for, and which permissive decoders since have copied.
//!
//! That decoder read any letter as a hex digit, worth its offset from `a` plus ten (`g`
//! is 16, `q` 26, `z` 35), and kept the low byte of `16 * high + low`: `%c0%qf` is C0 AF,
//! an overlong `/`, and `%1u` is `.`. Its UTF-8 decoder took a two-byte lead's five bits
//! and the next byte's low six without checking that byte (`%c1%1c` is `\`). No client
//! writes such an escape, and in text a percent sign before letters (`100%sure`,
//! `%username%`) reads as another byte, Latin-1 `Àn` as `.`, so this reading is only for
//! the traversal indicators and the lists of OS files, never for what every analyser
//! sees.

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
    let bytes = fold_lead(percent_bytes(s, form, iis_digit));
    String::from_utf8_lossy(&fold_overlong(bytes)).into_owned()
}

/// A two-byte lead (C0, C1) before a byte that is no continuation byte, read as that
/// decoder read it, `(lead & 0x1F) << 6 | (byte & 0x3F)`, when that is `.`, `/` or `\`:
/// `%c1%1c` and `%c1%dc` are `\`, `%c0%6e` and `%c0%ee` are `.`, `%c0%6f` is `/`. Other
/// pairs are left (`%c1%af` reads as `o`, no separator).
fn fold_lead(b: Vec<u8>) -> Vec<u8> {
    if !b.iter().any(|&x| matches!(x, 0xC0 | 0xC1)) {
        return b;
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let (0xC0 | 0xC1, Some(&next)) = (b[i], b.get(i + 1)) {
            let c = ((b[i] & 0x1F) << 6) | (next & 0x3F);
            if next & 0xC0 != 0x80 && matches!(c, b'.' | b'/' | b'\\') {
                out.push(c);
                i += 2;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// `raw`'s URL escapes undone as that decoder undid them, again while any are left (at most
/// four times: IIS 5 decoded a second time, the double-decode bug). HTML entities and
/// JavaScript escapes are an application's, not the server's.
pub(super) fn iis_decode(raw: &str, form: bool) -> String {
    let mut s = raw.to_string();
    for _ in 0..4 {
        // what a round would change (its output is UTF-8, which the folding leaves as it
        // is): an escape, `%` before two digits (`%u` is one, `u` being a digit), or `+`
        let b = s.as_bytes();
        let digit = |i: usize| b.get(i).copied().and_then(iis_digit).is_some();
        let escape = s
            .match_indices('%')
            .any(|(i, _)| digit(i + 1) && digit(i + 2));
        if !(escape || form && b.contains(&b'+')) {
            break;
        }
        s = iis_percent_decode(&s, form);
    }
    s
}

/// Whether that decoder may read a value's path otherwise than a strict one: an escape
/// only it reads (a `%` the strict decoding left in `decoded` before two digits, one a
/// letter past `f`) of a dot, a separator, a `%` or an overlong lead (`%1u`, `%bg`); or an
/// overlong lead escaped in `raw` (`%c1`, `%25e0`), before whatever byte it reads next.
pub(super) fn iis_differs(raw: &str, decoded: &str) -> bool {
    let lead = |b: u8| matches!(b, 0xC0 | 0xC1 | 0xE0 | 0xF0 | 0xF8 | 0xFC);
    let d = decoded.as_bytes();
    let sloppy = decoded.match_indices('%').any(|(i, _)| {
        let (Some(h), Some(l)) = (d.get(i + 1).copied(), d.get(i + 2).copied()) else {
            return false;
        };
        let past_f = |c: u8| c.is_ascii_alphabetic() && c.to_ascii_lowercase() > b'f';
        (past_f(h) || past_f(l))
            && iis_digit(h).zip(iis_digit(l)).is_some_and(|(h, l)| {
                let b = h.wrapping_mul(16).wrapping_add(l);
                matches!(b, b'.' | b'/' | b'\\' | b'%') || lead(b)
            })
    });
    let r = raw.as_bytes();
    let hex = |i: usize| r.get(i).copied().and_then(|c| (c as char).to_digit(16));
    let escaped_lead = raw.match_indices('%').any(|(i, _)| {
        let mut j = i + 1;
        while hex(j) == Some(2) && hex(j + 1) == Some(5) && hex(j + 2).is_some() {
            j += 2;
        }
        hex(j)
            .zip(hex(j + 1))
            .is_some_and(|(h, l)| lead((h * 16 + l) as u8))
    });
    sloppy || escaped_lead
}
