//! Searching a stream's bytes for the names of gadget classes, and reading a name as
//! Java's `readUTF` does (over-long UTF-8 forms of ASCII accepted).

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

use super::gadgets::DANGEROUS;

/// Whether `bytes` hold a dangerous name anywhere (a class name ending there or at a `$`),
/// over-long UTF-8 forms of ASCII folded.
pub(super) fn names_a_gadget(bytes: &[u8]) -> bool {
    static NAMES: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = NAMES.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(DANGEROUS)
            .expect("gadget class names compile")
    });
    let folded;
    let bytes = if bytes.iter().any(|&b| matches!(b, 0xC0 | 0xC1 | 0xE0)) {
        folded = fold_overlong(bytes);
        &folded
    } else {
        bytes
    };
    ac.find_overlapping_iter(bytes).any(|m| {
        let e = DANGEROUS[m.pattern().as_usize()];
        e.ends_with('.')
            || e.ends_with('$')
            || !bytes
                .get(m.end())
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    })
}

/// `bytes` with every over-long two- or three-byte UTF-8 form of an ASCII character
/// (`C1 81`, `E0 81 81` for `A`) replaced by that character.
fn fold_overlong(bytes: &[u8]) -> Vec<u8> {
    let cont = |i: usize| bytes.get(i).filter(|b| *b & 0xC0 == 0x80).map(|b| b & 0x3F);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, 0xC0 | 0xC1) {
            if let Some(c) = cont(i + 1) {
                out.push(((b & 0x1F) << 6) | c);
                i += 2;
                continue;
            }
        } else if b == 0xE0 {
            if let (Some(c1 @ 0..=1), Some(c2)) = (cont(i + 1), cont(i + 2)) {
                out.push((c1 << 6) | c2);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

/// Modified UTF-8 as Java's `readUTF` reads it (over-long forms accepted), ASCII lower-cased;
/// `None` where Java refuses it.
pub(super) fn modified_utf8_lower(b: &[u8]) -> Option<String> {
    let mut s = String::with_capacity(b.len());
    let cont = |i: usize| {
        b.get(i)
            .filter(|c| *c & 0xC0 == 0x80)
            .map(|c| u32::from(c & 0x3F))
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (code, len) = match c >> 4 {
            0..=7 => (u32::from(c), 1),
            12 | 13 => ((u32::from(c & 0x1F) << 6) | cont(i + 1)?, 2),
            14 => (
                (u32::from(c & 0x0F) << 12) | (cont(i + 1)? << 6) | cont(i + 2)?,
                3,
            ),
            _ => return None,
        };
        s.push(char::from_u32(code).map_or('\u{FFFD}', |ch| ch.to_ascii_lowercase()));
        i += len;
    }
    Some(s)
}
