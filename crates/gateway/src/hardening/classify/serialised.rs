//! Serialised objects (Java, .NET, Ruby Marshal, PHP): what starts like one, and which
//! head of one WAF evidence keeps.

use crate::observability::template::generated;

/// Longest class name kept from a serialised object.
const SERIALISED_CLASS: usize = 64;
/// The .NET BinaryFormatter stream header in base64. Only the header is kept: where the
/// first class name sits depends on the records before it.
const DOTNET_MAGIC: &str = "AAEAAAD/////";

/// The bytes that base64 text `v` starts with, at most `max` of them (standard or URL-safe
/// alphabet; decoding stops at the first other character).
pub(super) fn base64_head(v: &str, max: usize) -> Vec<u8> {
    let sextet = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    };
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(max), 0u32, 0);
    for c in v.bytes() {
        let Some(s) = sextet(c) else { break };
        acc = (acc << 6) | u32::from(s);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            if out.len() == max {
                break;
            }
        }
    }
    out
}

/// A class name as serialisers write one: letters, digits and `_ $ . \ :`, not a value
/// that looks generated (a token in the class-name slot of a crafted object stays masked).
fn class_name(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= SERIALISED_CLASS
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.' | b'\\' | b':'))
        && std::str::from_utf8(b).is_ok_and(|s| !generated(s))
}

/// Whether `v` starts like a serialised value (Java, .NET, Ruby Marshal, a PHP object,
/// array or string): under a credential name it is masked as a token even where its
/// punctuation keeps it from looking like one (`O:64:"<token>":0:{}`).
pub(super) fn serialised(v: &str) -> bool {
    let php = |p: &str| {
        v.strip_prefix(p).is_some_and(|r| {
            let d = r.bytes().take_while(u8::is_ascii_digit).count();
            d > 0 && r[d..].starts_with(':')
        })
    };
    ["rO0AB", "BAh", DOTNET_MAGIC]
        .iter()
        .any(|m| v.starts_with(m))
        || v.as_bytes()
            .get(..8)
            .is_some_and(|h| h.eq_ignore_ascii_case(b"aced0005"))
        || php("O:")
        || php("a:")
        || php("s:")
}

/// The length of the head of `v` to keep in WAF evidence when it is a serialised object:
/// the stream header and the first class name, which are the evidence of a
/// deserialisation attack, and never data. Kept only when the head decodes to a class
/// descriptor ([`class_name`]):
///
/// - Java (`rO0ABXNy…` in base64, `aced00057372…` in hex): `TC_OBJECT TC_CLASSDESC`,
///   the name's length and the name;
/// - Ruby Marshal (`BAhvO…`): an object, a symbol and its name;
/// - PHP (`O:8:"stdClass":…`): up to the class name;
/// - .NET BinaryFormatter: the 12-character header only.
///
/// A serialised string (`rO0ABXQ…`), a Python pickle or anything else is masked like any
/// token, since its first bytes can be data.
pub(super) fn serialised_head(v: &str) -> Option<usize> {
    if let Some(rest) = v.strip_prefix("O:") {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let len: usize = rest[..digits].parse().ok()?;
        let name = rest[digits..].strip_prefix(":\"")?.as_bytes();
        let end = 2 + digits + 2 + len + 1;
        return (name.len() > len
            && name[len] == b'"'
            && class_name(&name[..len])
            && v.len() > end)
            .then_some(end);
    }
    if v.starts_with(DOTNET_MAGIC) {
        return (v.len() > DOTNET_MAGIC.len() + 8).then_some(DOTNET_MAGIC.len());
    }
    // (bytes of the stream, how many characters encode one byte, header length, the
    // offset and width of the name's length)
    let (bytes, per_byte) = if v.starts_with("rO0ABXNy") || v.starts_with("BAhvO") {
        (base64_head(v, 3 + 8 + SERIALISED_CLASS), 0)
    } else if v
        .as_bytes()
        .get(..12)
        .is_some_and(|h| h.eq_ignore_ascii_case(b"aced00057372"))
    {
        let hex = v.as_bytes().chunks(2).take(8 + SERIALISED_CLASS);
        let b: Vec<u8> = hex
            .map_while(|p| {
                std::str::from_utf8(p)
                    .ok()
                    .and_then(|p| u8::from_str_radix(p, 16).ok())
            })
            .collect();
        (b, 2)
    } else {
        return None;
    };
    let (start, len) = match bytes.as_slice() {
        // Java: AC ED 00 05 73 72, then a big-endian u16 length
        [0xAC, 0xED, 0x00, 0x05, 0x73, 0x72, hi, lo, ..] => {
            (8, (usize::from(*hi) << 8) | usize::from(*lo))
        }
        // Ruby: 04 08 'o' ':', then a Marshal integer (n + 5 for 0 < n < 123)
        [0x04, 0x08, b'o', b':', n, ..] if (6..128).contains(n) => (5, usize::from(*n) - 5),
        _ => return None,
    };
    let name = bytes.get(start..start + len)?;
    if !class_name(name) {
        return None;
    }
    let end_byte = start + len;
    let end = if per_byte == 2 {
        end_byte * 2
    } else {
        (end_byte * 4).div_ceil(3)
    };
    (v.len() > end + 8).then_some(end)
}
