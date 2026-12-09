//! Payloads hidden in another encoding: base64 (whole values or fragments) and UTF-7.

/// If `s` looks like base64 (or a base64 fragment), its readable decodings at each of the
/// four alignments, lowercased. Lets indicators see payloads hidden in base64.
pub(crate) fn base64_variants(s: &str) -> Vec<String> {
    let s = s.trim();
    let is_b64 = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=');
    if s.len() < 12 || s.len() > 16 * 1024 || !s.chars().all(is_b64) {
        return Vec::new();
    }
    let has_digit_or_upper = s
        .chars()
        .any(|c| c.is_ascii_digit() || c.is_ascii_uppercase());
    if !has_digit_or_upper {
        return Vec::new();
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        })
    };
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for skip in 0..4 {
        if bytes.len() < skip + 8 {
            break;
        }
        let mut decoded = Vec::with_capacity(bytes.len() * 3 / 4);
        for chunk in bytes[skip..].chunks(4) {
            if chunk.len() < 2 {
                break;
            }
            let mut n = 0u32;
            for (k, c) in chunk.iter().enumerate() {
                n |= val(*c).unwrap_or(0) << (18 - 6 * k);
            }
            decoded.push((n >> 16) as u8);
            if chunk.len() > 2 {
                decoded.push((n >> 8) as u8);
            }
            if chunk.len() > 3 {
                decoded.push(n as u8);
            }
        }
        let printable = decoded
            .iter()
            .filter(|b| b.is_ascii_graphic() || **b == b' ' || **b == b'\n' || **b == b'\t')
            .count();
        if decoded.len() >= 6 && printable * 10 >= decoded.len() * 8 {
            let text = String::from_utf8_lossy(&decoded).to_lowercase();
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

/// UTF-7 (`+ADw-script+AD4-` is `<script>`), which some browsers and parsers honour
/// when a charset says so. Returns `None` unless decoding produced HTML or quote syntax.
pub(crate) fn utf7_decode(s: &str) -> Option<String> {
    if !s.contains('+') {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' && i + 1 < b.len() && val(b[i + 1]).is_some() {
            let mut j = i + 1;
            let (mut bits, mut nbits) = (0u32, 0u32);
            let mut units: Vec<u16> = Vec::new();
            while j < b.len() {
                let Some(v) = val(b[j]) else { break };
                bits = (bits << 6) | v;
                nbits += 6;
                if nbits >= 16 {
                    nbits -= 16;
                    units.push((bits >> nbits) as u16);
                    bits &= (1 << nbits) - 1;
                }
                j += 1;
            }
            if !units.is_empty() {
                out.extend(char::decode_utf16(units).map(|r| r.unwrap_or('\u{fffd}')));
                changed = true;
                i = if b.get(j) == Some(&b'-') { j + 1 } else { j };
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
        out.push(ch);
        i += ch.len_utf8();
    }
    (changed && out.contains(['<', '>', '"', '\''])).then_some(out)
}
