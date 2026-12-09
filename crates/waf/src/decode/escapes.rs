//! The escapes a permissive server or browser undoes: `%XX` and `%uXXXX` (overlong UTF-8
//! for ASCII folded), HTML entities, JavaScript `\uXXXX` and `\xHH`.

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode(s: &str, form: bool) -> String {
    String::from_utf8_lossy(&fold_overlong(percent_bytes(s, form, hex_val))).into_owned()
}

/// The bytes of `s` with `%uXXXX` (IIS) and `%XX` undone, `digit` reading the two digits
/// of `%XX` and the low byte of `16 * high + low` kept; with `form`, `+` is a space.
pub(super) fn percent_bytes(s: &str, form: bool, digit: fn(u8) -> Option<u8>) -> Vec<u8> {
    let b = s.as_bytes();
    let hex_at = |i: usize| b.get(i).copied().and_then(hex_val);
    let digit_at = |i: usize| b.get(i).copied().and_then(digit);
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                // IIS-style %uXXXX
                if matches!(b.get(i + 1), Some(b'u') | Some(b'U')) {
                    let code = (0..4).try_fold(0u32, |acc, k| {
                        hex_at(i + 2 + k).map(|v| acc * 16 + v as u32)
                    });
                    if let Some(c) = code.and_then(char::from_u32) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                        continue;
                    }
                }
                match (digit_at(i + 1), digit_at(i + 2)) {
                    (Some(h), Some(l)) => {
                        out.push(h.wrapping_mul(16).wrapping_add(l));
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' if form => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Overlong UTF-8 for ASCII (`%c0%ae` and `%e0%80%ae` are `.`, `%c0%af` is `/`, and the
/// five- and six-byte `%f8%80%80%80%af` and `%fc%80%80%80%80%af`) is invalid, but
/// permissive servers and path canonicalisers decode it. Folding it to the ASCII
/// character lets the traversal indicators see `../`. Valid UTF-8 is untouched.
pub(super) fn fold_overlong(b: Vec<u8>) -> Vec<u8> {
    if !(b.iter()).any(|&x| matches!(x, 0xC0 | 0xC1 | 0xE0 | 0xF0 | 0xF8 | 0xFC)) {
        return b;
    }
    let cont = |i: usize| b.get(i).is_some_and(|&x| x & 0xC0 == 0x80);
    let low = |i: usize| b[i] & 0x3F;
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if let Some(n) = overlong_ascii(&b[i..]) {
            out.push((low(i + n - 2) << 6) | low(i + n - 1));
            i += n;
            continue;
        }
        match b[i] {
            0xC0 | 0xC1 if cont(i + 1) => {
                out.push(((b[i] & 0x1F) << 6) | low(i + 1));
                i += 2;
            }
            // an overlong lead byte with plain ASCII after it (`..%c0%2f`, `%c0%2e%c0%2e/`):
            // a decoder that skips invalid bytes keeps just the `.`, `/` or `\`. No text
            // encoder writes 0xC0 or 0xC1 (Latin-1 `À` before a dot or slash at most).
            0xC0 | 0xC1 if matches!(b.get(i + 1), Some(b'.' | b'/' | b'\\')) => {
                i += 1;
            }
            x => {
                out.push(x);
                i += 1;
            }
        }
    }
    out
}

/// The length of the overlong form of an ASCII character of three to six bytes that `b`
/// starts with: a lead with no bits of its own (E0, F0, and F8 and FC, the five- and
/// six-byte leads RFC 2279 still allowed and decoders written to it read), continuation
/// bytes of nothing, then the character's seven bits (`E0 80 AE`, `F8 80 80 80 AF`).
/// Latin-1 text has `ø` (F8) and `ü` (FC), but not before a run of 0x80 bytes (C1
/// controls; `€€€` in Windows-1252).
fn overlong_ascii(b: &[u8]) -> Option<usize> {
    let n = match b.first()? {
        0xE0 => 3,
        0xF0 => 4,
        0xF8 => 5,
        0xFC => 6,
        _ => return None,
    };
    let (nothing, ascii) = b.get(1..n)?.split_at(n - 3);
    let cont = |x: u8| x & 0xC0 == 0x80;
    (nothing.iter().all(|&x| x == 0x80) && ascii[0] < 0x82 && cont(ascii[0]) && cont(ascii[1]))
        .then_some(n)
}

pub(super) fn html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let (decoded, used) = decode_entity(tail);
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[used..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn decode_entity(t: &str) -> (Option<char>, usize) {
    const NAMED: [(&str, char); 9] = [
        ("&lt", '<'),
        ("&gt", '>'),
        ("&quot", '"'),
        ("&apos", '\''),
        ("&amp", '&'),
        ("&sol", '/'),
        ("&colon", ':'),
        ("&lpar", '('),
        ("&rpar", ')'),
    ];
    // HTML5 names browsers decode inside attributes; these need the `;`
    const NAMED_STRICT: [(&str, char); 21] = [
        ("&tab;", '\t'),
        ("&newline;", '\n'),
        ("&nbsp;", ' '),
        ("&grave;", '`'),
        ("&excl;", '!'),
        ("&num;", '#'),
        ("&period;", '.'),
        ("&comma;", ','),
        ("&semi;", ';'),
        ("&equals;", '='),
        ("&quest;", '?'),
        ("&bsol;", '\\'),
        ("&lsqb;", '['),
        ("&rsqb;", ']'),
        ("&lcub;", '{'),
        ("&rcub;", '}'),
        ("&plus;", '+'),
        ("&ast;", '*'),
        ("&dollar;", '$'),
        ("&vert;", '|'),
        ("&percnt;", '%'),
    ];
    let lower: String = t.chars().take(12).collect::<String>().to_ascii_lowercase();
    for (name, c) in NAMED_STRICT {
        if lower.starts_with(name) {
            return (Some(c), name.len());
        }
    }
    for (name, c) in NAMED {
        if lower.starts_with(name) {
            let mut used = name.len();
            if t[used..].starts_with(';') {
                used += 1;
            }
            return (Some(c), used);
        }
    }
    if let Some(num) = lower.strip_prefix("&#") {
        let (digits, radix, skip) = match num.strip_prefix('x') {
            Some(h) => (h, 16, 3),
            None => (num, 10, 2),
        };
        let len = digits
            .chars()
            .take_while(|c| c.is_digit(radix))
            .count()
            .min(7);
        if len > 0 {
            if let Some(c) = u32::from_str_radix(&digits[..len], radix)
                .ok()
                .and_then(char::from_u32)
            {
                let mut used = skip + len;
                if t[used..].starts_with(';') {
                    used += 1;
                }
                return (Some(c), used);
            }
        }
    }
    (None, 0)
}

pub(super) fn js_escapes(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let (n, len) = match b[i + 1] {
                b'u' | b'U' if i + 5 < b.len() => (
                    (0..4).try_fold(0u32, |acc, k| {
                        hex_val(b[i + 2 + k]).map(|v| acc * 16 + v as u32)
                    }),
                    6,
                ),
                b'x' | b'X' if i + 3 < b.len() => (
                    (0..2).try_fold(0u32, |acc, k| {
                        hex_val(b[i + 2 + k]).map(|v| acc * 16 + v as u32)
                    }),
                    4,
                ),
                _ => (None, 0),
            };
            if let Some(c) = n.and_then(char::from_u32) {
                out.push(c);
                i += len;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
