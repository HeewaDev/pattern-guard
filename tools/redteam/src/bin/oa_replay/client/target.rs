//! The request target: what urllib3 and requests make of a recorded URL.

/// The request target the gateway receives for a recorded `url`, sent as
/// `requests.request(m, "http://127.0.0.1:28080" + url)`: urllib3's `parse_url` removes
/// `.` and `..` segments from the path and percent-encodes what RFC 3986 doesn't allow (a
/// `%` that doesn't start an escape makes every `%` an escaped `%25`); requests drops the
/// fragment and an empty query, and `requote_uri` decodes escaped unreserved characters
/// (`%41` → `A`, `%2e` → `.`); leading slashes become one. `None`: a URL the client can't send to the gateway (it
/// doesn't start with `/`, `?`, `#` or `\`, so it changes the host or port).
pub fn wire_target(url: &[u8]) -> Option<String> {
    if !url.is_empty() && !b"/?#\\".contains(&url[0]) {
        return None;
    }
    let end = url.iter().position(|b| *b == b'?' || *b == b'#');
    let path = &url[..end.unwrap_or(url.len())];
    let query = match end {
        Some(i) if url[i] == b'?' => {
            let rest = &url[i + 1..];
            Some(&rest[..rest.iter().position(|b| *b == b'#').unwrap_or(rest.len())])
        }
        _ => None,
    };
    let mut path = if path.is_empty() {
        Vec::new()
    } else {
        encode_invalid(&remove_dot_segments(path), b"@/")
    };
    if path.first() != Some(&b'/') {
        path.insert(0, b'/');
    }
    let mut out = unquote_unreserved(&path);
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        out.push(b'?');
        out.extend(unquote_unreserved(&encode_invalid(q, b"@/?")));
    }
    // requests' `HTTPAdapter.request_url`: "Don't confuse urllib3"
    if out.starts_with(b"//") {
        let slashes = out.iter().take_while(|b| **b == b'/').count();
        out.drain(..slashes - 1);
    }
    String::from_utf8(out).ok()
}

/// urllib3's `_remove_path_dot_segments` (RFC 3986, 5.2.4).
fn remove_dot_segments(path: &[u8]) -> Vec<u8> {
    let mut out: Vec<&[u8]> = Vec::new();
    for seg in path.split(|b| *b == b'/') {
        match seg {
            b"." => {}
            b".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    if path.starts_with(b"/") && out.first().is_none_or(|s| !s.is_empty()) {
        out.insert(0, b"");
    }
    if path.ends_with(b"/.") || path.ends_with(b"/..") {
        out.push(b"");
    }
    out.join(&b'/')
}

/// urllib3's `_encode_invalid_chars`: escapes are upper-cased; every byte outside the
/// unreserved characters, the sub-delimiters, `:` and `extra` is percent-encoded, and so
/// is every `%` unless all of them start a valid escape.
fn encode_invalid(component: &[u8], extra: &[u8]) -> Vec<u8> {
    let hex = |b: u8| b.is_ascii_hexdigit();
    let mut s = component.to_vec();
    let (mut escapes, mut i) = (0, 0);
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() && hex(s[i + 1]) && hex(s[i + 2]) {
            s[i + 1] = s[i + 1].to_ascii_uppercase();
            s[i + 2] = s[i + 2].to_ascii_uppercase();
            escapes += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    let encoded = escapes == s.iter().filter(|b| **b == b'%').count();
    let allowed =
        |b: u8| b.is_ascii_alphanumeric() || b"._-~!$&'()*+,;=:".contains(&b) || extra.contains(&b);
    let mut out = Vec::with_capacity(s.len());
    for b in s {
        if (encoded && b == b'%') || allowed(b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
    out
}

/// requests' `unquote_unreserved`: `%XX` of a letter, digit, `-`, `.`, `_` or `~` becomes
/// that character.
fn unquote_unreserved(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            let h = std::str::from_utf8(&s[i + 1..i + 3]).ok();
            if let Some(c) = h.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
                    out.push(c);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}
