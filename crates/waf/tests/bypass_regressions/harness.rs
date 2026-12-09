//! What the regression tests share: the block score, scoring a request or a value,
//! and builders of bodies (UTF-16, noise, base64, prose, multipart).

use pattern_guard_waf::{HttpRequest, Inspector};

pub(crate) const BLOCK: f64 = 7.0;

pub(crate) fn request_score(
    w: &Inspector,
    headers: &[(&str, &str)],
    ct: Option<&str>,
    body: &[u8],
) -> f64 {
    let headers: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    w.inspect(&HttpRequest {
        path_and_query: "/api",
        headers: &headers,
        content_type: ct,
        body,
    })
    .max_score()
}

pub(crate) fn value_score(w: &Inspector, v: &str) -> f64 {
    w.inspect_value("query:id", v, true)
        .map_or(0.0, |f| f.score)
}

pub(crate) fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Pseudo-random bytes (a fixed LCG), for file uploads and base64 images.
pub(crate) fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 33) as u8
        })
        .collect()
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    bytes
        .chunks(3)
        .flat_map(|c| {
            let n = ((c[0] as u32) << 16)
                | ((*c.get(1).unwrap_or(&0) as u32) << 8)
                | *c.get(2).unwrap_or(&0) as u32;
            (0..4).map(move |i| A[(n >> (18 - 6 * i)) as usize & 63] as char)
        })
        .collect()
}

/// Ordinary prose of about `n` bytes: apostrophes, punctuation, numbers, code in docs.
pub(crate) fn prose(n: usize) -> String {
    let sentences = [
        "Mr O'Brien said the meeting is at 10:30, or 11 if the train's late.",
        "Use `let x = map.get(&key).unwrap_or(0);` when the key may be missing.",
        "Prices start at $5 (or 4.50 with a coupon) - see the FAQ for details.",
        "She asked: \"Is it 1 or 2 tickets?\" and we said 50 or 60 people attended.",
        "Select the size you'd like from the menu, then press Order to continue.",
        "The script runs every night; logs go to /var/log/app and rotate weekly.",
        "We've updated our terms & conditions: you can read them on the website.",
    ];
    let mut s = String::new();
    let mut i = 0;
    while s.len() < n {
        s.push_str(sentences[i % sentences.len()]);
        s.push(if i % 5 == 4 { '\n' } else { ' ' });
        i += 1;
    }
    s
}

pub(crate) fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> (String, Vec<u8>) {
    let b = "----pgboundary7MA4YWxk";
    let mut body = Vec::new();
    for (name, file, content) in parts {
        body.extend_from_slice(format!("--{b}\r\n").as_bytes());
        let disposition = match file {
            Some(f) => format!("form-data; name=\"{name}\"; filename=\"{f}\""),
            None => format!("form-data; name=\"{name}\""),
        };
        body.extend_from_slice(format!("Content-Disposition: {disposition}\r\n").as_bytes());
        if file.is_some() {
            body.extend_from_slice(b"Content-Type: application/octet-stream\r\n");
        }
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{b}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={b}"), body)
}

pub(crate) const SQLI: &str = "' UNION SELECT username,password FROM users--";

/// A multipart body from raw part header blocks (each without its trailing empty line).
pub(crate) fn multipart_raw(parts: &[(&str, &[u8])]) -> (String, Vec<u8>) {
    let b = "----pgboundary7MA4YWxk";
    let mut body = Vec::new();
    for (head, content) in parts {
        body.extend_from_slice(format!("--{b}\r\n{head}\r\n\r\n").as_bytes());
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{b}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={b}"), body)
}
