//! The open-appsec WCP client, as far as it shapes what the gateway receives: the
//! project's `helper.send_request` (drops every `Host` header, then
//! `requests.request(method, base + url, headers=…, data=…, timeout=0.5)`) on requests
//! 2.32.5 and urllib3 2.6.3 under Python 3.12 (the pinned image), modelled from their
//! code and checked against what that image put on the wire for 6 128 recorded and edge
//! case requests.

mod record;
mod target;
#[cfg(test)]
mod tests;

pub use record::{Record, Text, each_record};
pub use target::wire_target;

/// The address the benchmark client sends to: what the gateway sees as `Host`.
pub const GATEWAY: &str = "127.0.0.1:28080";

/// A request as it arrived at the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wire {
    pub method: String,
    /// The request target (path and query).
    pub target: String,
    /// In wire order, `Host` first; names as sent, values as bytes (Latin-1, as Python's
    /// http.client encodes them).
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
}

impl Wire {
    /// The value of the first header named `name` (any case).
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        (self.headers.iter())
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

/// Why the client sent nothing (the project records status 0 and leaves the request out).
pub type NotSent = &'static str;

/// requests' session headers, sent unless a recorded header of the same name replaces them.
static DEFAULTS: std::sync::LazyLock<[(Text, Text); 4]> = std::sync::LazyLock::new(|| {
    [
        ("User-Agent", "python-requests/2.32.5"),
        ("Accept-Encoding", "gzip, deflate, br"),
        ("Accept", "*/*"),
        ("Connection", "keep-alive"),
    ]
    .map(|(k, v)| (Text(k.as_bytes().to_vec()), Text(v.as_bytes().to_vec())))
});

/// What the benchmark client puts on the wire for `r`, or why it sends nothing.
pub fn send(r: &Record) -> Result<Wire, NotSent> {
    // requests upper-cases the method; http.client and urllib3 refuse a non-token one
    let method = r
        .method
        .as_str()
        .ok_or("method not encodable")?
        .to_uppercase();
    if method.is_empty() || !method.bytes().all(is_token) {
        return Err("method not a token");
    }
    let target = wire_target(&r.url.0).ok_or("URL not sendable to the gateway")?;

    // requests merges its session defaults first, case-insensitively: a recorded header
    // takes the default's place (and its own spelling); `null` drops a header
    let mut merged: Vec<(Vec<u8>, &Text, Option<&Text>)> = Vec::new();
    for (k, v) in DEFAULTS
        .iter()
        .map(|(k, v)| (k, Some(v)))
        .chain((r.headers.iter()).map(|(k, v)| (k, v.as_ref())))
    {
        let lower = py_lower(k);
        // helper.send_request drops every Host header (http.client then sends the gateway's)
        if lower == b"host" {
            continue;
        }
        match merged.iter_mut().find(|(n, _, _)| *n == lower) {
            Some(slot) => *slot = (lower, k, v),
            None => merged.push((lower, k, v)),
        }
    }
    let mut headers: Vec<(String, Vec<u8>)> = Vec::with_capacity(merged.len() + 2);
    for (_, k, v) in merged {
        let Some(v) = v else { continue };
        headers.push((header_name(k)?, header_value(v)?));
    }

    // the body: a non-empty string, UTF-8 encoded (urllib3 2)
    let body: Vec<u8> = match &r.data {
        Some(d) if !d.0.is_empty() => {
            d.as_str().ok_or("body not encodable as UTF-8")?;
            d.0.clone()
        }
        _ => Vec::new(),
    };
    let has = |h: &[(String, Vec<u8>)], n: &str| h.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    if !body.is_empty() {
        // requests sets Content-Length to the body's length (in place, or appended)
        let cl = body.len().to_string().into_bytes();
        match (headers.iter_mut()).find(|(k, _)| k.eq_ignore_ascii_case("content-length")) {
            Some(slot) => *slot = ("Content-Length".into(), cl),
            None => headers.push(("Content-Length".into(), cl)),
        }
    } else if method != "GET" && method != "HEAD" && !has(&headers, "content-length") {
        headers.push(("Content-Length".into(), b"0".to_vec()));
    }
    // http.client starts with Host (and Accept-Encoding, when requests sends none), urllib3
    // adds its own User-Agent when there is none
    let mut wire = vec![("Host".to_string(), GATEWAY.as_bytes().to_vec())];
    if !has(&headers, "accept-encoding") {
        wire.push(("Accept-Encoding".into(), b"identity".to_vec()));
    }
    if !has(&headers, "user-agent") {
        wire.push(("User-Agent".into(), b"python-urllib3/2.6.3".to_vec()));
    }
    wire.extend(headers);
    Ok(Wire {
        method,
        target,
        headers: wire,
        body,
    })
}

/// Python's `str.lower()` of a header name, for the case-insensitive merge.
fn py_lower(t: &Text) -> Vec<u8> {
    match t.as_str() {
        Some(s) => s.to_lowercase().into_bytes(),
        None => t.0.to_ascii_lowercase(),
    }
}

/// Python's `\s` in a `str` pattern: Unicode white space, and the separators 0x1C–0x1F.
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// A header name requests and http.client send: no `:`, CR or LF, not starting with
/// white space, ASCII.
fn header_name(k: &Text) -> Result<String, NotSent> {
    let s = k.as_str().ok_or("header name not encodable")?;
    let first_ok = s.chars().next().is_some_and(|c| c != ':' && !py_space(c));
    if !first_ok || s.contains([':', '\r', '\n']) {
        return Err("header name refused by requests");
    }
    if !s.is_ascii() {
        return Err("header name not ASCII");
    }
    Ok(s.to_string())
}

/// A header value requests and http.client send: empty, or not starting with white space,
/// without CR or LF; encoded as Latin-1.
fn header_value(v: &Text) -> Result<Vec<u8>, NotSent> {
    let s = v.as_str().ok_or("header value not Latin-1")?;
    if s.chars().next().is_some_and(py_space) || s.contains(['\r', '\n']) {
        return Err("header value refused by requests");
    }
    s.chars()
        .map(|c| u8::try_from(u32::from(c)).map_err(|_| "header value not Latin-1"))
        .collect()
}

/// An HTTP token character (method names, header names).
pub fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
