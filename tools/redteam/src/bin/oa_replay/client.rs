//! The open-appsec WCP client, as far as it shapes what the gateway receives: the
//! project's `helper.send_request` (drops every `Host` header, then
//! `requests.request(method, base + url, headers=…, data=…, timeout=0.5)`) on requests
//! 2.32.5 and urllib3 2.6.3 under Python 3.12 (the pinned image), modelled from their
//! code and checked against what that image put on the wire for 6 128 recorded and edge
//! case requests.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// The address the benchmark client sends to: what the gateway sees as `Host`.
pub const GATEWAY: &str = "127.0.0.1:28080";

/// A JSON string as Python holds it after `json.load`: WTF-8 bytes, so a lone surrogate
/// escape (`"\ud800"`) survives reading and fails only where the client encodes it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Text(pub Vec<u8>);

impl Text {
    /// The string, unless it holds a lone surrogate.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Text;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Text, E> {
                Ok(Text(v.to_vec()))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Text, E> {
                Ok(Text(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Text, E> {
                Ok(Text(v.as_bytes().to_vec()))
            }
        }
        // serde_json hands a string over as bytes without insisting on paired surrogates
        d.deserialize_bytes(V)
    }
}

/// One recorded request: `method`, `url`, `headers` (in file order; a repeated name keeps
/// its first place and its last value, as a Python dict does), `data` (the body).
#[derive(Debug, Default)]
pub struct Record {
    pub method: Text,
    pub url: Text,
    /// `None`: a JSON `null` value, which requests drops.
    pub headers: Vec<(Text, Option<Text>)>,
    /// `None`: a JSON `null` body (no body).
    pub data: Option<Text>,
}

impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Headers(Vec<(Text, Option<Text>)>);
        impl<'de> Deserialize<'de> for Headers {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = Headers;
                    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                        f.write_str("an object of header names and values")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Headers, A::Error> {
                        let mut out: Vec<(Text, Option<Text>)> = Vec::new();
                        while let Some(k) = m.next_key::<Text>()? {
                            let v: Option<Text> = m.next_value()?;
                            match out.iter_mut().find(|(n, _)| *n == k) {
                                Some(slot) => slot.1 = v,
                                None => out.push((k, v)),
                            }
                        }
                        Ok(Headers(out))
                    }
                }
                d.deserialize_map(V)
            }
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Record;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a recorded request (method, url, headers, data)")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Record, A::Error> {
                let mut r = Record::default();
                let mut have = [false; 4];
                while let Some(k) = m.next_key::<Text>()? {
                    match k.0.as_slice() {
                        b"method" => (r.method, have[0]) = (m.next_value()?, true),
                        b"url" => (r.url, have[1]) = (m.next_value()?, true),
                        b"headers" => (r.headers, have[2]) = (m.next_value::<Headers>()?.0, true),
                        b"data" => (r.data, have[3]) = (m.next_value()?, true),
                        _ => {
                            m.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                // the project's client reads all four (a missing one ends its run)
                if have != [true; 4] {
                    return Err(de::Error::custom(
                        "a recorded request without method, url, headers or data",
                    ));
                }
                Ok(r)
            }
        }
        d.deserialize_map(V)
    }
}

/// Reads a WCP file (a JSON list of records) one record at a time, calling `each` with its
/// index: memory stays at one record however large the file.
pub fn each_record<R: std::io::Read>(
    reader: R,
    each: &mut dyn FnMut(usize, Record),
) -> Result<(), serde_json::Error> {
    struct V<'a>(&'a mut dyn FnMut(usize, Record));
    impl<'de> Visitor<'de> for V<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a list of recorded requests")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            let mut i = 0;
            while let Some(r) = seq.next_element::<Record>()? {
                (self.0)(i, r);
                i += 1;
            }
            Ok(())
        }
    }
    let mut de = serde_json::Deserializer::from_reader(reader);
    de.deserialize_seq(V(each))?;
    de.end()
}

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

#[cfg(test)]
mod tests {
    use super::*;

    fn target(url: &str) -> String {
        wire_target(url.as_bytes()).unwrap()
    }

    /// What the pinned WCP image sent for these URLs (captured from the wire).
    #[test]
    fn targets_are_what_requests_and_urllib3_send() {
        assert_eq!(target("/a/./b/../c/%2e%2e/d?x=1#frag"), "/a/c/../d?x=1");
        assert_eq!(
            target("/q?a=%41%2d%7e%2F%3F%25&b=%e2%82%ac&c=%zz"),
            "/q?a=%2541%252D%257E%252F%253F%2525&b=%25E2%2582%25AC&c=%25zz"
        );
        assert_eq!(
            target("/q?a=%41%2d%7e%2F%3F%25&b=%e2%82%ac"),
            "/q?a=A-~%2F%3F%25&b=%E2%82%AC"
        );
        assert_eq!(
            target("/sp ace/é?q=a b|c{d}\"e<f>^g`h\\i[j]k#l"),
            "/sp%20ace/%C3%A9?q=a%20b%7Cc%7Bd%7D%22e%3Cf%3E%5Eg%60h%5Ci%5Bj%5Dk"
        );
        assert_eq!(target("//api/v1/x.json"), "/api/v1/x.json");
        assert_eq!(target("///a/..//b?q=//"), "/b?q=//");
        assert_eq!(target("/x/.."), "/");
        assert_eq!(target("/x/."), "/x/");
        assert_eq!(target("/../../etc/passwd"), "/etc/passwd");
        assert_eq!(target("\\back\\slash"), "/%5Cback%5Cslash");
        assert_eq!(target("?only=query"), "/?only=query");
        assert_eq!(target(""), "/");
        assert_eq!(target("/empty?"), "/empty");
        assert_eq!(target("/emptyfrag?#"), "/emptyfrag");
        assert_eq!(
            target("/pct%2e%2E/%41%5b%5D?x=%5b%5d&y=[1]"),
            "/pct../A%5B%5D?x=%5B%5D&y=%5B1%5D"
        );
        assert_eq!(
            target("/a@b:c;d=e!$&'()*+,~?q=:@/?!$'()*+,;="),
            "/a@b:c;d=e!$&'()*+,~?q=:@/?!$'()*+,;="
        );
        // a lone surrogate (WTF-8 from the file) is escaped as Python's surrogatepass does
        assert_eq!(
            wire_target(b"/lone\xed\xa0\x80surrogate?q=\xed\xb0\x80").unwrap(),
            "/lone%ED%A0%80surrogate?q=%ED%B0%80"
        );
        // another host or port: not sent to the gateway
        assert_eq!(wire_target(b"http://example.com/"), None);
        assert_eq!(wire_target(b"0/x"), None);
    }

    fn record(method: &str, headers: &[(&str, &str)], data: &str) -> Record {
        let t = |s: &str| Text(s.as_bytes().to_vec());
        Record {
            method: t(method),
            url: t("/p"),
            headers: headers.iter().map(|(k, v)| (t(k), Some(t(v)))).collect(),
            data: Some(t(data)),
        }
    }

    fn head(w: &Wire) -> Vec<String> {
        (w.headers.iter())
            .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v)))
            .collect()
    }

    /// Header order, defaults and framing as the pinned WCP image sent them.
    #[test]
    fn headers_merge_defaults_and_frame_the_body() {
        let w = send(&record(
            "post",
            &[
                ("Host", "shop.example"),
                ("Content-Type", "application/json"),
                ("content-length", "999"),
            ],
            "{\"a\":\"é€\"}",
        ))
        .unwrap();
        assert_eq!(w.method, "POST");
        assert_eq!(
            head(&w),
            [
                "Host: 127.0.0.1:28080",
                "User-Agent: python-requests/2.32.5",
                "Accept-Encoding: gzip, deflate, br",
                "Accept: */*",
                "Connection: keep-alive",
                "Content-Type: application/json",
                "Content-Length: 13",
            ]
        );
        let w = send(&record(
            "GET",
            &[
                ("accept-encoding", "identity"),
                ("CONNECTION", "close"),
                ("user-agent", "rec"),
                ("ACCEPT", "x"),
                ("X-A", "1"),
            ],
            "",
        ))
        .unwrap();
        assert_eq!(
            head(&w),
            [
                "Host: 127.0.0.1:28080",
                "user-agent: rec",
                "accept-encoding: identity",
                "ACCEPT: x",
                "CONNECTION: close",
                "X-A: 1",
            ]
        );
        // no body: Content-Length 0 but for GET and HEAD; a recorded one is kept as it is
        let cl = |m: &str, h: &[(&str, &str)]| {
            send(&record(m, h, ""))
                .unwrap()
                .header("content-length")
                .map(<[u8]>::to_vec)
        };
        assert_eq!(cl("POST", &[]), Some(b"0".to_vec()));
        assert_eq!(cl("DELETE", &[]), Some(b"0".to_vec()));
        assert_eq!(cl("GET", &[]), None);
        assert_eq!(cl("HEAD", &[]), None);
        assert_eq!(cl("PUT", &[("Content-Length", "5")]), Some(b"5".to_vec()));
        assert_eq!(cl("GET", &[("content-length", "12")]), Some(b"12".to_vec()));
        // a body on a GET is framed too
        assert_eq!(cl_body("GET", "a=1"), Some(b"3".to_vec()));
        // Latin-1 values travel as single bytes, trailing white space as it is
        let w = send(&record(
            "GET",
            &[("X-Latin", "café"), ("X-Trail", "v  ")],
            "",
        ))
        .unwrap();
        assert_eq!(w.header("x-latin"), Some(&b"caf\xe9"[..]));
        assert_eq!(w.header("x-trail"), Some(&b"v  "[..]));
    }

    fn cl_body(m: &str, body: &str) -> Option<Vec<u8>> {
        send(&record(m, &[], body))
            .unwrap()
            .header("content-length")
            .map(<[u8]>::to_vec)
    }

    /// Requests the pinned WCP image never sent (status 0).
    #[test]
    fn what_the_client_cannot_send() {
        let refused = |h: &[(&str, &str)]| send(&record("GET", h, "")).is_err();
        assert!(refused(&[("X-Euro", "price €")]));
        assert!(refused(&[("X-Lead", " leading")]));
        assert!(refused(&[("X-NL", "a\nb")]));
        assert!(refused(&[("X-Trail-NL", "abc\n")]));
        assert!(refused(&[("X-Ä", "v")]));
        assert!(!refused(&[("X-Ctl", "a\u{1}b")])); // sent: the gateway's parser refuses it
        assert!(!refused(&[("Bad Name", "v")]));
        let lone = Record {
            data: Some(Text(b"lone \xed\xb0\x80 surrogate".to_vec())),
            ..record("POST", &[], "")
        };
        assert!(send(&lone).is_err());
        let lone = Record {
            headers: vec![(
                Text(b"X-Lone".to_vec()),
                Some(Text(b"a\xed\xb0\x80b".to_vec())),
            )],
            ..record("GET", &[], "")
        };
        assert!(send(&lone).is_err());
    }

    #[test]
    fn records_stream_with_lone_surrogates_and_repeated_names() {
        let json = br#"[{"method":"GET","url":"/a\ud800","headers":{"A":"1","b":null,"A":"2"},"data":"","x":[1]},
                        {"method":"POST","url":"/b","headers":{},"data":null}]"#;
        let mut got = Vec::new();
        each_record(&json[..], &mut |i, r| got.push((i, r))).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1.url.0, b"/a\xed\xa0\x80");
        assert_eq!(got[0].1.headers.len(), 2);
        assert_eq!(got[0].1.headers[0].1, Some(Text(b"2".to_vec())));
        assert_eq!(got[0].1.headers[1].1, None);
        assert_eq!(got[1].1.data, None);
        assert!(each_record(&br#"[{"method":"GET"}]"#[..], &mut |_, _| {}).is_err());
    }
}
