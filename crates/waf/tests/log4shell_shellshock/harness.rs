//! Where a value is put in a request, written as a client puts it on the wire; the
//! request's score; the catch-rate tables; and the fixed random source of the samples.

use std::collections::BTreeMap;

use pattern_guard_waf::{HttpRequest, Inspection, Inspector};

pub(crate) const BLOCK: f64 = 7.0;

/// Where the value goes: a parameter, a body field, the URL path, or a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Loc {
    /// `?q=<value>`
    Query,
    /// `?<value>`: the whole query string, which a CGI program gets as `QUERY_STRING`
    QueryString,
    /// `application/x-www-form-urlencoded` field
    Form,
    /// a JSON string
    Json,
    /// an XML element's text
    Xml,
    /// a segment of the URL path
    Path,
    UserAgent,
    Referer,
    /// a cookie's value
    Cookie,
    /// the whole `Cookie` header, which a CGI program gets as `HTTP_COOKIE`
    CookieHeader,
    /// a header the application reads (`X-Api-Version`), logged as is
    Header,
    /// `Accept-Language`, which frameworks parse and log
    AcceptLanguage,
}

pub(crate) const LOCS: [Loc; 12] = [
    Loc::Query,
    Loc::QueryString,
    Loc::Form,
    Loc::Json,
    Loc::Xml,
    Loc::Path,
    Loc::UserAgent,
    Loc::Referer,
    Loc::Cookie,
    Loc::CookieHeader,
    Loc::Header,
    Loc::AcceptLanguage,
];

/// `s` with what a client escapes in a URL escaped (the WAF decodes it again): white
/// space, quotes, brackets, `#`, `&`, `+` and non-ASCII. `%` is kept: it is the value's
/// own encoding.
fn url_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_graphic() && !b"\"#&+<>\\^`{|}".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `s` as a JSON string's content; a `\uXXXX` in it is the JSON escape it reads as.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.char_indices() {
        let rest = s.as_bytes().get(i + 1..).unwrap_or_default();
        let unicode = c == '\\'
            && rest.len() >= 5
            && rest[0] == b'u'
            && rest[1..5].iter().all(u8::is_ascii_hexdigit);
        match c {
            '"' => out.push_str("\\\""),
            '\\' if unicode => out.push(c),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The request's highest score with `value` at `loc`.
pub(crate) fn score(w: &Inspector, loc: Loc, value: &str) -> f64 {
    inspect(w, loc, value).max_score()
}

/// The request with `value` at `loc`, inspected.
pub(crate) fn inspect(w: &Inspector, loc: Loc, value: &str) -> Inspection {
    let mut target = "/app/search".to_string();
    let mut headers = vec![
        ("Host".to_string(), "shop.example".to_string()),
        ("Accept".to_string(), "*/*".to_string()),
    ];
    let (mut body, mut ct) = (String::new(), None);
    match loc {
        Loc::Query => target = format!("/app/search?lang=en&q={}", url_escape(value)),
        Loc::QueryString => target = format!("/cgi-bin/status.cgi?{}", url_escape(value)),
        Loc::Form => {
            body = format!("lang=en&q={}", url_escape(value));
            ct = Some("application/x-www-form-urlencoded");
        }
        Loc::Json => {
            body = format!(r#"{{"lang":"en","q":"{}"}}"#, json_escape(value));
            ct = Some("application/json");
        }
        Loc::Xml => {
            body = format!(
                r#"<?xml version="1.0"?><search><lang>en</lang><q>{}</q></search>"#,
                xml_escape(value)
            );
            ct = Some("application/xml");
        }
        Loc::Path => target = format!("/app/items/{}/view", url_escape(value)),
        Loc::UserAgent => headers.push(("User-Agent".to_string(), value.to_string())),
        Loc::Referer => headers.push(("Referer".to_string(), value.to_string())),
        Loc::Cookie => headers.push(("Cookie".to_string(), format!("sid={value}; theme=dark"))),
        Loc::CookieHeader => headers.push(("Cookie".to_string(), value.to_string())),
        Loc::Header => headers.push(("X-Api-Version".to_string(), value.to_string())),
        Loc::AcceptLanguage => headers.push(("Accept-Language".to_string(), value.to_string())),
    }
    if let Some(t) = ct {
        headers.push(("Content-Type".to_string(), t.to_string()));
    }
    w.inspect(&HttpRequest {
        path_and_query: &target,
        headers: &headers,
        content_type: ct,
        body: body.as_bytes(),
    })
}

pub(crate) fn pct(caught: usize, total: usize) -> f64 {
    100.0 * caught as f64 / total.max(1) as f64
}

/// Prints catch rates of `rows` (key, caught) grouped by key.
pub(crate) fn table(
    title: &str,
    rows: impl Iterator<Item = (String, bool)>,
) -> BTreeMap<String, (usize, usize)> {
    let mut by: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (k, caught) in rows {
        let e = by.entry(k).or_default();
        e.0 += caught as usize;
        e.1 += 1;
    }
    println!("\n{title}");
    for (k, (c, t)) in &by {
        println!("  {k:<18} {c:>6}/{t:<6} {:>6.1}%", pct(*c, *t));
    }
    by
}

/// Scores `items` on every core (thousands of requests take a while in a debug build),
/// keeping their order.
pub(crate) fn score_all<T: Sync>(
    items: &[T],
    f: impl Fn(&T) -> (String, bool) + Sync,
) -> Vec<(String, bool)> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = items.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk)
            .map(|part| {
                let f = &f;
                s.spawn(move || part.iter().map(f).collect::<Vec<_>>())
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("scoring thread"))
            .collect()
    })
}

/// xorshift64: a fixed sample of the product, the same on every run
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    pub(crate) fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}
