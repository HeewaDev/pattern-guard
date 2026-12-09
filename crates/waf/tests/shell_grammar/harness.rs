//! A value written as a client puts it on the wire in a query parameter, a form field, a
//! JSON string or a cookie; the request's score; and the catch-rate tables.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pattern_guard_waf::{AttackClass, HttpRequest, Inspection, Inspector};

use crate::dims::Enc;

pub(crate) const BLOCK: f64 = 7.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Loc {
    Query,
    Form,
    Json,
    Cookie,
    /// the whole body, as text
    Body,
}

pub(crate) const LOCS: [Loc; 5] = [Loc::Query, Loc::Form, Loc::Json, Loc::Cookie, Loc::Body];

impl Enc {
    /// Whether a client encodes a value so in `loc` (JSON has no percent-encoding, and
    /// a form writes every space as `+` already).
    pub(crate) fn applies(self, loc: Loc) -> bool {
        match self {
            Enc::Client | Enc::Full => true,
            Enc::Double => !matches!(loc, Loc::Json | Loc::Body),
            Enc::Plus => matches!(loc, Loc::Query | Loc::Cookie),
        }
    }

    /// `v` encoded so for `loc`.
    pub(crate) fn write(self, loc: Loc, v: &str) -> String {
        if loc == Loc::Body {
            return v.to_string();
        }
        if loc == Loc::Json {
            return match self {
                Enc::Full => v.chars().fold(String::new(), |mut s, c| {
                    let _ = write!(s, "\\u{:04x}", c as u32);
                    s
                }),
                _ => json_escape(v),
            };
        }
        if self == Enc::Full {
            return v.bytes().fold(String::new(), |mut s, b| {
                let _ = write!(s, "%{b:02X}");
                s
            });
        }
        let mut out = String::new();
        for b in v.bytes() {
            let kept = b.is_ascii_alphanumeric()
                || match loc {
                    // RFC 3986 query characters, less the form delimiters
                    Loc::Query => b"-._~/:@!$'()*,;?".contains(&b),
                    // and a cookie's own delimiters
                    Loc::Cookie => b"-._~/:@!$'()*?".contains(&b),
                    Loc::Form | Loc::Json | Loc::Body => b"*-._".contains(&b),
                };
            if kept {
                out.push(b as char);
            } else if b == b' ' && (loc == Loc::Form || self == Enc::Plus) {
                out.push('+');
            } else if self == Enc::Double {
                out.push_str(&format!("%25{b:02X}"));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }
}

fn json_escape(v: &str) -> String {
    let mut out = String::new();
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// The request's highest score with `wire` (already encoded for `loc`) as the value of
/// a field named `host`, beside an ordinary one.
pub(crate) fn score(w: &Inspector, loc: Loc, wire: &str) -> f64 {
    inspect(w, loc, wire).max_score()
}

/// The command-injection finding of the request with `v` (raw) in `loc`, encoded as a
/// client does, if one blocks: its indicators.
pub(crate) fn command_block(w: &Inspector, loc: Loc, v: &str) -> Option<String> {
    inspect(w, loc, &Enc::Client.write(loc, v))
        .findings
        .iter()
        .filter(|f| f.class == AttackClass::CommandInjection && f.score >= BLOCK)
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .map(|f| f.indicators.join("+"))
}

/// The request with `wire` (encoded for `loc`) as the value of a field named `host`.
fn inspect(w: &Inspector, loc: Loc, wire: &str) -> Inspection {
    let (target, body, ct, headers) = match loc {
        Loc::Query => (
            format!("/tools/ping?count=3&host={wire}"),
            String::new(),
            None,
            vec![],
        ),
        Loc::Form => (
            "/tools/ping".to_string(),
            format!("count=3&host={wire}"),
            Some("application/x-www-form-urlencoded"),
            vec![],
        ),
        Loc::Json => (
            "/api/ping".to_string(),
            format!("{{\"count\":3,\"host\":\"{wire}\"}}"),
            Some("application/json"),
            vec![],
        ),
        Loc::Cookie => (
            "/tools/ping".to_string(),
            String::new(),
            None,
            vec![("cookie".to_string(), format!("lang=en; host={wire}"))],
        ),
        Loc::Body => (
            "/api/ping".to_string(),
            wire.to_string(),
            Some("text/plain;charset=UTF-8"),
            vec![],
        ),
    };
    w.inspect(&HttpRequest {
        path_and_query: &target,
        headers: &headers,
        content_type: ct,
        body: body.as_bytes(),
    })
}

/// `f` on every item, on every core: thousands of requests take a while in a debug build.
pub(crate) fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = items.len().div_ceil(threads).max(1);
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk)
            .map(|part| s.spawn(move || part.iter().map(f).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("scoring thread"))
            .collect()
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
        println!("  {k:<16} {c:>6}/{t:<6} {:>6.1}%", pct(*c, *t));
    }
    by
}
