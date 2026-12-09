//! Scoring a value as a named query parameter, form field, JSON field or the end of the
//! URL path; the catch-rate tables; the fixed random sample; made-up names no list knows.

use std::collections::BTreeMap;

use pattern_guard_waf::{AttackClass, HttpRequest, Inspector};

pub(crate) const BLOCK: f64 = 7.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Loc {
    Query,
    Form,
    Json,
    Path,
}

/// The locations a parameter value is sent in.
pub(crate) const PARAMS: [Loc; 3] = [Loc::Query, Loc::Form, Loc::Json];

/// The request's highest score with `payload` (written as a client puts it in a URL:
/// percent-encoded where it needs to be) as the parameter `param` of a query string or a
/// form body, as a field of a JSON body (percent-decoded once: JSON carries the text
/// itself), or as the end of the URL path.
pub(crate) fn score(w: &Inspector, loc: Loc, param: &str, payload: &str) -> f64 {
    let (target, body, ct) = match loc {
        Loc::Query => (
            format!("/download?lang=en&{param}={payload}"),
            String::new(),
            None,
        ),
        Loc::Form => (
            "/download".to_string(),
            format!("lang=en&{param}={payload}"),
            Some("application/x-www-form-urlencoded"),
        ),
        Loc::Json => (
            "/api/download".to_string(),
            format!(
                r#"{{"lang":"en","{param}":{}}}"#,
                json_string(&pct_decode(payload))
            ),
            Some("application/json"),
        ),
        Loc::Path => (format!("/static/{payload}"), String::new(), None),
    };
    w.inspect(&HttpRequest {
        path_and_query: &target,
        headers: &[],
        content_type: ct,
        body: body.as_bytes(),
    })
    .max_score()
}

/// Whether a list already knows `target` (no climb, no prefix): a path-traversal finding
/// for it alone. The generators draw targets no list knows.
pub(crate) fn listed(w: &Inspector, target: &str) -> bool {
    w.inspect_value("query:file", target, true)
        .is_some_and(|f| f.class == AttackClass::PathTraversal)
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let hex = |c: u8| (c as char).to_digit(16);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn pct(caught: usize, total: usize) -> f64 {
    100.0 * caught as f64 / total.max(1) as f64
}

/// Prints the share of `rows` (key, hit) that hit, grouped by key.
pub(crate) fn table(
    title: &str,
    rows: impl Iterator<Item = (String, bool)>,
) -> BTreeMap<String, (usize, usize)> {
    let mut by: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (k, hit) in rows {
        let e = by.entry(k).or_default();
        e.0 += hit as usize;
        e.1 += 1;
    }
    println!("\n{title}");
    for (k, (c, t)) in &by {
        println!("  {k:<24} {c:>6}/{t:<6} {:>6.1}%", pct(*c, *t));
    }
    by
}

/// xorshift64: a fixed sample of a product, the same on every run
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

    /// A made-up name of two or three syllables (`vexqor`, `lunmipzel`): a file, user or
    /// service that no list of files names.
    pub(crate) fn name(&mut self) -> String {
        const SYLLABLES: [&str; 12] = [
            "vex", "qor", "lun", "dra", "mip", "zel", "kav", "tur", "bel", "nox", "fim", "gaw",
        ];
        let n = 2 + self.below(2);
        (0..n).map(|_| self.pick(&SYLLABLES)).collect()
    }
}
