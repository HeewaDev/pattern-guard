//! Scoring a value as a query parameter, a form field or the end of the URL path, and
//! the catch-rate tables.

use std::collections::BTreeMap;

use pattern_guard_waf::{HttpRequest, Inspector};

pub(crate) const BLOCK: f64 = 7.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Loc {
    Query,
    Form,
    Path,
}

pub(crate) const LOCS: [Loc; 3] = [Loc::Query, Loc::Form, Loc::Path];

/// The request's highest score with `payload` as a query parameter, a form field or the
/// end of the URL path, written as a client puts it on the wire.
pub(crate) fn score(w: &Inspector, loc: Loc, payload: &str) -> f64 {
    let (target, body, ct) = match loc {
        Loc::Query => (
            format!("/download?lang=en&file={payload}"),
            String::new(),
            None,
        ),
        Loc::Form => (
            "/download".to_string(),
            format!("lang=en&file={payload}"),
            Some("application/x-www-form-urlencoded"),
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
