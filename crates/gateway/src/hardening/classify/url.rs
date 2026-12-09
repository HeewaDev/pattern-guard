//! Masking a request target: path segments and query values, percent-encoded again.

use std::borrow::Cow;

use super::mask::{Ctx, mask_secret, mask_value};
use crate::util::form_decode;

/// A masked value percent-encoded for its place in a request target, so that masking
/// never changes the structure of the URL: everything but unreserved characters and the
/// harmless `* @ : ! $ ' ( ) ,` is encoded (`&`, `=`, `+`, `;`, `#`, `?`, `/`, `%`, controls,
/// non-ASCII). A space is `+` in a query, `%20` in a path.
fn encode(v: &str, query: bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(v.len() + 8);
    for b in v.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'*'
            | b'@'
            | b':'
            | b'!'
            | b'$'
            | b'\''
            | b'('
            | b')'
            | b',' => out.push(b as char),
            b' ' if query => out.push('+'),
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// A request target (`/path?query`) for the log: query values masked by their name and
/// look, path segments by their look (and a token after a credential segment such as
/// `/reset/`). A masked value is percent-encoded again, so the logged URL has the same
/// parameters and segments as the one received; everything else is logged as received.
pub fn mask_url(pq: &str) -> Cow<'_, str> {
    let (path, query) = match pq.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (pq, None),
    };
    let mut changed = false;
    let mut out = String::with_capacity(pq.len());
    let mut prev = "";
    // Past `/webhooks/` or `/hooks/` a secret may sit any number of segments further on
    // (`/webhooks/<provider>/<secret>`): the address is the credential, wherever it is.
    let mut hook = false;
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        // a `;jsessionid=<id>` path parameter (servlet URL rewriting)
        const JSESSIONID: &str = ";jsessionid=";
        if let Some(at) = seg.to_ascii_lowercase().find(JSESSIONID) {
            let start = at + JSESSIONID.len();
            let end = seg[start..].find(';').map_or(seg.len(), |e| start + e);
            if end > start {
                out.push_str(&seg[..start]);
                out.push_str(&mask_secret(&seg[start..end]));
                out.push_str(&seg[end..]);
                changed = true;
                prev = seg;
                continue;
            }
        }
        let decoded = if seg.contains('%') {
            Cow::Owned(form_decode(&seg.replace('+', "%2B")))
        } else {
            Cow::Borrowed(seg)
        };
        let masked = mask_value(&form_decode(prev), &decoded, Ctx::Segment)
            .or_else(|| mask_value("webhooks", &decoded, Ctx::Segment).filter(|_| hook));
        match masked {
            Some(m) => {
                out.push_str(&encode(&m, false));
                changed = true;
            }
            None => out.push_str(seg),
        }
        hook |= ["hooks", "webhooks"]
            .iter()
            .any(|h| decoded.eq_ignore_ascii_case(h));
        prev = seg;
    }
    if let Some(q) = query {
        out.push('?');
        for (i, pair) in q.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (Some(k), v),
                None => (None, pair),
            };
            if let Some(k) = k {
                out.push_str(k);
                out.push('=');
            }
            let name = k.map(form_decode).unwrap_or_default();
            match mask_value(&name, &form_decode(v), Ctx::Field) {
                Some(m) => {
                    out.push_str(&encode(&m, true));
                    changed = true;
                }
                None => out.push_str(v),
            }
        }
    }
    if changed { out.into() } else { pq.into() }
}
