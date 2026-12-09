//! `fake_success`: a plausible 200, an empty page or an empty JSON value.

use hyper::http::request::Parts;
use hyper::{Method, Response, StatusCode};

use crate::proxy::Body;
use crate::proxy::responses::{respond, wants_html};
use crate::state::Compiled;

/// The empty page `fake_success` answers browsers with.
const FAKE_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title></title></head><body></body></html>";

/// Whether a `GET` asks for what looks like a collection (`/api/orders`, not
/// `/api/orders/17` or `/api/me`): the last path segment is a plural word.
pub(super) fn collection(parts: &Parts) -> bool {
    let last = parts.uri.path().trim_end_matches('/').rsplit('/').next();
    parts.method == Method::GET
        && last.is_some_and(|s| {
            s.len() > 1
                && s.ends_with('s')
                && s.bytes()
                    .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
        })
}

pub(super) fn fake_success(c: &Compiled, parts: &Parts) -> Response<Body> {
    let mut r = if wants_html(&parts.headers) {
        respond(StatusCode::OK, "text/html; charset=utf-8", FAKE_PAGE)
    } else {
        let body = if collection(parts) { "[]" } else { "{}" };
        respond(StatusCode::OK, "application/json", body)
    };
    c.security_headers.apply(r.headers_mut());
    r
}
