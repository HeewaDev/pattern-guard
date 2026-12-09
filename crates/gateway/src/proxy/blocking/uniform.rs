//! `uniform`: the same 403 for every block, whatever the layer and the request id.

use hyper::{Response, StatusCode};

use crate::proxy::Body;
use crate::proxy::responses::{block_body, respond};

/// The longest request id (`<hex secs>-<hex counter>`, two `u64`s): uniform bodies are
/// padded to it, so their length never depends on the id.
pub(super) const MAX_ID: usize = 33;

/// The same 403 for every block: the block page (HTML or JSON by `Accept`), padded so
/// its length doesn't depend on the request id.
pub(super) fn uniform_body(h: &hyper::HeaderMap, id: &str) -> (&'static str, String) {
    let (content_type, mut body) = block_body(h, id);
    body.extend(std::iter::repeat_n(' ', MAX_ID.saturating_sub(id.len())));
    (content_type, body)
}

pub(super) fn uniform(h: &hyper::HeaderMap, id: &str) -> Response<Body> {
    let (content_type, body) = uniform_body(h, id);
    respond(StatusCode::FORBIDDEN, content_type, body)
}
