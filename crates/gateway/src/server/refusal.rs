//! The refusal the connection-level limits send: plain text, and the connection closes.

use hyper::{Response, StatusCode, header};

use crate::proxy;

/// A plain-text refusal that closes the connection (the rest of the request was not
/// read, so the connection can't be reused).
fn refuse(status: StatusCode, msg: &'static str) -> Response<proxy::Body> {
    let mut r = Response::new(proxy::full(msg));
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(header::CONNECTION, "close".parse().unwrap());
    if matches!(
        status,
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS
    ) {
        h.insert(header::RETRY_AFTER, "1".parse().unwrap());
    }
    r
}

pub(super) fn refused(status: StatusCode, msg: &'static str) -> Box<Response<proxy::Body>> {
    Box::new(refuse(status, msg))
}
