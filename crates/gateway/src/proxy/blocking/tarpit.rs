//! `tarpit`: the uniform answer, its body dripped out over `tarpit_secs`.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use hyper::{Response, StatusCode};

use super::slot::Slot;
use super::uniform::uniform_body;
use crate::proxy::Body;
use crate::proxy::responses::respond;

/// The chunks a tarpitted body is dripped in.
const DRIPS: usize = 10;

/// The uniform body, a chunk at a time: headers (with the full `Content-Length`) go out
/// at once, the body over `total`.
struct Drip {
    rest: Bytes,
    chunk: usize,
    every: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
    _slot: Slot,
}

impl hyper::body::Body for Drip {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if this.rest.is_empty() {
            return Poll::Ready(None);
        }
        ready!(this.sleep.as_mut().poll(cx));
        let part = this.rest.split_to(this.chunk.min(this.rest.len()));
        let next = tokio::time::Instant::now() + this.every;
        this.sleep.as_mut().reset(next);
        Poll::Ready(Some(Ok(Frame::data(part))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.rest.len() as u64)
    }
}

pub(super) fn tarpit(
    h: &hyper::HeaderMap,
    id: &str,
    total: Duration,
    slot: Slot,
) -> Response<Body> {
    let (content_type, body) = uniform_body(h, id);
    let chunk = body.len().div_ceil(DRIPS).max(1);
    let every = total / DRIPS as u32;
    let drip = Drip {
        rest: Bytes::from(body),
        chunk,
        every,
        sleep: Box::pin(tokio::time::sleep(every)),
        _slot: slot,
    };
    let mut r = respond(StatusCode::FORBIDDEN, content_type, Bytes::new());
    *r.body_mut() = drip.boxed();
    r
}
