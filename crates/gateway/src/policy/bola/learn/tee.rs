//! The response body passed on to the client while a copy is read for ids.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Frame, SizeHint};

use super::walk::{Landing, scan_in};
use crate::identity::Claim;
use crate::policy::bola::names::Namespaces;
use crate::policy::bola::store::{Counted, Limits, MAX_TEED_BYTES};
use crate::proxy::Body;
use crate::state::State;

/// Whether a response's body is JSON the learner can read.
pub fn learnable(headers: &hyper::HeaderMap) -> bool {
    let ct = crate::util::header_str(headers, "content-type").unwrap_or("");
    let enc = crate::util::header_str(headers, "content-encoding").unwrap_or("identity");
    ct.to_ascii_lowercase().contains("json") && enc.trim().eq_ignore_ascii_case("identity")
}

/// Where the learner records what it read.
pub struct Sink {
    pub state: Arc<State>,
    /// The configured namespaces, and where the response's ids land.
    pub names: Arc<Namespaces>,
    pub ctx: Landing,
    pub user: u64,
    pub limits: Limits,
    /// The ids may be learned (the request was no access to someone else's object and
    /// raised no signal); otherwise only an answer that names the user teaches.
    pub teaches: bool,
    /// The user's claim and the access the response answers, when that access counted
    /// as unowned: a response naming the user takes it back.
    pub vouch: Option<(Claim, Counted)>,
}

impl Sink {
    fn record(&self, body: &[u8]) {
        let claim = self.vouch.as_ref().map(|(c, _)| *c);
        let scan = scan_in(body, &self.names, &self.ctx, claim);
        let bola = &self.state.learned.bola;
        let vouched = self.vouch.as_ref().filter(|_| scan.names_user);
        if self.teaches || vouched.is_some() {
            bola.learn(self.user, &scan.ids, self.limits);
        }
        if let Some((_, counted)) = vouched {
            bola.vouch(self.user, counted, self.limits);
        }
    }
}

/// A response body passed through unchanged while its first `max` bytes are kept; when
/// it ends (or reaches `max`, or is dropped) the kept bytes are read for ids. The kept
/// bytes count against `MAX_TEED_BYTES` for all readers together; a frame that doesn't
/// fit ends the reading there.
pub struct Tee {
    inner: Body,
    buf: Vec<u8>,
    max: usize,
    sink: Option<Sink>,
    /// Bytes of `buf` reserved in `BolaState::teed`.
    held: usize,
}

impl Tee {
    pub fn new(inner: Body, max: usize, sink: Sink) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            max,
            sink: Some(sink),
            held: 0,
        }
    }

    /// Keeps `data` (up to `max`); false when the global budget has no room for it.
    fn keep(&mut self, data: &[u8]) -> bool {
        let Some(sink) = &self.sink else {
            return true;
        };
        let want = data.len().min(self.max.saturating_sub(self.buf.len()));
        if want == 0 {
            return true;
        }
        let teed = &sink.state.learned.bola.teed;
        if teed.fetch_add(want, Relaxed) + want > MAX_TEED_BYTES {
            teed.fetch_sub(want, Relaxed);
            sink.state.learned.bola.unread.fetch_add(1, Relaxed);
            return false;
        }
        self.held += want;
        self.buf.extend_from_slice(&data[..want]);
        true
    }

    fn release(&mut self) {
        if let Some(sink) = &self.sink {
            sink.state.learned.bola.teed.fetch_sub(self.held, Relaxed);
        }
        self.held = 0;
        self.buf = Vec::new();
    }

    fn finish(&mut self) {
        if let Some(sink) = &self.sink {
            sink.record(&self.buf);
        }
        self.release();
        self.sink = None;
    }
}

impl hyper::body::Body for Tee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if this.sink.is_some() {
                    let fits = frame.data_ref().is_none_or(|d| this.keep(d));
                    // before the last bytes go out, so the next request sees the ids
                    if !fits || this.buf.len() >= this.max || this.inner.is_end_stream() {
                        this.finish();
                    }
                }
            }
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => {
                this.release();
                this.sink = None;
            }
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // a client that went away still received a 2xx of its own
        self.finish();
    }
}
