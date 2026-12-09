//! Response sampling: which responses are classified, and the body that copies their
//! start as it passes.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::HeaderMap;

use super::labels::classify_json;
use crate::config::GatewayConfig;
use crate::observability::apispec::ApiSpec;
use crate::observability::inventory::Inventory;
use crate::observability::metrics::Metrics;
use crate::state::State;

/// Responses buffered or being classified at once, at most (each holds at most
/// `response_inspection.max_bytes`); beyond it, responses aren't sampled.
const MAX_BUSY: usize = 64;

/// Picks the responses to classify (`[api] classify_one_in`).
pub struct Classifier {
    one_in: u64,
    seen: AtomicU64,
    busy: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl Classifier {
    /// `None` when `[api] classify_one_in` is 0.
    pub fn new(cfg: &GatewayConfig) -> Option<Self> {
        (cfg.api.classify_one_in > 0).then(|| Self {
            one_in: cfg.api.classify_one_in,
            seen: AtomicU64::new(0),
            busy: Arc::new(AtomicUsize::new(0)),
            max_bytes: cfg.response_inspection.max_bytes.max(1024),
        })
    }

    /// Whether to classify the response to this request (1 in `one_in`, while fewer than
    /// `MAX_BUSY` are in progress). An unsampled request costs one atomic increment.
    pub(crate) fn sample(
        &self,
        state: &State,
        spec: Option<&ApiSpec>,
        method: &str,
        path_q: &str,
    ) -> Option<Sample> {
        if self.seen.fetch_add(1, Relaxed) % self.one_in != 0 {
            return None;
        }
        if self.busy.fetch_add(1, Relaxed) >= MAX_BUSY {
            self.busy.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Sample {
            inventory: state.learned.inventory.clone(),
            metrics: state.runtime.metrics.clone(),
            route: state.learned.inventory.route_of(method, path_q, spec),
            max_bytes: self.max_bytes,
            busy: self.busy.clone(),
        })
    }
}

/// A response picked for classification.
pub(crate) struct Sample {
    inventory: Arc<Inventory>,
    metrics: Arc<Metrics>,
    route: String,
    max_bytes: usize,
    busy: Arc<AtomicUsize>,
}

impl Drop for Sample {
    fn drop(&mut self) {
        self.busy.fetch_sub(1, Relaxed);
    }
}

impl Sample {
    /// A JSON response the gateway can read (not compressed).
    pub(crate) fn wants(h: &HeaderMap) -> bool {
        let json = h
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
        let encoded = h
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|e| !e.eq_ignore_ascii_case("identity"));
        json && !encoded
    }

    /// Classifies `body` (cut to `max_bytes`) on a blocking thread and labels the route.
    pub(crate) fn finish(self, body: Bytes) {
        let body = body.slice(..body.len().min(self.max_bytes));
        // detached: nothing waits for it; the `Sample` it owns frees its slot when done
        // (outside a runtime, at shutdown, it is dropped unclassified)
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            drop(rt.spawn_blocking(move || {
                let bits = classify_json(&body);
                self.inventory.label(&self.route, bits);
                self.metrics.inc_classified(bits);
            }));
        }
    }

    /// The upstream body, passed on frame by frame as it arrives while its first
    /// `max_bytes` are copied; classified once they are in or the body ends.
    pub(crate) fn tee(self, body: Incoming) -> Tee {
        Tee {
            inner: body,
            buf: Vec::new(),
            sample: Some(self),
        }
    }
}

/// See [`Sample::tee`].
pub(crate) struct Tee {
    inner: Incoming,
    buf: Vec<u8>,
    sample: Option<Sample>,
}

impl Tee {
    fn finish(&mut self) {
        if let Some(s) = self.sample.take() {
            s.finish(Bytes::from(std::mem::take(&mut self.buf)));
        }
    }
}

/// A response cut short (the client went away) is classified as far as it got.
impl Drop for Tee {
    fn drop(&mut self) {
        self.finish();
    }
}

impl Body for Tee {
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
                if let (Some(data), Some(s)) = (frame.data_ref(), &this.sample) {
                    let room = s.max_bytes.saturating_sub(this.buf.len());
                    this.buf.extend_from_slice(&data[..data.len().min(room)]);
                    // hyper stops polling a body that says it has ended
                    if this.buf.len() >= s.max_bytes || this.inner.is_end_stream() {
                        this.finish();
                    }
                }
            }
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => this.sample = None, // a broken body isn't classified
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
