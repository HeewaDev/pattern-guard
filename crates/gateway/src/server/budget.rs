//! The global budgets of buffered bytes: request bodies being read for inspection, and
//! answers read before they are passed on, each reserved against its own limit and given
//! back when the bytes are gone.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Frame, SizeHint};

use crate::observability::metrics::Metrics;

/// The buffered bytes a [`BodyReservation`] counts, each kind against its own budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Buffered {
    /// Request bodies: `limits.max_buffered_body_bytes`, `Metrics::buffered_body_bytes`.
    Requests,
    /// Answers read before they are passed on (`[response_inspection]`,
    /// `[exploit_detection]`, `[deception]`): `limits.max_buffered_response_bytes`,
    /// `Metrics::buffered_response_bytes`.
    Responses,
}

/// Body bytes reserved against a global budget (`None`: unlimited); released when
/// dropped (keep it alive as long as the buffered bytes are).
pub(crate) struct BodyReservation {
    metrics: Arc<Metrics>,
    buffered: Buffered,
    budget: Option<u64>,
    bytes: u64,
}

impl BodyReservation {
    pub(crate) fn new(metrics: Arc<Metrics>, buffered: Buffered, budget: Option<usize>) -> Self {
        Self {
            metrics,
            buffered,
            budget: budget.map(|b| b as u64),
            bytes: 0,
        }
    }

    fn counter(&self) -> &AtomicU64 {
        match self.buffered {
            Buffered::Requests => &self.metrics.buffered_body_bytes,
            Buffered::Responses => &self.metrics.buffered_response_bytes,
        }
    }

    /// Reserves `n` more bytes unless that would take the total over the budget.
    pub(crate) fn try_reserve(&mut self, n: u64) -> bool {
        let counter = self.counter();
        let before = counter.fetch_add(n, Relaxed);
        if self.budget.is_some_and(|b| before + n > b) {
            counter.fetch_sub(n, Relaxed);
            return false;
        }
        self.bytes += n;
        true
    }
}

impl Drop for BodyReservation {
    fn drop(&mut self) {
        self.counter().fetch_sub(self.bytes, Relaxed);
    }
}

/// An answer's body that holds the reservation of the bytes read ahead for it until they
/// have been handed on (its first bytes, as many as were reserved), the body ends or
/// fails, or it is dropped (the client went away).
pub(crate) struct Held<B> {
    inner: B,
    held: Option<BodyReservation>,
    left: u64,
}

impl<B> Held<B> {
    pub(crate) fn new(inner: B, held: BodyReservation) -> Self {
        let left = held.bytes;
        Self {
            inner,
            held: (left > 0).then_some(held),
            left,
        }
    }
}

impl<B> hyper::body::Body for Held<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if this.held.is_some() {
            let handed_on = match &polled {
                Poll::Ready(Some(Ok(frame))) => {
                    let n = frame.data_ref().map_or(0, |d| d.len() as u64);
                    this.left = this.left.saturating_sub(n);
                    this.left == 0 || this.inner.is_end_stream()
                }
                Poll::Ready(_) => true,
                Poll::Pending => false,
            };
            if handed_on {
                this.held = None;
            }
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
