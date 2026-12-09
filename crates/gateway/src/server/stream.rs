//! The client's side of a connection: the write timeout against slow readers, and what
//! the connection has done so far, to count how its error ended it.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::observability::metrics::Metrics;

/// The client's side of a connection on the protected listener, closed when the client
/// takes none of the bytes waiting for it for `limits.write_timeout_secs` (a slow read:
/// the client keeps its connection, and the answer's buffers with it, by not reading).
///
/// It is about progress, not a deadline: the clock starts when a write has to wait
/// (`Pending`) and is stopped by any write the socket takes, so a slow download that
/// keeps moving is never cut, and an idle connection (keep-alive, a quiet WebSocket
/// tunnel) has no write waiting. It sits under TLS, so TLS records count as bytes.
/// Reads pass through untouched.
pub(crate) struct ClientStream<S> {
    inner: S,
    /// `None`: no limit (`write_timeout_secs = 0`).
    limit: Option<Duration>,
    /// The deadline of the write waiting now; kept between stalls to be reset.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// A write is waiting (and `timer` runs).
    waiting: bool,
    metrics: Arc<Metrics>,
    seen: Arc<Seen>,
}

/// What a connection has done so far, to tell a slowloris client from an idle one when
/// the header timeout closes it (hyper's `header_read_timeout` also runs while a
/// keep-alive connection waits for its next request).
#[derive(Default)]
pub(crate) struct Seen {
    /// Bytes have arrived (with `[tls]`: since the handshake).
    pub(super) read: std::sync::atomic::AtomicBool,
    /// A request's head was complete (it reached the service).
    served: std::sync::atomic::AtomicBool,
}

impl Seen {
    /// A request's head started but never finished: bytes came, but never a whole head.
    /// An idle keep-alive connection (a request was served) and one that never sent a
    /// byte (a browser's preconnect) are not that.
    fn partial_head(&self) -> bool {
        self.read.load(Relaxed) && !self.served.load(Relaxed)
    }

    pub(super) fn served(&self) {
        if !self.served.load(Relaxed) {
            self.served.store(true, Relaxed);
        }
    }

    /// The TLS handshake is done: what it read is not part of a head.
    pub(super) fn handshaken(&self) {
        self.read.store(false, Relaxed);
    }
}

/// Counts how a connection's error ended it (`requests_rejected_total{reason=...}`): a
/// request the HTTP/1.1 parser refused (`bad_request`: hyper has answered it 400, 414 or
/// 431 itself, and there is no request to log), or the header timeout with part of a head
/// (`header_timeout`). A client that goes away is not counted.
pub(super) fn count_connection_error(metrics: &Metrics, seen: &Seen, e: &hyper::Error) {
    if e.is_parse() {
        metrics.rejected_bad_request.fetch_add(1, Relaxed);
    } else if e.is_timeout() && seen.partial_head() {
        metrics.rejected_header_timeout.fetch_add(1, Relaxed);
    }
}

impl<S> ClientStream<S> {
    pub(crate) fn new(inner: S, limit: Option<Duration>, metrics: Arc<Metrics>) -> Self {
        Self {
            inner,
            limit,
            timer: None,
            waiting: false,
            metrics,
            seen: Arc::default(),
        }
    }

    /// What the connection has done, shared with its service.
    pub(super) fn seen(&self) -> Arc<Seen> {
        self.seen.clone()
    }

    /// What a write polled: taken (or failed), the clock stops; waiting, see [`Self::wait`].
    fn written(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if polled.is_ready() {
            self.waiting = false;
            return polled;
        }
        self.wait(cx)
    }

    /// What a flush or shutdown polled: it moves no bytes of its own, so it never stops
    /// the clock, and never starts it either (a clock only a write can stop, started by
    /// a flush that then completes, would still be running at the next stalled write,
    /// however much later). While a write is waiting it is held to the same deadline.
    fn flushed(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<()>>,
    ) -> Poll<io::Result<()>> {
        if polled.is_ready() || !self.waiting {
            return polled;
        }
        self.wait(cx)
    }

    /// A write is waiting for the client: starts the clock if it isn't running; past the
    /// limit, fails the write with `TimedOut` (which closes the connection) and counts it.
    fn wait<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        let Some(limit) = self.limit else {
            return Poll::Pending;
        };
        if !self.waiting {
            let deadline = tokio::time::Instant::now() + limit;
            match &mut self.timer {
                Some(t) => t.as_mut().reset(deadline),
                None => self.timer = Some(Box::pin(tokio::time::sleep_until(deadline))),
            }
            self.waiting = true;
        }
        // polled with `cx`, so the task wakes at the deadline even if the socket doesn't
        let expired = (self.timer.as_mut()).is_some_and(|t| t.as_mut().poll(cx).is_ready());
        if !expired {
            return Poll::Pending;
        }
        self.waiting = false;
        self.metrics.rejected_write_timeout.fetch_add(1, Relaxed);
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the client took no bytes for limits.write_timeout_secs",
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if buf.filled().len() > before && !this.seen.read.load(Relaxed) {
            this.seen.read.store(true, Relaxed);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.written(cx, polled)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.written(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_flush(cx);
        this.flushed(cx, polled)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.flushed(cx, polled)
    }
}
