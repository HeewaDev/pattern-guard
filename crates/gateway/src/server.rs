//! Connection-level protection: the accept loop for the protected listener (per-IP
//! connection cap with trusted proxies exempt, kept by a WebSocket tunnel for its life,
//! header-read timeout against slowloris, with `[tls]` also on the handshake and the
//! start of the first request, HTTP/2 keep-alive pings, write timeout against slow
//! readers ([`ClientStream`]), one task per connection, stopped by the graceful shutdown
//! in `shutdown.rs`), the
//! in-flight request cap per resolved client IP, and the
//! request-body reader (minimum rate / stall timeout, global budget for buffered body
//! bytes). The global budget for answers read before they are passed on
//! ([`Buffered::Responses`], [`Held`]) works the same way.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;

use crate::ipnet::{any_contains, normalize};
use crate::observability::metrics::Metrics;
use crate::proxy;
use crate::shutdown::{self, Token};
use crate::state::{Compiled, State};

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
    read: std::sync::atomic::AtomicBool,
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

    fn served(&self) {
        if !self.served.load(Relaxed) {
            self.served.store(true, Relaxed);
        }
    }

    /// The TLS handshake is done: what it read is not part of a head.
    fn handshaken(&self) {
        self.read.store(false, Relaxed);
    }
}

/// Counts how a connection's error ended it (`requests_rejected_total{reason=...}`): a
/// request the HTTP/1.1 parser refused (`bad_request`: hyper has answered it 400, 414 or
/// 431 itself, and there is no request to log), or the header timeout with part of a head
/// (`header_timeout`). A client that goes away is not counted.
fn count_connection_error(metrics: &Metrics, seen: &Seen, e: &hyper::Error) {
    if e.is_parse() {
        metrics.rejected_bad_request.fetch_add(1, Relaxed);
    } else if e.is_timeout() && seen.partial_head() {
        metrics.rejected_header_timeout.fetch_add(1, Relaxed);
    }
}

/// The HTTP/2 connection preface (RFC 9113, section 3.4).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Reads the start of a TLS connection's first request into `start`, as hyper's protocol
/// detection would: the whole HTTP/2 preface, or up to the first byte that shows it isn't
/// one (an HTTP/1.1 request line, whose head hyper then reads under its own header
/// timeout), or until the client closes. Run under the header timeout: hyper's detection
/// has none, so a client that sent nothing after the handshake, or half a preface, kept
/// its connection until it closed it.
async fn read_start<S: AsyncRead + Unpin>(stream: &mut S, start: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0u8; H2_PREFACE.len()];
    while start.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(start) {
        let n = stream
            .read(&mut buf[..H2_PREFACE.len() - start.len()])
            .await?;
        if n == 0 {
            break;
        }
        start.extend_from_slice(&buf[..n]);
    }
    Ok(())
}

/// Whether a request body failed because the client broke its HTTP/1.1 framing (a chunk
/// size that isn't hex, a chunk without its line end): hyper reports those as
/// `InvalidData` / `InvalidInput`. A client gone mid-body (`UnexpectedEof`, a reset) is
/// not that, nor is an HTTP/2 stream error (no I/O error behind it).
fn broken_framing(e: &hyper::Error) -> bool {
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        if let Some(io) = c.downcast_ref::<io::Error>() {
            return matches!(
                io.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
            );
        }
        cause = c.source();
    }
    false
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
    fn seen(&self) -> Arc<Seen> {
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

fn refused(status: StatusCode, msg: &'static str) -> Box<Response<proxy::Body>> {
    Box::new(refuse(status, msg))
}

/// Reads the whole request body for inspection, or returns the response to send instead:
///
/// - **413** over `max_body_bytes` (checked against `Content-Length` before reading);
/// - **408** when the body doesn't keep arriving: every `body_read_timeout_secs` period
///   must bring `body_min_bytes_per_sec × body_read_timeout_secs` bytes or the end of the
///   body (a trickle of a few bytes per second, or a client that stops sending);
/// - **503** when buffering it would take all bodies being buffered over
///   `max_buffered_body_bytes` (reserved frame by frame, so a stalled upload holds only
///   what it has sent);
/// - **400** when the client breaks the body framing (counted) or disconnects (not
///   counted: nobody is left to refuse).
///
/// The returned reservation must live as long as the body bytes.
pub(crate) async fn read_body(
    state: &State,
    c: &Compiled,
    mut body: Incoming,
) -> Result<(Bytes, BodyReservation), Box<Response<proxy::Body>>> {
    let metrics = &state.runtime.metrics;
    let max = c.cfg.max_body_bytes;
    if body.size_hint().lower() > max as u64 {
        metrics.body_too_large.fetch_add(1, Relaxed);
        return Err(refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    }
    let lim = &c.cfg.limits;
    let period = Duration::from_secs(lim.body_read_timeout_secs.max(1));
    let per_period = lim.body_min_bytes_per_sec.saturating_mul(period.as_secs());
    let mut reservation =
        BodyReservation::new(metrics.clone(), Buffered::Requests, c.cfg.body_budget());
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut total = 0usize;
    let mut deadline = tokio::time::Instant::now() + period;
    let mut this_period = 0u64;
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => {
                metrics.rejected_body_timeout.fetch_add(1, Relaxed);
                return Err(refused(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body too slow",
                ));
            }
            Ok(None) => break,
            Ok(Some(Err(e))) => {
                if broken_framing(&e) {
                    metrics.rejected_bad_body.fetch_add(1, Relaxed);
                }
                return Err(refused(StatusCode::BAD_REQUEST, "bad request body"));
            }
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue; // trailers
        };
        total += data.len();
        if total > max {
            metrics.body_too_large.fetch_add(1, Relaxed);
            return Err(refused(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }
        if !reservation.try_reserve(data.len() as u64) {
            metrics.rejected_body_budget.fetch_add(1, Relaxed);
            return Err(refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many request bodies in progress, retry shortly",
            ));
        }
        this_period += data.len() as u64;
        if this_period >= per_period {
            this_period = 0;
            deadline = tokio::time::Instant::now() + period;
        }
        chunks.push(data);
    }
    let body = match chunks.len() {
        0 => Bytes::new(),
        1 => chunks.pop().unwrap_or_default(),
        _ => {
            let mut b = BytesMut::with_capacity(total);
            for c in chunks {
                b.extend_from_slice(&c);
            }
            b.freeze()
        }
    };
    Ok((body, reservation))
}

/// Which per-IP count a [`Slot`] holds.
#[derive(Clone, Copy)]
enum Count {
    /// Open connections per peer address (`Runtime::conns`).
    Connections,
    /// Requests being handled per resolved client address (`Runtime::in_flight`).
    InFlight,
}

/// One unit of a per-IP count, given back on drop. A map entry exists only while its
/// count is above zero, so the maps are bounded by the connections that are open.
struct Slot {
    state: Arc<State>,
    ip: IpAddr,
    count: Count,
}

fn counts(state: &State, count: Count) -> &std::sync::Mutex<HashMap<IpAddr, u32>> {
    match count {
        Count::Connections => &state.runtime.conns,
        Count::InFlight => &state.runtime.in_flight,
    }
}

impl Slot {
    /// Takes a slot for `ip` unless it already holds `limit`.
    fn acquire(state: &Arc<State>, ip: IpAddr, count: Count, limit: u32) -> Option<Slot> {
        let mut g = counts(state, count)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let c = g.entry(ip).or_default();
        if *c >= limit {
            if *c == 0 {
                g.remove(&ip);
            }
            return None;
        }
        *c += 1;
        Some(Slot {
            state: state.clone(),
            ip,
            count,
        })
    }
}

/// A connection's slot of `limits.max_connections_per_ip`, given back when the last copy
/// is dropped. Each request of the connection carries a copy in its extensions, so a
/// WebSocket tunnel (`proxy/tunnel.rs`) keeps the slot for its whole life: hyper ends the
/// connection's task when it hands the connection over to the tunnel.
#[derive(Clone)]
pub(crate) struct ConnectionSlot {
    _slot: Arc<Slot>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = counts(&self.state, self.count)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                g.remove(&self.ip);
            }
        }
    }
}

/// Admits a request under `limits.max_requests_in_flight_per_ip`, counted per
/// **resolved** client IP (after `client_ip.trusted_proxies`), so it also bounds a
/// single client behind a CDN or load balancer, where the per-peer connection cap
/// doesn't apply. The allow list is exempt. Over the cap: 429 with `Retry-After: 1`.
fn admit(
    state: &Arc<State>,
    c: &Compiled,
    peer: IpAddr,
    headers: &hyper::HeaderMap,
) -> Result<Option<Slot>, Box<Response<proxy::Body>>> {
    let limit = c.cfg.limits.max_requests_in_flight_per_ip;
    if limit == 0 {
        return Ok(None);
    }
    let ip = proxy::client_ip(c, peer, headers);
    if any_contains(&c.allow, ip) {
        return Ok(None);
    }
    match Slot::acquire(state, ip, Count::InFlight, limit) {
        Some(slot) => Ok(Some(slot)),
        None => {
            state
                .runtime
                .metrics
                .rejected_in_flight
                .fetch_add(1, Relaxed);
            Err(refused(
                StatusCode::TOO_MANY_REQUESTS,
                "too many concurrent requests",
            ))
        }
    }
}

/// One request: the admission checks, then `proxy::handle`. `fp`: the connection's TLS
/// fingerprint (`[tls]`); `slot`: its per-IP connection slot, for a tunnel to keep. An
/// HTTP/2 request names its host in `:authority`: it becomes the `Host` header, as
/// HTTP/1.1 sends it, for every layer and the upstream.
async fn serve_request(
    st: Arc<State>,
    peer: std::net::SocketAddr,
    mut req: hyper::Request<Incoming>,
    fp: Option<crate::tls::Fingerprint>,
    slot: Option<ConnectionSlot>,
) -> Result<Response<proxy::Body>, std::convert::Infallible> {
    if let Some(f) = fp {
        req.extensions_mut().insert(f);
    }
    if let Some(s) = slot {
        req.extensions_mut().insert(s);
    }
    if !req.headers().contains_key(header::HOST) {
        let host = (req.uri().authority())
            .and_then(|a| hyper::header::HeaderValue::from_str(a.as_str()).ok());
        if let Some(h) = host {
            req.headers_mut().insert(header::HOST, h);
        }
    }
    // the config when the head arrived: admission and the body-read limits
    // (proxy::handle takes the current one once the body is in)
    let c = st.compiled();
    // held until the response head is ready (body read, inspection, upstream)
    let _slot = match admit(&st, &c, peer.ip(), req.headers()) {
        Ok(slot) => slot,
        Err(refusal) => return Ok(*refusal),
    };
    guarded(&st, proxy::handle(st.clone(), c, peer, req)).await
}

/// Runs a request's handling; if it panics (a bug), the client gets a 503 instead of a
/// dropped connection, and the failure is counted and logged: the gateway fails closed,
/// visibly. (Failing open isn't possible here: the request is consumed. Route around the
/// gateway in front of it for that, see DEPLOYMENT.md.)
async fn guarded<F>(
    st: &State,
    handling: F,
) -> Result<Response<proxy::Body>, std::convert::Infallible>
where
    F: std::future::Future<Output = Result<Response<proxy::Body>, std::convert::Infallible>>,
{
    use futures_util::FutureExt;
    match std::panic::AssertUnwindSafe(handling).catch_unwind().await {
        Ok(r) => r,
        Err(_) => {
            st.runtime
                .metrics
                .internal_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            eprintln!(
                "pattern-guard-gateway: a request failed inside the gateway (see the panic above); answered 503"
            );
            Ok(crate::proxy::responses::respond(
                hyper::StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                "Service temporarily unavailable",
            ))
        }
    }
}

/// The `[authz]` listener: decisions for a proxy that asks first (nginx `auth_request`,
/// Envoy `ext_authz`). Plain HTTP/1.1; each check is rewritten into the request it asks
/// about (`proxy::authz::rewrite`) and judged by `proxy::handle`, which answers instead of
/// forwarding. Runs until `token` drains.
pub(crate) async fn serve_authz_until(state: Arc<State>, listener: TcpListener, mut token: Token) {
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = token.draining() => return,
        };
        let Ok((stream, peer)) = accepted else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let st = state.clone();
        let c = state.compiled();
        let header_timeout = Duration::from_secs(c.cfg.limits.header_read_timeout_secs.max(1));
        let conn_token = token.child();
        tokio::spawn(async move {
            let svc = service_fn(move |mut req: hyper::Request<Incoming>| {
                let st = st.clone();
                async move {
                    let c = st.compiled();
                    if let Err(refused) = proxy::authz::rewrite(&c.cfg.authz, &mut req) {
                        return Ok(*refused);
                    }
                    serve_request(st, peer, req, None, None).await
                }
            });
            let mut b = http1::Builder::new();
            b.timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .keep_alive(true);
            let conn = b.serve_connection(TokioIo::new(stream), svc);
            shutdown::serve_conn(conn, conn_token, |c| c.graceful_shutdown()).await;
        });
    }
}

/// Accept loop for the protected listener. Runs forever (accept errors are retried).
pub async fn serve(state: Arc<State>, listener: TcpListener) {
    serve_until(state, listener, Token::never()).await
}

/// The accept loop. Returns, closing the listener, when the shutdown starts; the
/// connections then finish under `token`'s children (see `shutdown`).
pub(crate) async fn serve_until(state: Arc<State>, listener: TcpListener, mut token: Token) {
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = token.draining() => return,
        };
        let (stream, peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                eprintln!("pattern-guard-gateway: accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let pip = normalize(peer.ip());
        // connection settings come from the config current when it was accepted
        let c = state.compiled();
        let limit = c.cfg.limits.max_connections_per_ip;
        let slot = if limit > 0 && !any_contains(&c.trusted, pip) {
            match Slot::acquire(&state, pip, Count::Connections, limit) {
                Some(slot) => Some(ConnectionSlot {
                    _slot: Arc::new(slot),
                }),
                None => {
                    state
                        .runtime
                        .metrics
                        .connections_rejected
                        .fetch_add(1, Relaxed);
                    continue; // drop the stream
                }
            }
        } else {
            None
        };
        let st = state.clone();
        let header_timeout = Duration::from_secs(c.cfg.limits.header_read_timeout_secs.max(1));
        let write_timeout = (c.cfg.limits.write_timeout_secs > 0)
            .then(|| Duration::from_secs(c.cfg.limits.write_timeout_secs));
        let metrics = state.runtime.metrics.clone();
        let stream = ClientStream::new(stream, write_timeout, metrics.clone());
        let seen = stream.seen();
        let conn_token = token.child();
        let tls = c.tls.clone();
        // the connection's JA4 is the client fingerprint unless a trusted proxy sends one
        let use_ja4 = c.cfg.tls.ja4 && c.cfg.client_ip.fingerprint_header.is_none();
        // `slot` is held by the task (the TLS handshake included), then by the service and
        // each request, and by a tunnel for as long as it lives
        tokio::spawn(async move {
            let served = seen.clone();
            let Some(tls) = tls else {
                let svc = service_fn(move |req| {
                    served.served();
                    serve_request(st.clone(), peer, req, None, slot.clone())
                });
                let mut b = http1::Builder::new();
                b.timer(TokioTimer::new())
                    .header_read_timeout(header_timeout)
                    .keep_alive(true);
                // upgrades: `[websocket]` tunnels (proxy/tunnel.rs); without one, none
                let conn = b
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades();
                let ended = shutdown::serve_conn(conn, conn_token, |c| c.graceful_shutdown());
                if let Some(Err(e)) = ended.await {
                    count_connection_error(&metrics, &seen, &e);
                }
                return;
            };
            // `[tls]`: the ClientHello is read and fingerprinted, then replayed into the
            // handshake; both within the header timeout (a slow handshake is dropped)
            let mut stream = stream;
            let read = crate::tls::read_client_hello(&mut stream);
            let Ok(Ok((hello, ja4))) = tokio::time::timeout(header_timeout, read).await else {
                return;
            };
            let accept = tokio_rustls::TlsAcceptor::from(tls)
                .accept(crate::tls::Prefixed::new(hello, stream));
            let Ok(Ok(mut stream)) = tokio::time::timeout(header_timeout, accept).await else {
                st.runtime
                    .metrics
                    .tls_handshake_failures
                    .fetch_add(1, Relaxed);
                return;
            };
            seen.handshaken();
            // then the start of the first request, within the header timeout too (hyper's
            // protocol detection waits for it for ever); it is replayed to hyper
            let mut start = Vec::new();
            let read = tokio::time::timeout(header_timeout, read_start(&mut stream, &mut start));
            match read.await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return,
                Err(_) => {
                    // half a preface is part of a head; a silent connection is not counted
                    if !start.is_empty() {
                        metrics.rejected_header_timeout.fetch_add(1, Relaxed);
                    }
                    return;
                }
            }
            // the start can come in the same socket read as the handshake's last bytes:
            // rustls then holds it, and no later read marks it; it is part of a head too
            if !start.is_empty() {
                seen.read.store(true, Relaxed);
            }
            let stream = crate::tls::Prefixed::new(start, stream);
            let fp = ja4
                .filter(|_| use_ja4)
                .map(|j| crate::tls::Fingerprint(j.into()));
            let svc = service_fn(move |req| {
                served.served();
                serve_request(st.clone(), peer, req, fp.clone(), slot.clone())
            });
            let mut b = auto::Builder::new(TokioExecutor::new());
            b.http1()
                .timer(TokioTimer::new())
                .header_read_timeout(header_timeout)
                .keep_alive(true);
            let mut h2 = b.http2();
            h2.timer(TokioTimer::new());
            // HTTP/2 has no header timeout: a connection without a new request (or body
            // bytes) for that long is pinged, and closed unless the answer comes within the
            // write timeout. A live client answers, so a browser keeps its idle connection;
            // one that is gone, or stuck in a header block it never finishes, can't.
            if let Some(answer) = write_timeout {
                h2.keep_alive_interval(header_timeout)
                    .keep_alive_timeout(answer);
            }
            let conn = b.serve_connection_with_upgrades(TokioIo::new(stream), svc);
            let ended = shutdown::serve_conn(conn, conn_token, |c| c.graceful_shutdown());
            // the parser is HTTP/1.1's; a timeout is its header timeout or an HTTP/2 ping
            // not answered (counted only before the first request, like a partial head)
            if let Some(Err(e)) = ended.await {
                if let Some(e) = e.downcast_ref::<hyper::Error>() {
                    count_connection_error(&metrics, &seen, e);
                }
            }
        });
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_while_handling_answers_503_and_is_counted() {
        let cfg =
            crate::config::GatewayConfig::from_toml_str("upstream = \"http://127.0.0.1:1\"\n")
                .unwrap();
        let st = crate::build_state(cfg).unwrap();
        let ok = guarded(&st, async {
            Ok(crate::proxy::responses::respond(
                hyper::StatusCode::OK,
                "text/plain",
                "fine",
            ))
        })
        .await
        .unwrap();
        assert_eq!(ok.status(), hyper::StatusCode::OK);
        let failed = guarded(&st, async {
            if st.runtime.started.elapsed().as_secs() < u64::MAX {
                panic!("a bug in a layer");
            }
            Ok(crate::proxy::responses::respond(
                hyper::StatusCode::OK,
                "text/plain",
                "",
            ))
        })
        .await
        .unwrap();
        assert_eq!(failed.status(), hyper::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            st.runtime
                .metrics
                .internal_errors
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }
}

#[cfg(test)]
mod start_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// What [`read_start`] takes of `sent` when the client then waits (or closes).
    async fn start_of(sent: &[u8], close: bool) -> Vec<u8> {
        let (mut ours, mut client) = tokio::io::duplex(1024);
        client.write_all(sent).await.unwrap();
        if close {
            drop(client);
        } else {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(client);
            });
        }
        let mut start = Vec::new();
        let read = read_start(&mut ours, &mut start);
        let _ = tokio::time::timeout(Duration::from_millis(100), read).await;
        start
    }

    #[tokio::test]
    async fn the_http2_preface_or_up_to_the_first_byte_that_isnt_one() {
        // HTTP/2: the preface and not a byte more (the SETTINGS stay for hyper)
        let h2 = [H2_PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0]].concat();
        assert_eq!(start_of(&h2, false).await, H2_PREFACE);
        // HTTP/1.1: what the first read brought, at most the preface's length
        let h1 = b"GET /a HTTP/1.1\r\nhost: example\r\n\r\n";
        let got = start_of(h1, false).await;
        assert!(!got.is_empty() && got.len() <= H2_PREFACE.len() && h1.starts_with(&got));
        // half a preface: still waiting when the timeout comes, with what it has
        assert_eq!(start_of(&H2_PREFACE[..10], false).await, &H2_PREFACE[..10]);
        // closed: what came, or nothing
        assert_eq!(start_of(b"PRI", true).await, b"PRI");
        assert!(start_of(b"", true).await.is_empty());
    }
}

#[cfg(test)]
mod write_timeout_tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cut(m: &Metrics) -> u64 {
        m.rejected_write_timeout.load(Relaxed)
    }

    /// The gateway's end of a connection whose client end has a 64-byte buffer.
    fn conn(
        limit: Option<Duration>,
    ) -> (
        ClientStream<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        Arc<Metrics>,
    ) {
        let (ours, client) = tokio::io::duplex(64);
        let m = Arc::new(Metrics::default());
        (ClientStream::new(ours, limit, m.clone()), client, m)
    }

    #[tokio::test]
    async fn a_client_that_takes_nothing_is_cut_and_counted() {
        let (mut s, _client, m) = conn(Some(Duration::from_millis(50)));
        let start = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), s.write_all(&[b'x'; 1024]))
            .await
            .expect("cut by the write timeout, not by the test's");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert_eq!(cut(&m), 1);
    }

    #[tokio::test]
    async fn a_slow_client_that_keeps_taking_bytes_is_never_cut() {
        let limit = Duration::from_millis(100);
        let (mut s, mut client, m) = conn(Some(limit));
        // 64 bytes every 30 ms: 1 KiB takes ~0.5 s, five times the limit
        let reader = tokio::spawn(async move {
            let mut got = 0;
            let mut buf = [0u8; 64];
            while got < 1024 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                got += client.read(&mut buf).await.unwrap();
            }
            got
        });
        let start = Instant::now();
        s.write_all(&[b'x'; 1024]).await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(reader.await.unwrap(), 1024);
        assert!(start.elapsed() > limit * 3, "{:?}", start.elapsed());
        assert_eq!(cut(&m), 0);
    }

    #[tokio::test]
    async fn an_idle_connection_has_no_write_waiting() {
        let (mut s, mut client, m) = conn(Some(Duration::from_millis(50)));
        tokio::time::sleep(Duration::from_millis(150)).await;
        s.write_all(b"after a quiet spell").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after a quiet spell");
        assert_eq!(cut(&m), 0);
    }

    #[tokio::test]
    async fn without_a_limit_a_write_waits_for_ever() {
        let (mut s, _client, m) = conn(None);
        let r = tokio::time::timeout(Duration::from_millis(200), s.write_all(&[b'x'; 1024])).await;
        assert!(r.is_err(), "still waiting");
        assert_eq!(cut(&m), 0);
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    use std::collections::VecDeque;

    fn answers(m: &Metrics) -> u64 {
        m.buffered_response_bytes.load(Relaxed)
    }

    #[test]
    fn a_response_budget_reserves_refuses_past_its_cap_and_releases_on_drop() {
        let m = Arc::new(Metrics::default());
        let new = || BodyReservation::new(m.clone(), Buffered::Responses, Some(100));
        let (mut a, mut b) = (new(), new());
        assert!(a.try_reserve(60));
        assert!(!b.try_reserve(50), "60 + 50 is over 100");
        assert_eq!(answers(&m), 60, "a refusal reserves nothing");
        assert!(b.try_reserve(40));
        assert!(!a.try_reserve(1), "exactly full");
        assert_eq!(answers(&m), 100);
        assert_eq!(
            m.buffered_body_bytes.load(Relaxed),
            0,
            "request bodies have their own budget"
        );
        drop(a);
        assert_eq!(answers(&m), 40);
        let mut c = new();
        assert!(c.try_reserve(60), "what was released can be reserved again");
        drop((b, c));
        assert_eq!(answers(&m), 0);
        // no budget: anything fits, and is still counted and given back
        let mut free = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(free.try_reserve(u64::from(u32::MAX)));
        assert_eq!(answers(&m), u64::from(u32::MAX));
        drop(free);
        assert_eq!(answers(&m), 0);
        // the request side counts on its own counter
        let mut body = BodyReservation::new(m.clone(), Buffered::Requests, Some(10));
        assert!(body.try_reserve(10) && !body.try_reserve(1));
        assert_eq!((m.buffered_body_bytes.load(Relaxed), answers(&m)), (10, 0));
        drop(body);
        assert_eq!(m.buffered_body_bytes.load(Relaxed), 0);
    }

    /// A body of these frames; `Err` frames fail it.
    struct Frames(VecDeque<Result<Bytes, std::io::Error>>);

    impl hyper::body::Body for Frames {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            Poll::Ready(self.get_mut().0.pop_front().map(|r| r.map(Frame::data)))
        }
        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    fn frames(sizes: &[usize]) -> Frames {
        Frames(
            sizes
                .iter()
                .map(|&n| Ok(Bytes::from(vec![b'x'; n])))
                .collect(),
        )
    }

    /// A body holding `reserved` bytes of `m`'s response budget.
    fn held(m: &Arc<Metrics>, body: Frames, reserved: u64) -> Held<Frames> {
        let mut r = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(r.try_reserve(reserved));
        Held::new(body, r)
    }

    #[tokio::test]
    async fn held_bytes_are_released_once_handed_on_and_on_every_other_end() {
        let m = Arc::new(Metrics::default());
        // the buffered part (20 bytes) is handed on in two frames, then the stream goes on
        let mut b = held(&m, frames(&[10, 10, 500, 500]), 20);
        assert_eq!(answers(&m), 20);
        assert_eq!(
            b.frame().await.unwrap().unwrap().into_data().unwrap().len(),
            10
        );
        assert_eq!(answers(&m), 20, "half of it is still here");
        b.frame().await.unwrap().unwrap();
        assert_eq!(
            answers(&m),
            0,
            "handed on: not held for the rest of the stream"
        );
        let rest = b.collect().await.unwrap().to_bytes();
        assert_eq!(rest.len(), 1000);
        assert_eq!(answers(&m), 0);

        // the client goes away before anything was sent
        let b = held(&m, frames(&[30]), 30);
        assert_eq!(answers(&m), 30);
        drop(b);
        assert_eq!(answers(&m), 0);

        // the body fails half way
        let body = Frames(VecDeque::from([
            Ok(Bytes::from_static(b"0123456789")),
            Err(std::io::Error::other("upstream gone")),
        ]));
        let mut b = held(&m, body, 40);
        b.frame().await.unwrap().unwrap();
        assert_eq!(answers(&m), 40, "held as a whole until handed on");
        assert!(b.frame().await.unwrap().is_err());
        assert_eq!(answers(&m), 0, "released on the error");
        drop(b);
        assert_eq!(answers(&m), 0, "and not given back twice");

        // the body ends before as many bytes as were reserved (a rewritten page is shorter)
        let mut b = held(&m, frames(&[5]), 50);
        b.frame().await.unwrap().unwrap();
        assert_eq!(answers(&m), 0, "released at its end");
        assert!(b.frame().await.is_none());

        // a complete answer keeps its exact length (`Content-Length` towards the client)
        let mut r = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(r.try_reserve(7));
        let mut b = Held::new(http_body_util::Full::new(Bytes::from_static(b"1234567")), r);
        assert_eq!(b.size_hint().exact(), Some(7));
        assert!(!b.is_end_stream());
        assert_eq!(answers(&m), 7);
        b.frame().await.unwrap().unwrap();
        assert!(b.is_end_stream());
        assert_eq!(answers(&m), 0);
    }
}
