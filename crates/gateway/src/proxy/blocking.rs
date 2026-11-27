//! How an enforced block is answered (`[block_response]`, prevent mode only). The
//! decision, the decision log (`layer`, `http.status`), the behavioural engine's feedback
//! and the inventory are the same in every mode: only what the client receives changes.
//!
//! * `standard`: the winning layer's answer (403 block page, 429 + `Retry-After`, the
//!   protocol and operation statuses). The default.
//! * `uniform`: one status (403), body, header set and body length for every block, so
//!   a client can't tell a WAF block from a rate limit, a ban or a protocol refusal. The
//!   request id is padded to its longest form.
//! * `tarpit`: the uniform answer, its body dripped out over `tarpit_secs`. At most
//!   `tarpit_max` at once; beyond that, the uniform answer at once.
//! * `fake_success`: a plausible 200 (an empty HTML page for browsers; `[]` for a `GET`
//!   of what looks like a collection, `{}` otherwise), with the security headers and
//!   `Cache-Control: no-store`.
//! * `shadow`: the request is forwarded to `shadow_upstream`, a sandbox; without one, or
//!   when it fails or takes longer than `shadow_timeout_secs`, `fake_success`. At most
//!   `shadow_max` at once (a flood of blocks must not tie up the sandbox); beyond that,
//!   the standard answer. The sandbox's body is cut off at the same deadline, and it never
//!   gets the client's credentials unless `shadow_forward_credentials` is set.
//!
//! `standard_layers` keeps the standard answer for the layers named there.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use hyper::http::request::Parts;
use hyper::{Method, Response, StatusCode};
use pattern_guard::Assessment;

use super::forward::{CloneHead, forward_to};
use super::responses::{block_body, respond, standard, wants_html};
use super::{Body, Layer, Respond};
use crate::config::{BlockMode, BlockResponseConfig};
use crate::observability::metrics::Metrics;
use crate::state::{Compiled, State};

/// The longest request id (`<hex secs>-<hex counter>`, two `u64`s): uniform bodies are
/// padded to it, so their length never depends on the id.
const MAX_ID: usize = 33;

/// The chunks a tarpitted body is dripped in.
const DRIPS: usize = 10;

/// The empty page `fake_success` answers browsers with.
const FAKE_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title></title></head><body></body></html>";

/// The block being answered.
pub(super) struct Blocked<'a> {
    pub(super) layer: Layer,
    pub(super) respond: &'a Respond,
    pub(super) peer: SocketAddr,
    pub(super) ip: IpAddr,
    pub(super) id: &'a str,
}

/// The mode for a block by `layer`: `standard` for the layers in `standard_layers`.
fn mode_for(cfg: &BlockResponseConfig, layer: Layer) -> BlockMode {
    if cfg.standard_layers.iter().any(|l| l == layer.as_str()) {
        BlockMode::Standard
    } else {
        cfg.mode
    }
}

/// The answer to an enforced block, and the mode it was given in (a tarpit over its cap
/// answers `uniform`; a shadow without a working sandbox, `fake_success`).
pub(super) async fn answer(
    state: &State,
    c: &Compiled,
    b: Blocked<'_>,
    parts: &Parts,
    body: Bytes,
    assessment: &Assessment,
) -> (Response<Body>, BlockMode) {
    let cfg = &c.cfg.block_response;
    let h = &parts.headers;
    match mode_for(cfg, b.layer) {
        BlockMode::Standard => (standard(b.respond, h, b.id), BlockMode::Standard),
        BlockMode::Uniform => (uniform(h, b.id), BlockMode::Uniform),
        BlockMode::Tarpit => {
            match Slot::take(&state.runtime.metrics, Gauge::Tarpit, cfg.tarpit_max) {
                Some(slot) => {
                    let total = Duration::from_secs_f64(cfg.tarpit_secs);
                    (tarpit(h, b.id, total, slot), BlockMode::Tarpit)
                }
                None => (uniform(h, b.id), BlockMode::Uniform),
            }
        }
        BlockMode::FakeSuccess => (fake_success(c, parts), BlockMode::FakeSuccess),
        BlockMode::Shadow => shadow(state, c, b, parts, body, assessment).await,
    }
}

/// `shadow`: the sandbox's answer, within `shadow_max` and `shadow_timeout_secs`.
async fn shadow(
    state: &State,
    c: &Compiled,
    b: Blocked<'_>,
    parts: &Parts,
    body: Bytes,
    assessment: &Assessment,
) -> (Response<Body>, BlockMode) {
    let cfg = &c.cfg.block_response;
    let sandbox = (cfg.shadow_upstream.as_deref())
        .and_then(|u| u.parse::<hyper::Uri>().ok())
        .and_then(|u| Some((u.scheme().cloned()?, u.authority().cloned()?)));
    let Some((scheme, authority)) = sandbox else {
        return (fake_success(c, parts), BlockMode::FakeSuccess);
    };
    // a flood of blocks (a rate limit, a ban) must not tie up the sandbox
    let Some(slot) = Slot::take(&state.runtime.metrics, Gauge::Shadow, cfg.shadow_max) else {
        return (
            standard(b.respond, &parts.headers, b.id),
            BlockMode::Standard,
        );
    };
    let mut head = parts.clone_head();
    if !cfg.shadow_forward_credentials {
        // someone blocked by mistake keeps their session out of the honeypot
        for name in ["cookie", "authorization"]
            .into_iter()
            .chain(c.operations.credential_headers())
        {
            head.headers.remove(name);
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs_f64(cfg.shadow_timeout_secs);
    let to = (&scheme, &authority);
    let forwarded = forward_to(
        state,
        c,
        to,
        head,
        body,
        b.peer.ip(),
        b.ip,
        b.id,
        Some(assessment),
    );
    match tokio::time::timeout_at(deadline, forwarded).await {
        // the sandbox is down, failing or slow: never show a gateway error page
        Err(_) | Ok((_, 502 | 504, _)) => (fake_success(c, parts), BlockMode::FakeSuccess),
        Ok((resp, _, _)) => {
            let (head, body) = resp.into_parts();
            let body = Deadline {
                inner: body,
                deadline: Box::pin(tokio::time::sleep_until(deadline)),
                _slot: slot,
            };
            (Response::from_parts(head, body.boxed()), BlockMode::Shadow)
        }
    }
}

/// A sandbox's body, ended at the deadline (one still arriving is cut off, and the
/// connection closes), holding its slot until it is done or dropped.
struct Deadline {
    inner: Body,
    deadline: Pin<Box<tokio::time::Sleep>>,
    _slot: Slot,
}

impl hyper::body::Body for Deadline {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if this.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The same 403 for every block: the block page (HTML or JSON by `Accept`), padded so
/// its length doesn't depend on the request id.
fn uniform_body(h: &hyper::HeaderMap, id: &str) -> (&'static str, String) {
    let (content_type, mut body) = block_body(h, id);
    body.extend(std::iter::repeat_n(' ', MAX_ID.saturating_sub(id.len())));
    (content_type, body)
}

fn uniform(h: &hyper::HeaderMap, id: &str) -> Response<Body> {
    let (content_type, body) = uniform_body(h, id);
    respond(StatusCode::FORBIDDEN, content_type, body)
}

/// Whether a `GET` asks for what looks like a collection (`/api/orders`, not
/// `/api/orders/17` or `/api/me`): the last path segment is a plural word.
fn collection(parts: &Parts) -> bool {
    let last = parts.uri.path().trim_end_matches('/').rsplit('/').next();
    parts.method == Method::GET
        && last.is_some_and(|s| {
            s.len() > 1
                && s.ends_with('s')
                && s.bytes()
                    .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
        })
}

fn fake_success(c: &Compiled, parts: &Parts) -> Response<Body> {
    let mut r = if wants_html(&parts.headers) {
        respond(StatusCode::OK, "text/html; charset=utf-8", FAKE_PAGE)
    } else {
        let body = if collection(parts) { "[]" } else { "{}" };
        respond(StatusCode::OK, "application/json", body)
    };
    c.security_headers.apply(r.headers_mut());
    r
}

/// What a [`Slot`] is one of, counted on its gauge.
#[derive(Clone, Copy)]
enum Gauge {
    /// `tarpit_max` tarpits.
    Tarpit,
    /// `shadow_max` requests at the sandbox.
    Shadow,
}

impl Gauge {
    fn of(self, m: &Metrics) -> &AtomicU64 {
        match self {
            Gauge::Tarpit => &m.tarpit_active,
            Gauge::Shadow => &m.shadow_active,
        }
    }
}

/// One of at most `max` answers in progress; given back when its body is done or dropped
/// (the client went away).
struct Slot(Arc<Metrics>, Gauge);

impl Slot {
    fn take(metrics: &Arc<Metrics>, gauge: Gauge, max: u32) -> Option<Self> {
        let g = gauge.of(metrics);
        let before = g.fetch_add(1, Relaxed);
        if before >= u64::from(max) {
            g.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Slot(metrics.clone(), gauge))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.1.of(&self.0).fetch_sub(1, Relaxed);
    }
}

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

fn tarpit(h: &hyper::HeaderMap, id: &str, total: Duration, slot: Slot) -> Response<Body> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Request;

    fn parts(method: &str, uri: &str, accept: &str) -> Parts {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("accept", accept)
            .body(())
            .unwrap()
            .into_parts()
            .0
    }

    async fn read(r: Response<Body>) -> (StatusCode, Vec<String>, Vec<u8>) {
        let status = r.status();
        let mut names: Vec<String> = r.headers().keys().map(|k| k.to_string()).collect();
        names.sort();
        let body = r.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, names, body)
    }

    #[tokio::test]
    async fn uniform_answers_are_the_same_whatever_the_id() {
        for accept in ["text/html", "application/json"] {
            let h = parts("GET", "/", accept).headers;
            let short = read(uniform(&h, "1-1")).await;
            let long = read(uniform(&h, "ffffffffffffffff-ffffffffffffffff")).await;
            assert_eq!((short.0, &short.1), (long.0, &long.1));
            assert_eq!(short.0, StatusCode::FORBIDDEN);
            assert_eq!(short.2.len(), long.2.len(), "{accept}");
        }
        // still valid JSON
        let h = parts("GET", "/", "application/json").headers;
        let (_, _, body) = read(uniform(&h, "1-1")).await;
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "blocked");
        assert_eq!(v["request_id"], "1-1");
        assert!(MAX_ID >= format!("{:x}-{:x}", u64::MAX, u64::MAX).len());
    }

    #[test]
    fn standard_layers_keep_the_standard_answer() {
        let cfg: BlockResponseConfig =
            toml::from_str("mode = \"uniform\"\nstandard_layers = [\"rate_limit\"]").unwrap();
        assert_eq!(mode_for(&cfg, Layer::RateLimit), BlockMode::Standard);
        assert_eq!(mode_for(&cfg, Layer::Waf), BlockMode::Uniform);
        assert_eq!(
            mode_for(&BlockResponseConfig::default(), Layer::Waf),
            BlockMode::Standard
        );
    }

    #[test]
    fn collections_get_an_empty_list() {
        for (m, uri, yes) in [
            ("GET", "/api/orders", true),
            ("GET", "/api/orders/", true),
            ("GET", "/api/line-items?page=2", true),
            ("GET", "/api/orders/17", false),
            ("GET", "/api/me", false),
            ("GET", "/api/v2", false),
            ("GET", "/", false),
            ("POST", "/api/orders", false),
        ] {
            assert_eq!(collection(&parts(m, uri, "*/*")), yes, "{m} {uri}");
        }
    }

    #[tokio::test]
    async fn a_tarpit_drips_the_uniform_body_and_gives_its_slot_back() {
        let metrics = Arc::new(Metrics::default());
        let h = parts("GET", "/", "text/html").headers;
        let slot = Slot::take(&metrics, Gauge::Tarpit, 1).unwrap();
        assert!(Slot::take(&metrics, Gauge::Tarpit, 1).is_none(), "capped");
        let other = Slot::take(&metrics, Gauge::Shadow, 1).expect("a gauge of its own");
        assert_eq!(metrics.shadow_active.load(Relaxed), 1);
        drop(other);
        assert_eq!(metrics.shadow_active.load(Relaxed), 0);
        let started = std::time::Instant::now();
        let r = tarpit(&h, "1-1", Duration::from_millis(100), slot);
        assert_eq!(
            hyper::body::Body::size_hint(r.body()).exact(),
            Some(uniform_body(&h, "1-1").1.len() as u64)
        );
        let (status, _, body) = read(r).await;
        assert!(started.elapsed() >= Duration::from_millis(90));
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, uniform_body(&h, "1-1").1.into_bytes());
        assert_eq!(metrics.tarpit_active.load(Relaxed), 0, "slot given back");
        // a client that goes away gives it back too
        let r = tarpit(
            &h,
            "1-1",
            Duration::from_secs(60),
            Slot::take(&metrics, Gauge::Tarpit, 1).unwrap(),
        );
        assert_eq!(metrics.tarpit_active.load(Relaxed), 1);
        drop(r);
        assert_eq!(metrics.tarpit_active.load(Relaxed), 0);
    }

    /// One chunk, then nothing (a sandbox that hangs halfway through its body).
    struct Stalled(Option<Bytes>);

    impl hyper::body::Body for Stalled {
        type Data = Bytes;
        type Error = hyper::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
            match self.get_mut().0.take() {
                Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                None => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn a_sandbox_body_ends_at_the_deadline_and_gives_its_slot_back() {
        let metrics = Arc::new(Metrics::default());
        let slot = Slot::take(&metrics, Gauge::Shadow, 1).unwrap();
        assert!(Slot::take(&metrics, Gauge::Shadow, 1).is_none(), "capped");
        let started = std::time::Instant::now();
        let body = Deadline {
            inner: Stalled(Some(Bytes::from_static(b"<p>half"))).boxed(),
            deadline: Box::pin(tokio::time::sleep(Duration::from_millis(50))),
            _slot: slot,
        };
        let got = body.collect().await.unwrap().to_bytes();
        assert_eq!(got, Bytes::from_static(b"<p>half"));
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(40) && took < Duration::from_secs(2));
        assert_eq!(metrics.shadow_active.load(Relaxed), 0, "slot given back");
    }
}
