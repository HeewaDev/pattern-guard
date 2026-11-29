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
//! * `shadow`: the request is forwarded to `shadow_upstream`, a sandbox, and its whole
//!   answer (at most 512 KiB, within `shadow_timeout_secs`) passed on with
//!   `Cache-Control: no-store`; otherwise, without a sandbox, beyond `shadow_max` at once
//!   or on a login or operation route, `fake_success`. Unless `shadow_forward_credentials`
//!   is set, the credentials the gateway knows of are removed first (`Cookie`,
//!   `Authorization`, the `[[operations]]` / `[[logins]]` identities, the
//!   `shadow_strip_headers`) and the sandbox's `Set-Cookie` dropped. A credential it
//!   doesn't know of (a form field on another route, an unlisted header) still reaches
//!   the sandbox.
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
use super::responses::{block_body, full, respond, standard, wants_html};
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
    let fake = || (fake_success(c, parts), BlockMode::FakeSuccess);
    let sandbox = (cfg.shadow_upstream.as_deref())
        .and_then(|u| u.parse::<hyper::Uri>().ok())
        .and_then(|u| Some((u.scheme().cloned()?, u.authority().cloned()?)));
    let Some((scheme, authority)) = sandbox else {
        return fake();
    };
    let keep = cfg.shadow_forward_credentials;
    // a login's or an operation's body holds a password, payment details or a transfer:
    // the sandbox never gets it (an empty body would get an answer no real login does)
    if !keep && c.operations.covers(parts) {
        return fake();
    }
    // a flood of blocks (a rate limit, a ban) must not tie up the sandbox: beyond the
    // cap, the answer that costs nothing and keeps the deception
    let Some(slot) = Slot::take(&state.runtime.metrics, Gauge::Shadow, cfg.shadow_max) else {
        return fake();
    };
    let mut head = parts.clone_head();
    if !keep {
        strip_credentials(&mut head, c);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs_f64(cfg.shadow_timeout_secs);
    let to = (&scheme, &authority);
    // The whole answer, read within the deadline: a client never gets a page cut short,
    // and the slot and the sandbox connection are free before the client reads (a client
    // that stops reading holds only the buffered answer).
    let answer = tokio::time::timeout_at(deadline, async {
        let (resp, status, _) = forward_to(
            state,
            c,
            to,
            head,
            body,
            b.peer.ip(),
            b.ip,
            b.id,
            Some(assessment),
            false,
            None,
            None,
        )
        .await;
        if matches!(status, 502 | 504) {
            return None;
        }
        let (head, body) = resp.into_parts();
        let bytes = http_body_util::Limited::new(body, SHADOW_MAX_BYTES)
            .collect()
            .await
            .ok()?
            .to_bytes();
        Some((head, bytes))
    })
    .await;
    drop(slot);
    match answer {
        Ok(Some((mut head, bytes))) => {
            sanitise(&mut head.headers, keep);
            (Response::from_parts(head, full(bytes)), BlockMode::Shadow)
        }
        // the sandbox is down, failing, slow or too large: never a gateway error page
        _ => fake(),
    }
}

/// The largest sandbox answer passed on; a larger one gets `fake_success`.
const SHADOW_MAX_BYTES: usize = 512 * 1024;

/// A sandbox's caching headers: its answer is for one client, so no cache may keep it
/// (a CDN in front would otherwise serve the honeypot's page to everyone).
const SANDBOX_CACHING: &[&str] = &[
    "expires",
    "etag",
    "last-modified",
    "age",
    "vary",
    "surrogate-control",
    "cdn-cache-control",
    "cloudflare-cdn-cache-control",
];

/// Makes a sandbox's answer safe to pass on: `Cache-Control: no-store` and none of its
/// caching headers; without `keep` (`shadow_forward_credentials`), none of its cookies,
/// which would replace the real session of a person blocked by mistake. Its length is
/// set again from the body.
fn sanitise(h: &mut hyper::HeaderMap, keep: bool) {
    for name in SANDBOX_CACHING.iter().chain(&["content-length"]) {
        h.remove(*name);
    }
    if !keep {
        h.remove(hyper::header::SET_COOKIE);
    }
    h.insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
}

/// Removes what the gateway knows to be credentials from a request for the sandbox:
/// `Cookie`, `Authorization`, the `[[operations]]` / `[[logins]]` identities (headers and
/// query parameters) and `shadow_strip_headers`.
fn strip_credentials(head: &mut Parts, c: &Compiled) {
    let listed = c
        .cfg
        .block_response
        .shadow_strip_headers
        .iter()
        .map(String::as_str);
    let names = ["cookie", "authorization"]
        .into_iter()
        .chain(c.operations.credential_headers())
        .chain(listed);
    for name in names {
        head.headers.remove(name);
    }
    let params = c.operations.credential_query_params();
    if let Some(uri) = without_params(&head.uri, &params) {
        head.uri = uri;
    }
}

/// `uri` (path and query) without the query parameters named `names`; `None` when it
/// has none of them.
fn without_params(uri: &hyper::Uri, names: &[&str]) -> Option<hyper::Uri> {
    let query = uri.query()?;
    let named = |pair: &str| {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        names.iter().any(|n| crate::util::form_decode(key) == *n)
    };
    if !query.split('&').any(named) {
        return None;
    }
    let kept: Vec<&str> = query.split('&').filter(|p| !named(p)).collect();
    let target = if kept.is_empty() {
        uri.path().to_string()
    } else {
        format!("{}?{}", uri.path(), kept.join("&"))
    };
    target.parse().ok()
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

    #[test]
    fn sandbox_answers_are_kept_out_of_caches_and_cookie_jars() {
        let mut h = hyper::HeaderMap::new();
        for (k, v) in [
            ("cache-control", "public, max-age=600"),
            ("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
            ("etag", "\"v1\""),
            ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
            ("age", "30"),
            ("vary", "Accept-Encoding"),
            ("surrogate-control", "max-age=600"),
            ("cdn-cache-control", "max-age=600"),
            ("content-length", "999"),
            ("set-cookie", "session=sandbox; Path=/"),
            ("content-type", "text/html"),
        ] {
            h.append(
                hyper::header::HeaderName::from_static(k),
                hyper::header::HeaderValue::from_static(v),
            );
        }
        let mut kept = h.clone();
        sanitise(&mut h, false);
        let names: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
        assert_eq!(names, ["cache-control", "content-type"], "{h:?}");
        assert_eq!(h["cache-control"], "no-store");
        // with the credentials forwarded, the sandbox's cookies go back too
        sanitise(&mut kept, true);
        assert!(kept.contains_key("set-cookie") && !kept.contains_key("etag"));
        assert_eq!(kept["cache-control"], "no-store");
    }

    #[test]
    fn query_identities_are_taken_out_of_the_target() {
        let uri = |s: &str| s.parse::<hyper::Uri>().unwrap();
        let names = ["api_key", "user"];
        let out = |s: &str| without_params(&uri(s), &names).map(|u| u.to_string());
        assert_eq!(
            out("/s?q=%3Cx%3E&api_key=secret&x=1").as_deref(),
            Some("/s?q=%3Cx%3E&x=1")
        );
        assert_eq!(out("/s?api%5Fkey=secret").as_deref(), Some("/s"));
        assert_eq!(out("/s?user=bob&user=eve").as_deref(), Some("/s"));
        assert_eq!(out("/s?q=1"), None, "nothing to take out");
        assert_eq!(out("/s"), None);
    }

    #[tokio::test]
    async fn a_sandbox_answer_is_read_whole_or_not_at_all() {
        let small = full(Bytes::from(vec![b'x'; 1000]));
        let read = http_body_util::Limited::new(small, SHADOW_MAX_BYTES)
            .collect()
            .await;
        assert_eq!(read.unwrap().to_bytes().len(), 1000);
        let big = full(Bytes::from(vec![b'x'; SHADOW_MAX_BYTES + 1]));
        let read = http_body_util::Limited::new(big, SHADOW_MAX_BYTES)
            .collect()
            .await;
        assert!(read.is_err(), "too large: fake_success instead");
    }
}
