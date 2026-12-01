//! Forwarding to the upstream application.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::uri::{Authority, Scheme};
use hyper::{Request, Response, StatusCode, Uri};
use pattern_guard::Assessment;

use super::client_ip::forwarding_chain;
use super::responses::{full, respond};
use super::tunnel::{self, Upgrade};
use super::{Body, Layer};
use crate::config::LeakAction;
use crate::hardening::classify::Sample;
use crate::hardening::decoys::inject;
use crate::hardening::exploit::{Observed, Watch};
use crate::hardening::leaks::LeakInspector;
use crate::server::{BodyReservation, Buffered, Held};
use crate::state::{Compiled, State};
use crate::util::header_str;

const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(super) trait CloneHead {
    fn clone_head(&self) -> hyper::http::request::Parts;
}

impl CloneHead for hyper::http::request::Parts {
    fn clone_head(&self) -> hyper::http::request::Parts {
        let mut b = Request::builder()
            .method(self.method.clone())
            .uri(self.uri.clone())
            .version(self.version);
        if let Some(h) = b.headers_mut() {
            *h = self.headers.clone();
        }
        b.body(()).expect("valid parts").into_parts().0
    }
}

/// What the answer showed: a data leak (`[response_inspection]`) or an exploit success
/// (`[exploit_detection]`), and whether the answer was replaced.
#[derive(Debug, Clone)]
pub(super) struct ResponseFlag {
    pub layer: Layer,
    /// `data_leak:<signature>`, `exploit:<kind> on <route> (…)`.
    pub reason: String,
    pub blocked: bool,
    /// Prevent mode would have replaced the answer, but the layer is in `detect_layers`:
    /// it was passed on.
    pub watched: bool,
}

impl ResponseFlag {
    fn leak(signature: &str, blocked: bool, watched: bool) -> Self {
        Self {
            layer: Layer::DataLeak,
            reason: format!("data_leak:{signature}"),
            blocked,
            watched,
        }
    }
}

/// Forwards the request. `peer` is the TCP peer, `ip` the resolved client. `classify`:
/// the response may be sampled for sensitive data (`[api] classify_one_in`). `watch`:
/// the answer is checked for an exploit success, or teaches its route
/// (`[exploit_detection]`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn forward(
    state: &State,
    c: &Compiled,
    parts: hyper::http::request::Parts,
    body: Bytes,
    peer: IpAddr,
    ip: IpAddr,
    id: &str,
    assessment: Option<&Assessment>,
    classify: bool,
    watch: Option<&Watch>,
    upgrade: Option<Upgrade>,
) -> (Response<Body>, u16, Option<ResponseFlag>) {
    let to = (&c.upstream_scheme, &c.upstream_authority);
    forward_to(
        state, c, to, parts, body, peer, ip, id, assessment, classify, watch, upgrade,
    )
    .await
}

/// [`forward`] to another upstream (`[block_response]` shadow mode: the sandbox, whose
/// answers are never sampled for classification: `classify` false).
#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_to(
    state: &State,
    c: &Compiled,
    (scheme, authority): (&Scheme, &Authority),
    parts: hyper::http::request::Parts,
    body: Bytes,
    peer: IpAddr,
    ip: IpAddr,
    id: &str,
    assessment: Option<&Assessment>,
    classify: bool,
    watch: Option<&Watch>,
    upgrade: Option<Upgrade>,
) -> (Response<Body>, u16, Option<ResponseFlag>) {
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let sample = c
        .classifier
        .as_ref()
        .filter(|_| classify)
        .and_then(|cl| cl.sample(state, c.api_spec.as_deref(), parts.method.as_str(), pq));
    let uri = match Uri::builder()
        .scheme(scheme.clone())
        .authority(authority.clone())
        .path_and_query(pq)
        .build()
    {
        Ok(u) => u,
        Err(_) => {
            return (
                respond(StatusCode::BAD_REQUEST, "text/plain", "bad request target"),
                400,
                None,
            );
        }
    };
    let html = header_str(&parts.headers, "accept").is_some_and(|a| a.contains("text/html"));
    // `[deception]` rewrites some responses: it needs to know which request they answer
    let decoys =
        (c.deception.as_ref()).map(|d| (d, parts.method.clone(), parts.uri.path().to_string()));
    // From the headers as received: `Connection` may name the client-IP header.
    let chain = forwarding_chain(c, peer, &parts.headers);
    let mut headers = parts.headers;
    strip_hop_by_hop(&mut headers);
    if upgrade.is_some() {
        tunnel::request_headers(&mut headers);
    }
    if decoys.as_ref().is_some_and(|(_, _, p)| p == "/robots.txt") {
        // uncompressed, so the decoy lines can be added (robots.txt is small)
        headers.remove(header::ACCEPT_ENCODING);
    }
    // Never trust client-supplied copies of our own headers.
    let ours: Vec<HeaderName> = headers
        .keys()
        .filter(|k| k.as_str().starts_with("x-pattern-guard-"))
        .cloned()
        .collect();
    for k in ours {
        headers.remove(k);
    }
    // Client identity the upstream can trust: `X-Forwarded-For` is the client followed by
    // the trusted proxies that relayed the request (never entries a client wrote), and
    // `X-Real-IP` and the configured client-IP header carry the client.
    let xff = chain
        .iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if let Ok(v) = HeaderValue::from_str(&xff) {
        headers.insert("x-forwarded-for", v);
    }
    if let Ok(v) = HeaderValue::from_str(&ip.to_string()) {
        headers.insert("x-real-ip", v.clone());
        if let Ok(name) = HeaderName::from_bytes(c.cfg.client_ip.header.as_bytes()) {
            if name != "x-forwarded-for" {
                headers.insert(name, v);
            }
        }
    }
    if !c.cfg.preserve_host {
        if let Ok(v) = HeaderValue::from_str(authority.as_str()) {
            // the host the client asked for, for links and redirects (replacing any the
            // client sent)
            if let Some(original) = headers.insert(header::HOST, v) {
                headers.insert("x-forwarded-host", original);
            } else {
                headers.remove("x-forwarded-host");
            }
        }
    }
    if c.cfg.forward_scores {
        if let Ok(v) = HeaderValue::from_str(id) {
            headers.insert("x-pattern-guard-request-id", v);
        }
        if let Some(a) = assessment {
            headers.insert(
                "x-pattern-guard-bot-score",
                HeaderValue::from(a.bot_score as u32),
            );
            if let Ok(v) = HeaderValue::from_str(&format!("{:.3}", a.risk)) {
                headers.insert("x-pattern-guard-risk", v);
            }
        }
    }
    // the origin secret goes to the application, never to the shadow sandbox
    let to_upstream = scheme == &c.upstream_scheme && authority == &c.upstream_authority;
    if let (Some(a), true) = (&c.origin_auth, to_upstream) {
        a.apply(&parts.method, &mut headers);
    }
    let mut req = Request::new(Full::new(body));
    *req.method_mut() = parts.method;
    *req.uri_mut() = uri;
    *req.headers_mut() = headers;

    let timeout = Duration::from_secs(c.cfg.upstream_timeout_secs.max(1));
    let sent = Instant::now();
    match tokio::time::timeout(timeout, state.runtime.client.request(req)).await {
        Ok(Ok(mut resp)) => {
            let latency = sent.elapsed();
            let status = resp.status().as_u16();
            if let (Some(up), StatusCode::SWITCHING_PROTOCOLS) = (upgrade, resp.status()) {
                // the upstream accepted the WebSocket: join the two connections
                let upstream = hyper::upgrade::on(&mut resp);
                let (mut rp, _) = resp.into_parts();
                let protocol = rp.headers.get(header::UPGRADE).cloned();
                strip_hop_by_hop(&mut rp.headers);
                rp.headers
                    .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
                if let Some(p) = protocol {
                    rp.headers.insert(header::UPGRADE, p);
                }
                if let Some(a) = &c.origin_auth {
                    a.strip(&mut rp.headers);
                }
                tunnel::spawn(up, upstream);
                return (Response::from_parts(rp, full(Bytes::new())), status, None);
            }
            let (mut rp, b) = resp.into_parts();
            strip_hop_by_hop(&mut rp.headers);
            if let Some(a) = &c.origin_auth {
                a.strip(&mut rp.headers);
            }
            c.security_headers.apply(&mut rp.headers);
            let sample = sample.filter(|_| Sample::wants(&rp.headers));
            let watch = watch.map(|w| (w, latency));
            // the leak checks read text answers; `[exploit_detection]` also reads the answer
            // to a probe, or to a request that asked for a file or a command's output,
            // whatever its type (a traversal's `/etc/passwd` comes as a download)
            let scan_leaks = c
                .leaks
                .as_ref()
                .is_some_and(|l| l.should_inspect(&rp.headers));
            let for_exploit = watch.is_some_and(|(w, _)| w.wants_body())
                && crate::hardening::leaks::uncompressed(&rp.headers);
            let (resp, status, leak) = match c.leaks.as_ref().filter(|_| scan_leaks || for_exploit)
            {
                None => {
                    let flag = judge_unread(state, c, watch, &rp.headers, status);
                    if flag.as_ref().is_some_and(|f| f.blocked) {
                        return (error_page(c, html, id), 500, flag);
                    }
                    let b = match sample {
                        Some(s) => s.tee(b).boxed(),
                        None => b.boxed(),
                    };
                    (Response::from_parts(rp, b), status, flag)
                }
                Some(insp) => {
                    let to = Inspect {
                        insp,
                        scan_leaks,
                        html,
                        id,
                        sample,
                        watch,
                    };
                    inspect_response(state, c, to, rp, b, status).await
                }
            };
            match decoys {
                // after leak inspection, so a decoy can't look like a leak
                Some((d, method, path)) if !leak.as_ref().is_some_and(|f| f.blocked) => {
                    let decoys = d.decoys(&c.challenger);
                    let max = d.cfg.max_body_bytes;
                    let (metrics, budget) = (&state.runtime.metrics, c.cfg.response_budget());
                    let resp = inject(decoys, max, &method, &path, resp, metrics, budget).await;
                    // a robots.txt the app doesn't have is served (200)
                    let status = resp.status().as_u16();
                    (resp, status, leak)
                }
                _ => (resp, status, leak),
            }
        }
        Ok(Err(e)) => {
            state.runtime.metrics.upstream_errors.fetch_add(1, Relaxed);
            eprintln!("pattern-guard-gateway: upstream error: {e}");
            (
                respond(
                    StatusCode::BAD_GATEWAY,
                    "text/plain",
                    "upstream unavailable",
                ),
                502,
                None,
            )
        }
        Err(_) => {
            state.runtime.metrics.upstream_errors.fetch_add(1, Relaxed);
            (
                respond(
                    StatusCode::GATEWAY_TIMEOUT,
                    "text/plain",
                    "upstream timeout",
                ),
                504,
                None,
            )
        }
    }
}

fn strip_hop_by_hop(h: &mut HeaderMap) {
    let listed: Vec<String> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    for name in HOP_BY_HOP.iter().map(|s| s.to_string()).chain(listed) {
        if let Ok(n) = HeaderName::from_bytes(name.as_bytes()) {
            h.remove(n);
        }
    }
}

/// `[exploit_detection]` on an answer whose body is not read: what needs no body (its
/// status, its latency, its size from `Content-Length`).
fn judge_unread(
    state: &State,
    c: &Compiled,
    watch: Option<(&Watch, Duration)>,
    headers: &HeaderMap,
    status: u16,
) -> Option<ResponseFlag> {
    let (w, latency) = watch?;
    let size = header_str(headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
    let seen = Observed {
        status,
        latency,
        size,
        body: None,
    };
    exploit_check(state, c, w, &seen)
}

/// `[exploit_detection]` on one answer: a probe's answer judged, a clean one learned.
/// The flag is blocking in prevent mode with `action = "block"`.
fn exploit_check(state: &State, c: &Compiled, w: &Watch, o: &Observed<'_>) -> Option<ResponseFlag> {
    let x = c.exploit.as_ref()?;
    let base = &state.learned.exploit;
    // judged first: a request that asked for a file is clean to the WAF
    let Some(d) = x.judge(base, w, o) else {
        x.learn(base, w, o);
        return None;
    };
    state.runtime.metrics.inc_exploit(d.metric_kind());
    let blocked = x.cfg.action == LeakAction::Block && c.enforces(Layer::Exploit);
    if blocked {
        state.runtime.metrics.exploit_blocked.fetch_add(1, Relaxed);
        state
            .runtime
            .metrics
            .inc_blocked_by(Layer::Exploit.as_str());
    }
    let probe = (w.probe.as_deref())
        .map(|p| format!(", probe: {p}"))
        .or_else(|| w.weak.as_deref().map(|p| format!(", weak probe: {p}")))
        .unwrap_or_default();
    Some(ResponseFlag {
        layer: Layer::Exploit,
        reason: format!("exploit:{} on {} ({}{probe})", d.kind, w.route, d.detail),
        blocked,
        watched: false,
    })
}

/// The generic error page that replaces a blocked answer (it looks like the
/// application failing, not like a block).
fn error_page(c: &Compiled, html: bool, id: &str) -> Response<Body> {
    let mut r = if html {
        respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/html; charset=utf-8",
            format!(
                "<!doctype html><html lang=en><head><meta charset=utf-8><title>Internal Server Error</title></head>\
                 <body style=\"font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:4rem auto;padding:0 1rem\"><h1>Something went wrong</h1><p>Reference: <code>{id}</code></p></body></html>"
            ),
        )
    } else {
        respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            format!("{{\"error\":\"internal_error\",\"request_id\":\"{id}\"}}"),
        )
    };
    c.security_headers.apply(r.headers_mut());
    r
}

/// Buffers up to `max_bytes` of a text response, scans it for data leaks (and, with
/// `watch`, for an exploit success) and either replaces it (block, prevent mode) or
/// passes it on unchanged (prefix + rest of stream). A sampled response is classified
/// from the same prefix. The bytes read count against
/// `limits.max_buffered_response_bytes` until they are handed on; an answer that doesn't
/// fit is passed on unread (the part already read first), as an answer the gateway
/// doesn't buffer, and counted. The prefix must come within `upstream_timeout_secs`;
/// what has come by then is the prefix.
async fn inspect_response(
    state: &State,
    c: &Compiled,
    to: Inspect<'_>,
    rp: hyper::http::response::Parts,
    mut body: Incoming,
    status: u16,
) -> (Response<Body>, u16, Option<ResponseFlag>) {
    let Inspect {
        insp,
        scan_leaks,
        html,
        id,
        sample,
        watch,
    } = to;
    let metrics = &state.runtime.metrics;
    let budget = c.cfg.response_budget();
    let mut held = BodyReservation::new(metrics.clone(), Buffered::Responses, budget);
    let mut chunks: VecDeque<Bytes> = VecDeque::new();
    let mut total = 0usize;
    let mut complete = false;
    // what is read for inspection must come within upstream_timeout_secs, as the head
    // had to: an answer the upstream stalls in is scanned as far as it got and passed on
    // with the rest to come (it held its bytes of the budget, and its client got
    // nothing, for as long as the stall)
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(c.cfg.upstream_timeout_secs.max(1));
    loop {
        let Ok(next) = tokio::time::timeout_at(deadline, body.frame()).await else {
            break;
        };
        match next {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    let fits = held.try_reserve(data.len() as u64);
                    total += data.len();
                    chunks.push_back(data);
                    if !fits {
                        // no room: not inspected (nor sampled), passed on as it comes
                        metrics.unread_inspection.fetch_add(1, Relaxed);
                        let flag = judge_unread(state, c, watch, &rp.headers, status);
                        if flag.as_ref().is_some_and(|f| f.blocked) {
                            return (error_page(c, html, id), 500, flag);
                        }
                        let unread = Rejoin {
                            prefix: chunks,
                            rest: body,
                        };
                        let resp = Response::from_parts(rp, Held::new(unread, held).boxed());
                        return (resp, status, flag);
                    }
                    if total >= insp.max_bytes {
                        break;
                    }
                }
            }
            Some(Err(e)) => {
                state.runtime.metrics.upstream_errors.fetch_add(1, Relaxed);
                eprintln!("pattern-guard-gateway: upstream body error: {e}");
                return (
                    respond(
                        StatusCode::BAD_GATEWAY,
                        "text/plain",
                        "upstream unavailable",
                    ),
                    502,
                    None,
                );
            }
            None => {
                complete = true;
                break;
            }
        }
    }
    let mut buf = Vec::with_capacity(total);
    for c in &chunks {
        buf.extend_from_slice(c);
    }
    // the copy takes their place (and their reservation) while the answer is scanned
    drop(chunks);
    // an application that echoes request headers in the body (a debug page) must not
    // reveal the origin secret: overwritten in what was buffered, and reported
    let echoed = c.origin_auth.as_ref().is_some_and(|a| a.redact(&mut buf));
    if let Some(s) = sample {
        s.finish(Bytes::copy_from_slice(
            &buf[..buf.len().min(insp.max_bytes)],
        ));
    }
    let leak = (scan_leaks)
        .then(|| insp.scan(&buf[..buf.len().min(insp.max_bytes)]))
        .flatten();
    // `detect_layers`: a leak block only watched is passed on, and logged as it would be
    let watched =
        leak.is_some() && insp.action == LeakAction::Block && c.watched.contains(Layer::DataLeak);
    if let Some(sig) = leak {
        if insp.action == LeakAction::Block && c.enforces(Layer::DataLeak) {
            state
                .runtime
                .metrics
                .inc_blocked_by(Layer::DataLeak.as_str());
            return (
                error_page(c, html, id),
                500,
                Some(ResponseFlag::leak(sig, true, false)),
            );
        }
    }
    if let Some((w, latency)) = watch {
        let o = Observed {
            status,
            latency,
            size: complete.then_some(buf.len()).or_else(|| {
                // longer than was read: at least that much
                header_str(&rp.headers, "content-length")
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .or(w.probe.is_some().then_some(buf.len()))
            }),
            body: Some((&buf, complete)),
        };
        if let Some(f) = exploit_check(state, c, w, &o) {
            if f.blocked {
                return (error_page(c, html, id), 500, Some(f));
            }
            return (rejoin(rp, buf, complete, body, held), status, Some(f));
        }
    }
    let leak = leak.or(echoed.then_some("origin_auth_secret"));
    (
        rejoin(rp, buf, complete, body, held),
        status,
        leak.map(|s| ResponseFlag::leak(s, false, watched)),
    )
}

/// The answer from what was buffered and the rest of the stream; `held` (the buffered
/// bytes' reservation) is given back once they are handed on.
fn rejoin(
    rp: hyper::http::response::Parts,
    buf: Vec<u8>,
    complete: bool,
    rest: Incoming,
    held: BodyReservation,
) -> Response<Body> {
    let out: Body = if complete {
        Held::new(full(Bytes::from(buf)), held).boxed()
    } else {
        let prefix = VecDeque::from([Bytes::from(buf)]);
        Held::new(Rejoin { prefix, rest }, held).boxed()
    };
    Response::from_parts(rp, out)
}

/// What [`inspect_response`] reads an answer for.
struct Inspect<'a> {
    insp: &'a LeakInspector,
    /// The leak signatures apply (a text answer).
    scan_leaks: bool,
    html: bool,
    id: &'a str,
    sample: Option<Sample>,
    watch: Option<(&'a Watch, Duration)>,
}

/// A body that yields already-read chunks, then the rest of the upstream stream.
struct Rejoin {
    prefix: VecDeque<Bytes>,
    rest: Incoming,
}

impl hyper::body::Body for Rejoin {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if let Some(b) = this.prefix.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        Pin::new(&mut this.rest).poll_frame(cx)
    }
}
