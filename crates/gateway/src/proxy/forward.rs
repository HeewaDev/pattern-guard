//! Forwarding to the upstream application.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::http::uri::{Authority, Scheme};
use hyper::{Request, Response, StatusCode, Uri};
use pattern_guard::Assessment;

use super::Body;
use super::client_ip::forwarding_chain;
use super::responses::{full, respond};
use crate::config::{LeakAction, Mode};
use crate::hardening::classify::Sample;
use crate::hardening::decoys::inject;
use crate::hardening::leaks::LeakInspector;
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

/// Forwards the request. `peer` is the TCP peer, `ip` the resolved client. `classify`:
/// the response may be sampled for sensitive data (`[api] classify_one_in`).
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
) -> (Response<Body>, u16, Option<(&'static str, bool)>) {
    let to = (&c.upstream_scheme, &c.upstream_authority);
    forward_to(
        state, c, to, parts, body, peer, ip, id, assessment, classify,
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
) -> (Response<Body>, u16, Option<(&'static str, bool)>) {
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
            headers.insert(header::HOST, v);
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
    match tokio::time::timeout(timeout, state.runtime.client.request(req)).await {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let (mut rp, b) = resp.into_parts();
            strip_hop_by_hop(&mut rp.headers);
            if let Some(a) = &c.origin_auth {
                a.strip(&mut rp.headers);
            }
            c.security_headers.apply(&mut rp.headers);
            let sample = sample.filter(|_| Sample::wants(&rp.headers));
            let (resp, status, leak) =
                match c.leaks.as_ref().filter(|l| l.should_inspect(&rp.headers)) {
                    None => {
                        let b = match sample {
                            Some(s) => s.tee(b).boxed(),
                            None => b.boxed(),
                        };
                        (Response::from_parts(rp, b), status, None)
                    }
                    Some(insp) => {
                        inspect_response(state, c, insp, rp, b, status, html, id, sample).await
                    }
                };
            match decoys {
                // after leak inspection, so a decoy can't look like a leak
                Some((d, method, path)) if !leak.is_some_and(|(_, blocked)| blocked) => {
                    let decoys = d.decoys(&c.challenger);
                    let max = d.cfg.max_body_bytes;
                    let metrics = &state.runtime.metrics;
                    let resp = inject(decoys, max, &method, &path, resp, metrics).await;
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

/// Buffers up to `max_bytes` of a text response, scans it for data leaks and either
/// replaces it (block, prevent mode) or passes it on unchanged (prefix + rest of stream).
/// A sampled response is classified from the same prefix.
#[allow(clippy::too_many_arguments)]
async fn inspect_response(
    state: &State,
    c: &Compiled,
    insp: &LeakInspector,
    rp: hyper::http::response::Parts,
    mut body: Incoming,
    status: u16,
    html: bool,
    id: &str,
    sample: Option<Sample>,
) -> (Response<Body>, u16, Option<(&'static str, bool)>) {
    let mut chunks: VecDeque<Bytes> = VecDeque::new();
    let mut total = 0usize;
    let mut complete = false;
    loop {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    total += data.len();
                    chunks.push_back(data);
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
    // an application that echoes request headers in the body (a debug page) must not
    // reveal the origin secret: overwritten in what was buffered, and reported
    let echoed = c.origin_auth.as_ref().is_some_and(|a| a.redact(&mut buf));
    if let Some(s) = sample {
        s.finish(Bytes::copy_from_slice(&buf));
    }
    let leak = insp.scan(&buf[..buf.len().min(insp.max_bytes)]);
    if let Some(sig) = leak {
        if insp.action == LeakAction::Block && c.cfg.mode == Mode::Prevent {
            state
                .runtime
                .metrics
                .inc_blocked_by(super::Layer::DataLeak.as_str());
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
            return (r, 500, Some((sig, true)));
        }
    }
    let leak = leak.or(echoed.then_some("origin_auth_secret"));
    let out: Body = if complete {
        full(Bytes::from(buf))
    } else {
        Rejoin {
            prefix: VecDeque::from([Bytes::from(buf)]),
            rest: body,
        }
        .boxed()
    };
    (
        Response::from_parts(rp, out),
        status,
        leak.map(|s| (s, false)),
    )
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
