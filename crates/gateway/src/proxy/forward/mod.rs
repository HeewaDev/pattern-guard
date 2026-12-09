//! Forwarding to the upstream application.
//!
//! Here: the request as it is sent (`forward`, `forward_to`) and the answer's head.
//! `hop_by_hop.rs` strips the headers that concern one connection, `flag.rs` holds what
//! an answer can show (a data leak, an exploit success) and the page that replaces a
//! blocked one, and `inspect.rs` reads the start of an answer for those checks.

use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::http::uri::{Authority, Scheme};
use hyper::{Request, Response, StatusCode, Uri};
use pattern_guard::Assessment;

use super::Body;
use super::client_ip::forwarding_chain;
use super::responses::{full, respond};
use super::tunnel::{self, Upgrade};
use crate::hardening::classify::Sample;
use crate::hardening::decoys::inject;
use crate::hardening::exploit::Watch;
use crate::state::{Compiled, State};
use crate::util::header_str;

mod flag;
mod hop_by_hop;
mod inspect;

pub(super) use flag::ResponseFlag;
use flag::{error_page, judge_unread};
use hop_by_hop::strip_hop_by_hop;
use inspect::{Inspect, inspect_response};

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
