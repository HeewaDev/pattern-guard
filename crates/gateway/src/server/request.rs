//! One request on a connection: its admission under the in-flight cap, then its handling,
//! which fails closed if it panics.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::body::Incoming;
use hyper::{Response, StatusCode, header};

use crate::ipnet::any_contains;
use crate::proxy;
use crate::state::{Compiled, State};

use super::refusal::refused;
use super::slot::{ConnectionSlot, Count, Slot};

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
pub(super) async fn serve_request(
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
pub(super) async fn guarded<F>(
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
