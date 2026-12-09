//! One request as [`handle`](super::handle) reads it, before any layer looks at it: its
//! id, the client's address, the head, the whole body and the request target.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::http::request::Parts;
use hyper::{Request, Response, StatusCode};

use super::responses::respond;
use super::verify::verify;
use super::{Body, client_ip, tunnel};
use crate::challenge::VERIFY_PATH;
use crate::server::BodyReservation;
use crate::state::{Compiled, State};

/// One request, read.
pub(super) struct RequestCtx {
    /// `<seconds>-<counter>` in hex: the request id of the decision log and the answers.
    pub(super) id: String,
    /// When the request was taken up (`decide_us` counts from here).
    pub(super) started: Instant,
    /// The TCP peer.
    pub(super) peer: SocketAddr,
    /// The client (`[client_ip]`), resolved on the config current once the body is in.
    pub(super) ip: IpAddr,
    pub(super) parts: Parts,
    pub(super) body: Bytes,
    /// The request target as received (path and query).
    pub(super) path_q: String,
    /// The body's share of the body budget: held until the request is done, i.e. as long
    /// as the buffered body.
    _reservation: BodyReservation,
}

/// A request read, the config current once its body is in, and a WebSocket handshake's
/// connection, should `[websocket]` tunnel it.
type Read = (RequestCtx, Arc<Compiled>, Option<tunnel::Upgrade>);

impl RequestCtx {
    /// Reads a request. `c` is the config snapshot taken when the head arrived; it sets
    /// the body-read limits. `Err` is the answer given at once: the challenge's verify
    /// path, a body refused (413, 408, 503, 400) or a tunnel over `max_tunnels` (503).
    pub(super) async fn read(
        state: &Arc<State>,
        c: Arc<Compiled>,
        peer: SocketAddr,
        req: Request<Incoming>,
    ) -> Result<Read, Box<Response<Body>>> {
        let started = Instant::now();
        let id = format!(
            "{:x}-{:x}",
            crate::util::now_secs(),
            state.runtime.req_counter.fetch_add(1, Relaxed)
        );
        let (mut parts, body) = req.into_parts();
        // a WebSocket handshake: its connection, should `[websocket]` tunnel it
        let on_upgrade = tunnel::is_websocket(&parts)
            .then(|| parts.extensions.remove::<hyper::upgrade::OnUpgrade>())
            .flatten();
        let ip = client_ip(&c, peer.ip(), &parts.headers);

        if parts.uri.path() == VERIFY_PATH {
            return Err(Box::new(verify(
                state,
                &c,
                ip,
                parts.uri.query().unwrap_or(""),
            )));
        }

        // 413 / 408 (too slow) / 503 (body budget) / 400; the reservation is held until the
        // request is done, i.e. as long as the buffered body.
        let (body, reservation) = match crate::server::read_body(state, &c, body).await {
            Ok(b) => b,
            Err(refusal) => return Err(refusal),
        };
        // A body may take hours to arrive (`body_min_bytes_per_sec`); decide on the config
        // current now, not the one from when the head arrived.
        let c = state.compiled();
        let ip = client_ip(&c, peer.ip(), &parts.headers);

        // `[websocket]`: an allowed upgrade is tunnelled once forwarded; at `max_tunnels`, 503
        let ws = &c.cfg.websocket;
        let upgrade = match on_upgrade {
            Some(on) if ws.enabled && tunnel::allowed(ws, parts.uri.path()) => {
                let metrics = &state.runtime.metrics;
                if metrics.websocket_open.load(Relaxed) >= ws.max_tunnels as u64 {
                    metrics.websocket_refused.fetch_add(1, Relaxed);
                    return Err(Box::new(respond(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "text/plain",
                        "too many WebSocket connections",
                    )));
                }
                Some(tunnel::Upgrade {
                    on,
                    state: state.clone(),
                    slot: parts.extensions.remove::<crate::server::ConnectionSlot>(),
                })
            }
            _ => None,
        };
        let path_q = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".into());
        let ctx = Self {
            id,
            started,
            peer,
            ip,
            parts,
            body,
            path_q,
            _reservation: reservation,
        };
        Ok((ctx, c, upgrade))
    }
}
