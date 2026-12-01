//! WebSocket passthrough (`[websocket]`). An `Upgrade: websocket` request goes through
//! the whole decision like any `GET` (its URL, headers and cookies are inspected, the
//! behavioural engine and the session see it); when it is allowed and the upstream
//! switches protocols (101), the client's connection and the upstream's are joined and
//! bytes copied both ways until either side closes. Frames are not inspected.
//!
//! Bounded: at most `max_tunnels` open at once (a further upgrade gets 503); each holds
//! the client's connection, and its slot of `limits.max_connections_per_ip` until the
//! tunnel closes, and one upstream connection.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::header::{CONNECTION, HeaderValue, UPGRADE};
use hyper::http::request::Parts;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;

use crate::config::WebSocketConfig;
use crate::policy::path::PathView;
use crate::server::ConnectionSlot;
use crate::state::State;

/// The client's side of an upgrade that may be tunnelled.
pub(crate) struct Upgrade {
    pub on: OnUpgrade,
    pub state: Arc<State>,
    /// The connection's per-IP slot (`None`: a trusted proxy, or no cap): hyper's task
    /// for the connection ends when the tunnel takes it over, so the tunnel keeps it.
    pub slot: Option<ConnectionSlot>,
}

/// Whether `parts` asks for a WebSocket: a `GET` with `Upgrade: websocket` and
/// `Connection: upgrade` (one of its tokens).
pub(super) fn is_websocket(parts: &Parts) -> bool {
    let has = |name, token: &str| {
        parts.headers.get_all(name).iter().any(|v| {
            v.to_str()
                .unwrap_or("")
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token))
        })
    };
    parts.method == hyper::Method::GET && has(UPGRADE, "websocket") && has(CONNECTION, "upgrade")
}

/// Whether `path` may upgrade (`paths`: prefixes; empty: any).
pub(super) fn allowed(cfg: &WebSocketConfig, path: &str) -> bool {
    let p = PathView::new(path);
    cfg.paths.is_empty() || cfg.paths.iter().any(|x| p.exempts_prefix(x))
}

/// The upgrade headers for the upstream request (hop-by-hop, so removed with the rest).
pub(super) fn request_headers(h: &mut hyper::HeaderMap) {
    h.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    h.insert(UPGRADE, HeaderValue::from_static("websocket"));
}

/// Joins the client's connection and the upstream's once both upgrades complete; the
/// tunnel counts as open until either side closes.
pub(super) fn spawn(client: Upgrade, upstream: OnUpgrade) {
    let metrics = client.state.runtime.metrics.clone();
    metrics.websocket_upgrades.fetch_add(1, Relaxed);
    metrics.websocket_open.fetch_add(1, Relaxed);
    tokio::spawn(async move {
        let _state = client.state; // the gateway's state outlives the tunnel
        let _slot = client.slot; // given back when the tunnel closes
        if let (Ok(c), Ok(u)) = (client.on.await, upstream.await) {
            let (mut c, mut u) = (TokioIo::new(c), TokioIo::new(u));
            let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
        }
        metrics.websocket_open.fetch_sub(1, Relaxed);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(method: &str, headers: &[(&str, &str)]) -> Parts {
        let mut b = hyper::Request::builder().method(method).uri("/ws");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    #[test]
    fn recognises_websocket_upgrades() {
        let ws = [
            ("connection", "keep-alive, Upgrade"),
            ("upgrade", "websocket"),
        ];
        assert!(is_websocket(&parts("GET", &ws)));
        assert!(!is_websocket(&parts("POST", &ws)));
        assert!(!is_websocket(&parts("GET", &[("upgrade", "websocket")])));
        assert!(!is_websocket(&parts(
            "GET",
            &[("connection", "upgrade"), ("upgrade", "h2c")]
        )));
    }

    #[test]
    fn paths() {
        let c = crate::config::GatewayConfig::from_toml_str(
            "upstream = \"http://x\"\n[websocket]\nenabled = true\npaths = [\"/ws\"]\n",
        )
        .unwrap();
        assert!(allowed(&c.websocket, "/ws/chat"));
        assert!(!allowed(&c.websocket, "/api"));
        assert!(allowed(&WebSocketConfig::default(), "/anything"));
    }
}
