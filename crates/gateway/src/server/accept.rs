//! The accept loops: the protected listener (the per-address connection cap, the header
//! and write timeouts, the `[tls]` handshake, one task per connection) and the `[authz]`
//! listener. Both stop when the graceful shutdown starts.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;

use crate::ipnet::{any_contains, normalize};
use crate::proxy;
use crate::shutdown::{self, Token};
use crate::state::State;

use super::request::serve_request;
use super::slot::{ConnectionSlot, Count, Slot};
use super::stream::{ClientStream, count_connection_error};
use super::tls::read_start;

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
