//! The API application and the detect-mode gateway in front of it.

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use pattern_guard_gateway::config::GatewayConfig;
use tokio::net::TcpListener;

use crate::harness::Gw;

/// An API application that answers 200 with JSON for every path (like a single-page app's
/// fallback), 404 under `/missing`, 401 under `/auth-first/` without credentials (it checks
/// them before it routes), and records with sensitive-looking data under `/api/cards` and
/// `/api/orders`.
pub(super) async fn start_api_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let authed = req.headers().contains_key("authorization");
                    let (status, body) = if path.starts_with("/missing") {
                        (StatusCode::NOT_FOUND, r#"{"error":"not found"}"#)
                    } else if path.starts_with("/auth-first/") && !authed {
                        (StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
                    } else if path.starts_with("/api/cards/") {
                        (
                            StatusCode::OK,
                            r#"{"id": 7, "card": {"number": "4111 1111 1111 1111", "brand": "visa"}, "owner": {"name": "Jane"}}"#,
                        )
                    } else if path.starts_with("/api/accounts/") {
                        (
                            StatusCode::OK,
                            r#"{"bank_account": "DE89370400440532013000", "primaryAccountNumber": "4111111111111111"}"#,
                        )
                    } else if path.starts_with("/api/orders/") {
                        // an order number that passes the Luhn check by chance
                        (
                            StatusCode::OK,
                            r#"{"id": 5, "order_number": "4000000000000002", "total": 12.5, "request_id": "123e4567-e89b-12d3-a456-426614174000"}"#,
                        )
                    } else {
                        (StatusCode::OK, r#"{"ok": true}"#)
                    };
                    let mut r = Response::new(Full::new(Bytes::from(body)));
                    *r.status_mut() = status;
                    r.headers_mut()
                        .insert("content-type", "application/json".parse().unwrap());
                    Ok::<_, Infallible>(r)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// A gateway in detect mode in front of [`start_api_upstream`], with `extra` config and a
/// decision log in `dir`.
pub(super) async fn start_api_gateway(
    dir: &std::path::Path,
    extra: &str,
) -> (Gw, std::path::PathBuf) {
    let up = start_api_upstream().await;
    let log = dir.join("decisions.jsonl");
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n{extra}\n[log]\ndecisions = {:?}\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n",
        log.display().to_string()
    );
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, Some(al)).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    (Gw { addr, admin, state }, log)
}

pub(super) fn inventory_route(inv: &serde_json::Value, route: &str) -> serde_json::Value {
    inv["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["route"] == route)
        .unwrap_or_else(|| panic!("{route} in {inv}"))
        .clone()
}
