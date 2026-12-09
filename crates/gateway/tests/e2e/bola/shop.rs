//! The shop API with a BOLA, the gateway config for it, and requests as a user.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::harness::{JWT_SECRET, jwt, send};

/// A shop API with a BOLA: `GET /api/orders?owner=NAME` lists the five orders of alice
/// (100–104), bob (200–204) or anyone else (300–304), and carol's sixty (400–459);
/// `/api/orders/{id}` serves any order from 100 to 499 (and created ones) to any method
/// without checking whose it is, and 404s the rest; `POST /api/orders` creates one (201
/// with `Location`); `GET /api/products` is a catalog of 2 000 products (ids 1–2000).
pub(super) async fn start_shop() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let next = Arc::new(std::sync::atomic::AtomicU64::new(900));
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let next = next.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let next = next.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or("").to_string();
                        let order = |id: u64| format!("{{\"id\":{id},\"total\":\"9.50\"}}");
                        let mut location = None;
                        let (status, body) = if path == "/api/products" {
                            let items: Vec<String> = (1..=2000)
                                .map(|i| format!("{{\"id\":{i},\"price\":\"1.00\"}}"))
                                .collect();
                            (200, format!("{{\"products\":[{}]}}", items.join(",")))
                        } else if path == "/api/orders" {
                            if req.method() == hyper::Method::POST {
                                let id = next.fetch_add(1, Ordering::SeqCst);
                                location = Some(format!("/api/orders/{id}"));
                                (201, order(id))
                            } else {
                                let (first, n) = match query.strip_prefix("owner=") {
                                    Some("alice") => (100, 5),
                                    Some("bob") => (200, 5),
                                    Some("carol") => (400, 60),
                                    _ => (300, 5),
                                };
                                let items: Vec<String> = (first..first + n).map(order).collect();
                                (200, format!("{{\"orders\":[{}]}}", items.join(",")))
                            }
                        } else {
                            let id = (path.strip_prefix("/api/orders/"))
                                .and_then(|i| i.parse::<u64>().ok())
                                .filter(|i| (100..500).contains(i) || (900..1000).contains(i));
                            match id {
                                Some(id) => (200, order(id)),
                                None => (404, "{\"error\":\"not found\"}".to_string()),
                            }
                        };
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        *r.status_mut() = StatusCode::from_u16(status).unwrap();
                        r.headers_mut()
                            .insert("content-type", "application/json".parse().unwrap());
                        if let Some(l) = location {
                            r.headers_mut().insert("location", l.parse().unwrap());
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// `[identity]` and `[bola]` for the shop's orders, plus `extra`, logging every decision
/// to `log`.
pub(super) fn bola_config(shop: SocketAddr, log: &std::path::Path, extra: &str) -> String {
    format!(
        "upstream = \"http://{shop}\"\n{extra}\n[identity]\nhs256_secret = \"{JWT_SECRET}\"\n[[bola.endpoints]]\npath = \"/api/orders/{{id}}\"\nname = \"orders\"\n[log]\ndecisions = {:?}\ninclude_allowed = true\n",
        log.display().to_string()
    )
}

/// `GET path` as `user` (a verified token); the status.
pub(super) async fn as_user(addr: SocketAddr, user: &str, method: &str, path: &str) -> StatusCode {
    let auth = format!("Bearer {}", jwt(user, JWT_SECRET));
    send(addr, method, path, &[("authorization", &auth)], "")
        .await
        .status
}

/// `method path` with `body` (of `content_type`) as `user`; the status.
pub(super) async fn as_user_with(
    addr: SocketAddr,
    user: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &str,
) -> StatusCode {
    let auth = format!("Bearer {}", jwt(user, JWT_SECRET));
    let headers = [
        ("authorization", auth.as_str()),
        ("content-type", content_type),
    ];
    send(addr, method, path, &headers, body).await.status
}

/// `(user hash, path, pattern_guard.bola)` of each decision-log line.
pub(super) fn bola_lines(lines: &[serde_json::Value]) -> Vec<(String, String, serde_json::Value)> {
    lines
        .iter()
        .map(|l| {
            (
                l["pattern_guard"]["user"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                l["http"]["url"].as_str().unwrap_or("").to_string(),
                l["pattern_guard"]["bola"].clone(),
            )
        })
        .collect()
}
