//! The servers of a run: the status application, the gateway in front of it, and the
//! client that replays requests through it and reads its admin port.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pattern_guard_gateway::config::GatewayConfig;
use tokio::net::TcpListener;

use super::traffic::Req;

type HttpClient = Client<HttpConnector, Full<Bytes>>;

/// An application that answers with the status in `x-sim-status` (the simulator's).
pub(super) async fn start_status_app() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let status = req
                        .headers()
                        .get("x-sim-status")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse().ok())
                        .and_then(|s| StatusCode::from_u16(s).ok())
                        .unwrap_or(StatusCode::OK);
                    let _ = req.into_body().collect().await;
                    let mut r = Response::new(Full::new(Bytes::from_static(b"{\"ok\":true}")));
                    *r.status_mut() = status;
                    r.headers_mut()
                        .insert("content-type", "application/json".parse().expect("ct"));
                    if status.is_redirection() {
                        r.headers_mut()
                            .insert("location", "/".parse().expect("loc"));
                    }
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

/// A gateway in detect mode with API discovery, in front of `upstream`.
pub(super) async fn start_gateway(upstream: SocketAddr) -> (SocketAddr, SocketAddr) {
    let toml = format!(
        "upstream = \"http://{upstream}\"\nmode = \"detect\"\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n"
    );
    let cfg = GatewayConfig::from_toml_str(&toml).expect("gateway config");
    let state = pattern_guard_gateway::build_state(cfg).expect("gateway state");
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let al = TcpListener::bind("127.0.0.1:0").await.expect("bind admin");
    let (addr, admin) = (
        l.local_addr().expect("addr"),
        al.local_addr().expect("addr"),
    );
    pattern_guard_gateway::start_background(&state, Some(al)).expect("background");
    tokio::spawn(pattern_guard_gateway::serve(state, l));
    (addr, admin)
}

/// Sends `reqs` through `addr` with `workers` concurrent clients, in order; returns the
/// status each one got.
pub(super) async fn replay(addr: SocketAddr, reqs: Arc<Vec<Req>>, workers: usize) -> Vec<u16> {
    let next = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..workers {
        let (reqs, next) = (reqs.clone(), next.clone());
        tasks.push(tokio::spawn(async move {
            let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();
            let mut got = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(r) = reqs.get(i) else {
                    return got;
                };
                let mut b = Request::builder()
                    .method(r.method.as_str())
                    .uri(format!("http://{addr}{}", r.target))
                    .header("x-forwarded-for", r.ip.as_str())
                    .header("user-agent", r.ua.as_str());
                for (k, v) in &r.headers {
                    b = b.header(*k, v.as_str());
                }
                let req = b
                    .body(Full::new(Bytes::from(r.body.clone())))
                    .expect("request");
                let status = match client.request(req).await {
                    Ok(resp) => {
                        let s = resp.status().as_u16();
                        let _ = resp.into_body().collect().await;
                        s
                    }
                    Err(_) => 0,
                };
                got.push((i, status));
            }
        }));
    }
    let mut statuses = vec![0u16; reqs.len()];
    for t in tasks {
        for (i, s) in t.await.expect("worker") {
            statuses[i] = s;
        }
    }
    statuses
}

pub(super) async fn get(addr: SocketAddr, path: &str) -> String {
    let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();
    let resp = client
        .request(
            Request::get(format!("http://{addr}{path}"))
                .body(Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("admin endpoint");
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8_lossy(&body).into_owned()
}
