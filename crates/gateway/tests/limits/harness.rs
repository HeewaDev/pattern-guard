//! What the limits share: the upstream app, the gateway in front of it, and a raw
//! HTTP/1.1 client (requests written byte for byte, answers read with a deadline).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::state::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upstream app: reads the request body, then answers 200 "ok". (Answering before the
/// body is read races with the gateway still sending it, which shows up as a 502.)
async fn start_upstream() -> SocketAddr {
    start_recording_upstream(None).await
}

/// [`start_upstream`] that keeps each body it reads in `bodies`.
pub(super) async fn start_recording_upstream(bodies: Option<Arc<Mutex<Vec<Bytes>>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let bodies = bodies.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let bodies = bodies.clone();
                    async move {
                        let body = req.into_body().collect().await;
                        if let (Some(bodies), Ok(body)) = (bodies, body) {
                            bodies.lock().unwrap().push(body.to_bytes());
                        }
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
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

/// Gateway with the default limits plus `extra` (TOML placed before any section).
pub(super) async fn start_gateway(extra: &str) -> (SocketAddr, Arc<State>) {
    start_gateway_for(start_upstream().await, extra).await
}

/// [`start_gateway`] in front of the upstream at `up`.
pub(super) async fn start_gateway_for(up: SocketAddr, extra: &str) -> (SocketAddr, Arc<State>) {
    let toml = format!("upstream = \"http://{up}\"\nadmin_listen = \"127.0.0.1:0\"\n{extra}\n");
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, None).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    (addr, state)
}

/// Reads with a deadline, so a missing response fails the test instead of hanging it.
pub(super) async fn read_some(s: &mut TcpStream, buf: &mut [u8]) -> usize {
    tokio::time::timeout(Duration::from_secs(10), s.read(buf))
        .await
        .expect("no response within 10 s")
        .unwrap()
}

/// Reads one HTTP/1.1 response (head + Content-Length body); returns status and head.
pub(super) async fn read_response(s: &mut TcpStream) -> (u16, String) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = read_some(s, &mut tmp).await;
        assert!(n > 0, "connection closed before a response");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let status: u16 = head[9..12].parse().unwrap();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map(|v| v.trim().parse().unwrap())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = read_some(s, &mut tmp).await;
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    (status, head)
}

/// One request on a keep-alive connection; returns the status.
pub(super) async fn roundtrip(s: &mut TcpStream, head: &str, body: &[u8]) -> u16 {
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    read_response(s).await.0
}

/// Polls `f` every 20 ms for up to 5 s.
pub(super) async fn eventually(what: &str, f: impl Fn() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Opens a connection and sends a POST head announcing `len` body bytes plus `part`
/// of the body, then leaves it hanging.
pub(super) async fn start_upload(gw: SocketAddr, len: usize, part: &[u8]) -> TcpStream {
    start_upload_with(gw, "", len, part).await
}

/// `start_upload` with extra header lines (each ending in `\r\n`).
pub(super) async fn start_upload_with(
    gw: SocketAddr,
    extra: &str,
    len: usize,
    part: &[u8],
) -> TcpStream {
    let mut s = TcpStream::connect(gw).await.unwrap();
    let head = format!("POST /upload HTTP/1.1\r\nhost: x\r\n{extra}content-length: {len}\r\n\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(part).await.unwrap();
    s
}

/// True once the gateway has closed the connection (reads return EOF or an error).
pub(super) async fn closed(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue,
            Err(_) => return false,
        }
    }
}
