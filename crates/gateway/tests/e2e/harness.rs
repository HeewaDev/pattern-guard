//! What the features share: the upstream app, gateway starters, the HTTP client and
//! the helpers that read a gateway's answers and decision log.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::state::State;
use sha2::Sha256;
use tokio::net::TcpListener;

/// Upstream app: echoes method, path and the bot-score header it received.
pub(super) async fn start_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let score = req
                        .headers()
                        .get("x-pattern-guard-bot-score")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    if let Some(ms) = (req.uri().query())
                        .and_then(|q| q.strip_prefix("sleep_ms="))
                        .and_then(|v| v.parse().ok())
                    {
                        // a slow application (a request still in flight during a reload)
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    if req.uri().path().starts_with("/signin")
                        && !req.uri().query().unwrap_or("").contains("ok")
                    {
                        // a login endpoint that rejects the credentials
                        let mut r = Response::new(Full::new(Bytes::from("bad credentials")));
                        *r.status_mut() = StatusCode::UNAUTHORIZED;
                        return Ok::<_, Infallible>(r);
                    }
                    if req.uri().path().starts_with("/echo-origin") {
                        // an app that echoes the origin secret (a debug page would)
                        let seen = req
                            .headers()
                            .get_all("x-origin-auth")
                            .iter()
                            .map(|v| v.to_str().unwrap_or("?").to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        let mut r = Response::new(Full::new(Bytes::from(format!("origin={seen}"))));
                        if let Ok(v) = seen.parse() {
                            r.headers_mut().insert("x-origin-auth", v);
                        }
                        r.headers_mut()
                            .insert("content-type", "text/plain".parse().unwrap());
                        return Ok::<_, Infallible>(r);
                    }
                    if req.uri().path().starts_with("/leak") {
                        // an app that leaks a database error, padded to `?pad=N` bytes
                        let pad: usize = req
                            .uri()
                            .query()
                            .and_then(|q| q.strip_prefix("pad="))
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(0);
                        let body = format!(
                            "<html><body>You have an error in your SQL syntax; check the manual{}</body></html>",
                            "x".repeat(pad)
                        );
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        r.headers_mut()
                            .insert("content-type", "text/html".parse().unwrap());
                        return Ok::<_, Infallible>(r);
                    }
                    let body = format!("upstream {} {} bot_score={score}", req.method(), req.uri());
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

pub(super) struct Gw {
    pub(super) addr: SocketAddr,
    pub(super) admin: SocketAddr,
    pub(super) state: Arc<State>,
}

pub(super) async fn start_gateway(extra: &str) -> Gw {
    start_gateway_for(start_upstream().await, extra).await
}

pub(super) async fn start_gateway_for(up: SocketAddr, extra: &str) -> Gw {
    let toml = format!(
        "upstream = \"http://{up}\"\nmax_body_bytes = 100000\n{extra}\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n[challenge]\ndifficulty = 8\n"
    );
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, Some(al)).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    Gw { addr, admin, state }
}

pub(super) struct Resp {
    pub(super) status: StatusCode,
    pub(super) headers: hyper::HeaderMap,
    pub(super) body: String,
}

pub(super) async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl AsRef<[u8]>,
) -> Resp {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut b = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = client
        .request(
            b.body(Full::new(Bytes::copy_from_slice(body.as_ref())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

pub(super) fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    let i = s.find(start).unwrap() + start.len();
    let j = s[i..].find(end).unwrap() + i;
    &s[i..j]
}

/// Reads one response from a raw connection; returns the status.
pub(super) async fn raw_status(s: &mut tokio::net::TcpStream) -> u16 {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut tmp).await.unwrap();
        assert!(n > 0, "connection closed before a response");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    while buf.len() < head_end + len {
        let n = s.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    head[9..12].parse().unwrap()
}

/// Waits up to 3 s for `done`.
pub(super) async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

/// The whole gateway (`run_until`): its address, the trigger that starts the graceful
/// shutdown, and the task that ends when the shutdown is done.
pub(super) async fn run_gateway(
    toml: &str,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let cfg = GatewayConfig::from_toml_str(toml).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(pattern_guard_gateway::run_until(
        cfg,
        None,
        l,
        None,
        async {
            let _ = stopped.await;
        },
    ));
    (addr, stop, server)
}

pub(super) async fn log_lines(path: &std::path::Path, n: usize) -> Vec<serde_json::Value> {
    for _ in 0..100 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        // complete lines only: the writer may be in the middle of the next one
        let complete = text.rfind('\n').map_or("", |i| &text[..=i]);
        if complete.lines().count() >= n {
            return complete
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("fewer than {n} decision-log lines in {}", path.display());
}

pub(super) fn test_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("pg-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The decision-log lines, once at least `n` of them satisfy `pred` (waits up to 3 s).
pub(super) async fn log_lines_where(
    log: &std::path::Path,
    n: usize,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    let lines = || -> Vec<serde_json::Value> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    };
    wait_for("decision-log lines", || {
        lines().iter().filter(|v| pred(v)).count() >= n
    })
    .await;
    lines()
}

pub(super) const JWT_SECRET: &str = "e2e-secret-e2e-secret-e2e-secret-0001";

/// An HS256 token for `sub`, valid for an hour, signed with `secret`.
pub(super) fn jwt(sub: &str, secret: &str) -> String {
    use hmac::{Hmac, Mac};
    use pattern_guard_gateway::identity::jwt::b64url_encode;
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let msg = format!(
        "{}.{}",
        b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#),
        b64url_encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#).as_bytes())
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(msg.as_bytes());
    format!("{msg}.{}", b64url_encode(&mac.finalize().into_bytes()))
}

pub(super) async fn start_gateway_toml(toml: &str) -> Gw {
    let cfg = GatewayConfig::from_toml_str(toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, Some(al)).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    Gw { addr, admin, state }
}

/// `application/x-www-form-urlencoded` value: every byte but letters and digits escaped.
pub(super) fn form_value(v: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// An upstream that accepts a WebSocket upgrade on any path and echoes the bytes it
/// gets; without the upgrade headers it answers 426.
pub(super) async fn start_ws_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                    let upgrade = req
                        .headers()
                        .get("upgrade")
                        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
                    if !upgrade {
                        let mut r = Response::new(Full::new(Bytes::from("upgrade required")));
                        *r.status_mut() = StatusCode::UPGRADE_REQUIRED;
                        return Ok::<_, Infallible>(r);
                    }
                    let on = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(io) = on.await {
                            let mut io = TokioIo::new(io);
                            let mut buf = [0u8; 64];
                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    let mut r = Response::new(Full::new(Bytes::new()));
                    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    r.headers_mut()
                        .insert("connection", "upgrade".parse().unwrap());
                    r.headers_mut()
                        .insert("upgrade", "websocket".parse().unwrap());
                    Ok(r)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

pub(super) const TLS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testdata/tls");

/// The decision-log line of `url`.
pub(super) fn line_of<'a>(lines: &'a [serde_json::Value], url: &str) -> &'a serde_json::Value {
    (lines.iter())
        .find(|l| l["http"]["url"] == url)
        .unwrap_or_else(|| panic!("no line for {url}"))
}
