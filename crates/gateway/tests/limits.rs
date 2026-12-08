//! Resource limits end to end: real upstream + gateway over TCP, raw HTTP/1.1 so a test
//! can trickle, stall or oversize any part of a request.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
async fn start_recording_upstream(bodies: Option<Arc<Mutex<Vec<Bytes>>>>) -> SocketAddr {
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

/// Upstream app that answers text/plain, chunked: `first` at once, then nothing more,
/// keeping the connection open (an answer it stalls in).
async fn start_stalling_upstream(first: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = [0u8; 4096];
                let _ = s.read(&mut head).await; // a GET: the head is all there is
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n",
                    first.len()
                );
                let _ = s.write_all(answer.as_bytes()).await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    addr
}

/// Upstream app whose every answer is `len` bytes of `x` (a large download).
async fn start_big_upstream(len: usize) -> SocketAddr {
    let body = Bytes::from(vec![b'x'; len]);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let body = body.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    let body = body.clone();
                    async move { Ok::<_, Infallible>(Response::new(Full::new(body))) }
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
async fn start_gateway(extra: &str) -> (SocketAddr, Arc<State>) {
    start_gateway_for(start_upstream().await, extra).await
}

/// [`start_gateway`] in front of the upstream at `up`.
async fn start_gateway_for(up: SocketAddr, extra: &str) -> (SocketAddr, Arc<State>) {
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
async fn read_some(s: &mut TcpStream, buf: &mut [u8]) -> usize {
    tokio::time::timeout(Duration::from_secs(10), s.read(buf))
        .await
        .expect("no response within 10 s")
        .unwrap()
}

/// Reads one HTTP/1.1 response (head + Content-Length body); returns status and head.
async fn read_response(s: &mut TcpStream) -> (u16, String) {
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
async fn roundtrip(s: &mut TcpStream, head: &str, body: &[u8]) -> u16 {
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    read_response(s).await.0
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-limits-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_for_lines(path: &std::path::Path, n: usize) -> Vec<String> {
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(path) {
            let lines: Vec<String> = s.lines().map(str::to_string).collect();
            if lines.len() >= n {
                return lines;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("decision log {} has fewer than {n} lines", path.display());
}

/// Polls `f` every 20 ms for up to 5 s.
async fn eventually(what: &str, f: impl Fn() -> bool) {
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
async fn start_upload(gw: SocketAddr, len: usize, part: &[u8]) -> TcpStream {
    start_upload_with(gw, "", len, part).await
}

/// `start_upload` with extra header lines (each ending in `\r\n`).
async fn start_upload_with(gw: SocketAddr, extra: &str, len: usize, part: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(gw).await.unwrap();
    let head = format!("POST /upload HTTP/1.1\r\nhost: x\r\n{extra}content-length: {len}\r\n\r\n");
    s.write_all(head.as_bytes()).await.unwrap();
    s.write_all(part).await.unwrap();
    s
}

/// True once the gateway has closed the connection (reads return EOF or an error).
async fn closed(s: &mut TcpStream) -> bool {
    let mut b = [0u8; 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(2), s.read(&mut b)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => continue,
            Err(_) => return false,
        }
    }
}

// ---------------------------------------------------------------- slow readers

/// A connection to `gw` with a small receive buffer that has sent `GET /big` and read
/// the answer's head, then stops reading.
async fn start_download(gw: SocketAddr) -> TcpStream {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let mut s = sock.connect(gw).await.unwrap();
    s.write_all(b"GET /big HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(read_some(&mut s, &mut b).await, 1, "closed before the head");
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    s
}

/// Reads until the connection ends (EOF or an error); returns the bytes read.
async fn drain(s: &mut TcpStream) -> usize {
    let mut total = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return total,
            Ok(Ok(n)) => total += n,
            Err(_) => panic!("neither data nor an end within 10 s"),
        }
    }
}

/// slowhttptest -X (slow read) kept every connection, and the answer's buffers with it
/// (0.8–1.2 MiB each), for as long as the client kept its window shut: there was no
/// write timeout towards clients.
#[tokio::test]
async fn a_client_that_stops_reading_is_cut_after_write_timeout() {
    let up = start_big_upstream(32 * 1024 * 1024).await;
    let (gw, state) = start_gateway_for(up, "[limits]\nwrite_timeout_secs = 1\n").await;
    let mut s = start_download(gw).await;
    let m = &state.runtime.metrics;
    // the buffers fill in milliseconds, then nothing moves for a second
    eventually("the write timeout", || {
        m.rejected_write_timeout.load(Relaxed) == 1
    })
    .await;
    let got = drain(&mut s).await;
    assert!(got < 32 * 1024 * 1024, "cut before the end ({got} bytes)");
}

/// The write timeout is about progress, not a deadline: a download that pauses for
/// less than the limit each time, longer than it in all, gets every byte.
#[tokio::test]
async fn a_slow_download_that_keeps_moving_is_not_cut() {
    let len = 16 * 1024 * 1024;
    let up = start_big_upstream(len).await;
    let (gw, state) = start_gateway_for(up, "[limits]\nwrite_timeout_secs = 1\n").await;
    let mut s = start_download(gw).await;
    let t = Instant::now();
    let mut got = 0;
    let mut buf = vec![0u8; 64 * 1024];
    // four pauses of 0.5 s (the gateway's writes wait meanwhile: 16 MiB is more than
    // the buffers on the way hold), then the rest at full speed
    for _ in 0..4 {
        let until = got + 512 * 1024;
        while got < until {
            let n = read_some(&mut s, &mut buf).await;
            assert!(n > 0, "cut after {got} bytes");
            got += n;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    while got < len {
        let n = read_some(&mut s, &mut buf).await;
        assert!(n > 0, "cut after {got} bytes");
        got += n;
    }
    assert!(t.elapsed() > Duration::from_secs(2));
    assert_eq!(got, len, "every byte arrived");
    assert_eq!(
        state.runtime.metrics.rejected_write_timeout.load(Relaxed),
        0
    );
}

// ---------------------------------------------------------------- slow upstream answers

/// `[response_inspection]` read an answer until `max_bytes` or its end with no time
/// limit: an answer the upstream stalled in held its bytes of
/// `limits.max_buffered_response_bytes`, and its client got nothing, for as long as the
/// stall (1 092 answers stalled after 240 KiB held the whole 256 MiB for 90 s). Now
/// what has come within `upstream_timeout_secs` is scanned and passed on.
#[tokio::test]
async fn an_answer_the_upstream_stalls_in_is_scanned_as_far_as_it_got() {
    let extra = "upstream_timeout_secs = 1\n[response_inspection]\nenabled = true\n";
    let up = start_stalling_upstream("all fine so far").await;
    let (gw, state) = start_gateway_for(up, extra).await;
    let mut s = TcpStream::connect(gw).await.unwrap();
    s.write_all(b"GET /export HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    let t = Instant::now();
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !String::from_utf8_lossy(&got).contains("all fine so far") {
        let n = read_some(&mut s, &mut buf).await;
        assert!(n > 0, "closed: {}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got.starts_with(b"HTTP/1.1 200"));
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let m = &state.runtime.metrics;
    eventually("the bytes read handed on", || {
        m.buffered_response_bytes.load(Relaxed) == 0
    })
    .await;
    // what came is still inspected: a leak in it replaces the answer (prevent mode)
    let up =
        start_stalling_upstream("You have an error in your SQL syntax; check the manual").await;
    let (gw, _) = start_gateway_for(up, extra).await;
    let mut s = TcpStream::connect(gw).await.unwrap();
    let status = roundtrip(&mut s, "GET /export HTTP/1.1\r\nhost: x\r\n\r\n", b"").await;
    assert_eq!(status, 500);
}

// ---------------------------------------------------------------- slow headers

/// slowhttptest -H (slowloris) from 250 addresses: 1 000 connections closed by the
/// header timeout, and no metric moved. A head that started and never finished is now
/// counted; the same timeout closing an idle keep-alive connection, or one that never
/// sent a byte, is not.
#[tokio::test]
async fn a_head_that_never_finishes_is_counted_idle_connections_are_not() {
    let (gw, state) = start_gateway("[limits]\nheader_read_timeout_secs = 1\n").await;
    let mut slow = TcpStream::connect(gw).await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nx-a: b\r\n")
        .await
        .unwrap();
    let mut idle = TcpStream::connect(gw).await.unwrap();
    assert_eq!(
        roundtrip(&mut idle, "GET / HTTP/1.1\r\nhost: x\r\n\r\n", b"").await,
        200
    );
    let mut silent = TcpStream::connect(gw).await.unwrap();
    // all three are closed by the timeout
    assert!(closed(&mut slow).await, "slowloris closed");
    assert!(closed(&mut idle).await, "idle keep-alive closed");
    assert!(closed(&mut silent).await, "silent connection closed");
    let m = &state.runtime.metrics;
    eventually("the slowloris count", || {
        m.rejected_header_timeout.load(Relaxed) == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        m.rejected_header_timeout.load(Relaxed),
        1,
        "only the slowloris"
    );
}

// ---------------------------------------------------------------- malformed requests

/// The OWASP CRS tests through go-ftw: 25 requests answered 400 by the HTTP parser (a raw
/// `<`, `>`, `"`, `{` or `[` in the target), 20 of them attacks, and a 400 for a body whose
/// chunked framing broke, moved no metric: an attacker's malformed requests left no trace.
/// Both are counted now; which requests are refused is unchanged. A client gone mid-body
/// and a clean close are not refusals and are not counted.
#[tokio::test]
async fn requests_the_parser_or_the_body_framing_refuses_are_counted() {
    let (gw, state) = start_gateway("").await;
    let m = &state.runtime.metrics;
    let bad_request = || m.rejected_bad_request.load(Relaxed);
    let bad_body = || m.rejected_bad_body.load(Relaxed);
    for target in ["/search?q=<script>alert(1)</script>", "/a>b", "/x?q=\"a"] {
        let mut s = TcpStream::connect(gw).await.unwrap();
        let head = format!("GET {target} HTTP/1.1\r\nhost: x\r\n\r\n");
        assert_eq!(roundtrip(&mut s, &head, b"").await, 400, "{target}");
        assert!(
            closed(&mut s).await,
            "{target}: connection closed after the 400"
        );
    }
    eventually("the parser's refusals", || bad_request() == 3).await;

    // a chunk size that isn't hex
    let mut s = TcpStream::connect(gw).await.unwrap();
    s.write_all(b"POST /upload HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    s.write_all(b"zz\r\nhello\r\n0\r\n\r\n").await.unwrap();
    let (status, head) = read_response(&mut s).await;
    assert_eq!(status, 400);
    assert!(head.contains("connection: close"), "{head}");
    assert_eq!(bad_body(), 1);

    // a client gone mid-body: refused to no one, not counted
    let s = start_upload(gw, 100, b"0123456789").await;
    eventually("the first bytes buffered", || {
        m.buffered_body_bytes.load(Relaxed) == 10
    })
    .await;
    drop(s);
    eventually("the request ended", || {
        m.buffered_body_bytes.load(Relaxed) == 0
    })
    .await;
    // a clean close after a request
    let mut s = TcpStream::connect(gw).await.unwrap();
    assert_eq!(
        roundtrip(&mut s, "GET / HTTP/1.1\r\nhost: x\r\n\r\n", b"").await,
        200
    );
    drop(s);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!((bad_request(), bad_body()), (3, 1));
    let metrics = m.render_with(0, (0, 0, 0));
    for line in [
        "pattern_guard_requests_rejected_total{reason=\"bad_request\"} 3",
        "pattern_guard_requests_rejected_total{reason=\"bad_body\"} 1",
        "pattern_guard_requests_rejected_total{reason=\"header_timeout\"} 0",
    ] {
        assert!(metrics.lines().any(|l| l == line), "{line}\n{metrics}");
    }
}

// ---------------------------------------------------------------- request bodies

/// The header timeout only covered the head: a body trickled one byte at a time kept
/// a request (its buffer and its connection) open indefinitely.
#[tokio::test]
async fn slow_body_gets_408() {
    let (gw, state) = start_gateway("[limits]\nbody_read_timeout_secs = 1\n").await;
    let mut s = start_upload(gw, 8, b"").await;
    let t = Instant::now();
    // one byte every 300 ms: far below 1 KiB/s; the old gateway answered 200 after 2.4 s
    for _ in 0..8 {
        if s.write_all(b"a").await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if t.elapsed() > Duration::from_millis(1500) {
            break;
        }
    }
    let (status, head) = read_response(&mut s).await;
    assert_eq!(status, 408);
    assert!(head.contains("connection: close"), "{head}");
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(closed(&mut s).await, "connection closed after the 408");
    assert_eq!(state.runtime.metrics.rejected_body_timeout.load(Relaxed), 1);
    assert_eq!(state.runtime.metrics.buffered_body_bytes.load(Relaxed), 0);
}

/// With `body_min_bytes_per_sec = 0` only a stall counts: a slow trickle passes, a
/// client that stops sending mid-body gets 408. Fast bodies are never affected.
#[tokio::test]
async fn stalled_body_gets_408_and_fast_bodies_pass() {
    let (gw, _state) = start_gateway(
        "max_body_bytes = 2000000\n[limits]\nbody_read_timeout_secs = 1\nbody_min_bytes_per_sec = 0\n",
    )
    .await;
    let mut s = start_upload(gw, 8, b"").await;
    let t = Instant::now();
    for _ in 0..4 {
        s.write_all(b"a").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    // the trickle outlasted the 1 s period; the stall after the last byte (sent at
    // 1.2 s) times out one period later
    let (status, _) = read_response(&mut s).await;
    assert_eq!(status, 408);
    assert!(
        t.elapsed() >= Duration::from_millis(2000),
        "{:?}",
        t.elapsed()
    );

    let body = vec![b'x'; 1_500_000];
    let mut s = TcpStream::connect(gw).await.unwrap();
    let head = format!(
        "POST /upload HTTP/1.1\r\nhost: x\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    assert_eq!(roundtrip(&mut s, &head, &body).await, 200);
}

/// Bodies being buffered share one budget: 40 connections each withholding the last byte
/// of a 10 MiB body used to hold 405 MiB. Over the budget → 503, and the body never
/// reaches the upstream; the reservation is released when a request ends, however it
/// ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn buffered_bodies_share_a_budget() {
    let mib = 1024 * 1024;
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let up = start_recording_upstream(Some(bodies.clone())).await;
    let (gw, state) = start_gateway_for(
        up,
        &format!(
            "max_body_bytes = {mib}\n[limits]\nmax_buffered_body_bytes = {}\n",
            2 * mib
        ),
    )
    .await;
    let part = vec![b'a'; 900 * 1024];
    let a = start_upload(gw, mib, &part).await;
    let b = start_upload(gw, mib, &part).await;
    let m = state.runtime.metrics.clone();
    eventually("two stalled bodies buffered", || {
        m.buffered_body_bytes.load(Relaxed) == 2 * part.len() as u64
    })
    .await;
    // a third body doesn't fit, sent whole (one the gateway let through would reach the
    // upstream). The gateway answers and closes before it has read all of it, so sending
    // the rest can fail with a reset (when the socket buffers hold less than what is
    // still unsent); the answer went first and is read all the same
    let mut c = TcpStream::connect(gw).await.unwrap();
    let head = format!("POST /upload HTTP/1.1\r\nhost: x\r\ncontent-length: {mib}\r\n\r\n");
    c.write_all(head.as_bytes()).await.unwrap();
    let _ = c.write_all(&vec![b'c'; mib]).await;
    let (status, answer) = read_response(&mut c).await;
    assert_eq!(status, 503);
    assert!(answer.contains("retry-after: 1"), "{answer}");
    assert_eq!(state.runtime.metrics.rejected_body_budget.load(Relaxed), 1);
    assert_eq!(
        state.runtime.metrics.buffered_body_bytes.load(Relaxed),
        2 * part.len() as u64,
        "the refused body released its share"
    );
    // clients that go away release theirs too
    drop((a, b));
    eventually("budget released", || {
        m.buffered_body_bytes.load(Relaxed) == 0
    })
    .await;
    let mut d = TcpStream::connect(gw).await.unwrap();
    assert_eq!(roundtrip(&mut d, &head, &vec![b'd'; mib]).await, 200);
    assert_eq!(state.runtime.metrics.buffered_body_bytes.load(Relaxed), 0);
    // the upstream got that one body whole, and nothing of the refused or abandoned ones
    // (each as its length and first byte)
    let got: Vec<_> = (bodies.lock().unwrap().iter())
        .map(|b| (b.len(), b.first().copied()))
        .collect();
    assert_eq!(got, [(mib, Some(b'd'))]);
}

/// Behind a trusted proxy every client arrives from the proxy's address, which is exempt
/// from the per-peer connection cap: one client could hold any number of requests. The
/// in-flight cap counts the resolved client IP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_requests_are_capped_per_resolved_client() {
    let (gw, state) = start_gateway(
        "[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n[limits]\nmax_requests_in_flight_per_ip = 2\n[access]\nallow = [\"198.51.100.0/24\"]\n",
    )
    .await;
    let from = |ip: &str| format!("x-forwarded-for: {ip}\r\n");
    let get = |ip: &str| format!("GET / HTTP/1.1\r\nhost: x\r\nx-forwarded-for: {ip}\r\n\r\n");
    // client .5 holds two requests (stalled uploads) through the proxy
    let a = start_upload_with(gw, &from("203.0.113.5"), 100, b"half").await;
    let b = start_upload_with(gw, &from("203.0.113.5"), 100, b"half").await;
    let st = state.clone();
    eventually("two requests in flight", move || {
        st.runtime
            .in_flight
            .lock()
            .unwrap()
            .get(&"203.0.113.5".parse().unwrap())
            == Some(&2)
    })
    .await;
    // a third from the same client is refused …
    let mut s = TcpStream::connect(gw).await.unwrap();
    s.write_all(get("203.0.113.5").as_bytes()).await.unwrap();
    let (status, head) = read_response(&mut s).await;
    assert_eq!(status, 429);
    assert!(head.contains("retry-after: 1"), "{head}");
    assert_eq!(state.runtime.metrics.rejected_in_flight.load(Relaxed), 1);
    // … other clients behind the same proxy, and allow-listed ones, are not
    let mut s = TcpStream::connect(gw).await.unwrap();
    assert_eq!(roundtrip(&mut s, &get("203.0.113.6"), b"").await, 200);
    let c = start_upload_with(gw, &from("198.51.100.7"), 100, b"half").await;
    let d = start_upload_with(gw, &from("198.51.100.7"), 100, b"half").await;
    let mut s = TcpStream::connect(gw).await.unwrap();
    assert_eq!(roundtrip(&mut s, &get("198.51.100.7"), b"").await, 200);
    // finishing (or abandoning) a request frees its slot
    drop((a, b, c, d));
    let st = state.clone();
    eventually("slots released", move || {
        st.runtime.in_flight.lock().unwrap().is_empty()
    })
    .await;
    let mut s = TcpStream::connect(gw).await.unwrap();
    assert_eq!(roundtrip(&mut s, &get("203.0.113.5"), b"").await, 200);
}

/// `Content-Length` over `max_body_bytes` is refused before any of the body is read.
#[tokio::test]
async fn oversized_content_length_is_refused_up_front() {
    let (gw, state) = start_gateway("max_body_bytes = 1000\n").await;
    let mut s = start_upload(gw, 1_000_000, b"").await;
    let (status, head) = read_response(&mut s).await;
    assert_eq!(status, 413);
    assert!(head.contains("connection: close"));
    assert_eq!(state.runtime.metrics.body_too_large.load(Relaxed), 1);
    // a chunked body without a length is still cut off at the limit
    let mut s = TcpStream::connect(gw).await.unwrap();
    let chunk = format!("{:x}\r\n{}\r\n", 600, "c".repeat(600));
    let req = format!(
        "POST /upload HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked\r\n\r\n{chunk}{chunk}0\r\n\r\n"
    );
    assert_eq!(roundtrip(&mut s, &req, b"").await, 413);
}

// ---------------------------------------------------------------- decision log

/// A 300 KB Host header used to be copied whole into the decision-log line.
#[tokio::test]
async fn decision_log_truncates_huge_client_values() {
    let dir = temp_dir("huge-host");
    let log = dir.join("decisions.jsonl");
    let (gw, _state) = start_gateway(&format!("[log]\ndecisions = \"{}\"\n", log.display())).await;
    let host = "h".repeat(300_000);
    let ua = "u".repeat(50_000);
    let mut s = TcpStream::connect(gw).await.unwrap();
    let head = format!(
        "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nhost: {host}\r\nuser-agent: {ua}\r\n\r\n"
    );
    // over the protocol header limit: blocked and logged
    assert_eq!(roundtrip(&mut s, &head, b"").await, 431);
    let lines = wait_for_lines(&log, 1).await;
    assert!(
        lines[0].len() < 16 * 1024,
        "decision-log line of {} bytes",
        lines[0].len()
    );
    let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let logged = v["http"]["hostname"].as_str().unwrap();
    assert!(
        logged.starts_with("hhhh") && logged.ends_with('…'),
        "{logged}"
    );
    assert!(
        v["http"]["http_user_agent"]
            .as_str()
            .unwrap()
            .ends_with('…')
    );
    assert_eq!(v["pattern_guard"]["layer"], "protocol");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every WAF finding used to be written to the line: a 31 KB cookie of tiny XSS crumbs
/// (1 300 findings) gave a 247 KB line. The strongest findings are kept, the rest
/// counted.
#[tokio::test]
async fn decision_log_caps_findings_per_line() {
    let dir = temp_dir("findings");
    let log = dir.join("decisions.jsonl");
    let (gw, _state) = start_gateway(&format!(
        "mode = \"detect\"\n[log]\ndecisions = \"{}\"\n",
        log.display()
    ))
    .await;
    let cookie = "a=<svg/onload=alert(1)>;".repeat(1300); // under the 32 KiB header limit
    let head = format!("GET / HTTP/1.1\r\nhost: x\r\ncookie: {cookie}\r\n\r\n");
    let mut s = TcpStream::connect(gw).await.unwrap();
    assert_eq!(roundtrip(&mut s, &head, b"").await, 200);
    let lines = wait_for_lines(&log, 1).await;
    println!(
        "request of {} bytes → decision-log line of {} bytes",
        head.len(),
        lines[0].len()
    );
    assert!(
        lines[0].len() < 16 * 1024,
        "decision-log line of {} bytes",
        lines[0].len()
    );
    let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let pg = &v["pattern_guard"];
    let logged = pg["waf"].as_array().unwrap().len();
    let omitted = pg["waf_omitted"].as_u64().unwrap() as usize;
    assert_eq!(logged, 16);
    assert!(omitted >= 1000, "{omitted} omitted");
    assert_eq!(pg["layer"], "waf");
    assert_eq!(v["event_type"], "alert");
    let _ = std::fs::remove_dir_all(&dir);
}

/// With a stalled writer (a FIFO nobody reads), queued lines are bounded by bytes, not
/// only by their count.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_log_queue_is_bounded_by_bytes() {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = temp_dir("fifo");
    let fifo = dir.join("decisions.fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    // If an assertion fails before the reader is opened, the writer would stay blocked
    // in open() and keep the runtime from shutting down: open (and close) it on drop.
    struct Unblock(PathBuf);
    impl Drop for Unblock {
        fn drop(&mut self) {
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0o4000)
                .open(&self.0);
        }
    }
    let _unblock = Unblock(fifo.clone());
    let budget = 64 * 1024;
    let (gw, state) = start_gateway(&format!(
        "mode = \"detect\"\n[limits]\ndecision_log_queue_bytes = {budget}\n[log]\ndecisions = \"{}\"\n",
        fifo.display()
    ))
    .await;
    // ~8 KB URL with one XSS finding: every request is logged with a ~9 KB line
    let pad = "a".repeat(8000);
    let mut s = TcpStream::connect(gw).await.unwrap();
    let n = 40;
    for _ in 0..n {
        let head = format!(
            "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E&pad={pad} HTTP/1.1\r\nhost: x\r\n\r\n"
        );
        assert_eq!(roundtrip(&mut s, &head, b"").await, 200);
    }
    let queued = state.runtime.log.as_ref().unwrap().queued_bytes();
    let dropped = state.runtime.metrics.decision_log_dropped.load(Relaxed);

    // Let the writer through (before any assertion: a writer blocked in open() would
    // keep the runtime from shutting down) and count what it had queued.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o4000) // O_NONBLOCK
        .open(&fifo)
        .unwrap();
    let (mut total, mut lines) = (0usize, 0usize);
    let mut buf = vec![0u8; 64 * 1024];
    let mut idle = Instant::now();
    while idle.elapsed() < Duration::from_secs(1) {
        match f.read(&mut buf) {
            Ok(n) if n > 0 => {
                total += n;
                lines += buf[..n].iter().filter(|b| **b == b'\n').count();
                idle = Instant::now();
            }
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    println!(
        "{n} logged requests, writer stalled: {lines} lines ({total} bytes) queued, {dropped} dropped"
    );
    assert!(queued <= budget, "{queued} bytes queued");
    assert!(dropped > 0, "nothing dropped");
    assert!(lines >= 1);
    assert!(total <= budget + lines, "{total} bytes were queued");
    assert_eq!(lines as u64 + dropped, n as u64);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- inventory

/// Templates of requests refused by `[protocol]` (a 62 KB path → 414) used to be
/// recorded, and a valid 8 KB path made an 8 KB route key (up to 10 000 of them).
#[tokio::test]
async fn inventory_skips_protocol_rejects_and_caps_templates() {
    let (gw, state) = start_gateway("").await;
    let seg = "/abcdefghijklmnopqrstuv"; // 23 bytes, kept as is in the template
    let mut s = TcpStream::connect(gw).await.unwrap();
    // 62 KB path: over protocol.max_url_bytes
    let head = format!("GET /huge{} HTTP/1.1\r\nhost: x\r\n\r\n", seg.repeat(2700));
    assert_eq!(roundtrip(&mut s, &head, b"").await, 414);
    // 7 KB path: accepted
    let head = format!("GET /long{} HTTP/1.1\r\nhost: x\r\n\r\n", seg.repeat(300));
    assert_eq!(roundtrip(&mut s, &head, b"").await, 200);
    let json = state.learned.inventory.to_json();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        v["count"], 1,
        "only the accepted request is recorded: {json:.200}"
    );
    let route = v["routes"][0]["route"].as_str().unwrap();
    assert!(route.starts_with("GET /long/abcdef"), "{route:.100}");
    assert!(route.ends_with('…'));
    assert!(
        json.len() < 2048,
        "/inventory is {} bytes for one route",
        json.len()
    );
}

// ---------------------------------------------------------------- reputation store

/// Trap bans used to add one store entry per client address, without a cap: behind a
/// trusted proxy or over IPv6, every request can carry a new address.
#[tokio::test]
async fn trap_bans_are_capped_and_aggregated_per_slash64() {
    let (gw, state) = start_gateway(
        "[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n[limits]\nmax_bans = 100\n[traps]\npaths = [\"/wp-login.php\"]\n",
    )
    .await;
    let mut s = TcpStream::connect(gw).await.unwrap();
    let hit = |xff: String| {
        format!("GET /wp-login.php HTTP/1.1\r\nhost: x\r\nx-forwarded-for: {xff}\r\n\r\n")
    };
    // 300 distinct IPv4 clients: the cap keeps the 100 latest bans
    for i in 0..300u32 {
        let xff = format!("10.0.{}.{}", i / 256, i % 256);
        assert_eq!(roundtrip(&mut s, &hit(xff), b"").await, 403);
    }
    let bans = state
        .learned
        .intel
        .list(pattern_guard_gateway::policy::bans::SOURCE);
    assert_eq!((state.learned.intel.len(), bans.len()), (100, 100));
    assert_eq!(state.learned.intel.evicted(), 200);
    assert!(
        state
            .learned
            .intel
            .lookup("10.0.1.43".parse().unwrap())
            .is_some()
    );
    assert!(
        state
            .learned
            .intel
            .lookup("10.0.0.0".parse().unwrap())
            .is_none()
    );

    // 500 addresses of one /64: merged into a single /64 ban after 16
    for i in 1..=500u32 {
        let xff = format!("2001:db8:1:2::{i:x}");
        assert_eq!(roundtrip(&mut s, &hit(xff), b"").await, 403);
    }
    let bans = state
        .learned
        .intel
        .list(pattern_guard_gateway::policy::bans::SOURCE);
    let nets: Vec<_> = bans.iter().filter(|(k, _)| k.contains('/')).collect();
    assert_eq!(nets.len(), 1, "{nets:?}");
    assert_eq!(nets[0].0, "2001:db8:1:2::/64");
    assert!(
        bans.iter()
            .all(|(k, _)| !k.starts_with("2001:db8:1:2::") || k.ends_with("/64")),
        "no single-address bans left in the /64"
    );
    assert!(state.learned.intel.len() <= 100);
    // an address of that /64 that never made a request is banned too
    let e = state
        .learned
        .intel
        .lookup("2001:db8:1:2:aaaa::1".parse().unwrap())
        .unwrap();
    assert_eq!(e.action, pattern_guard_gateway::intel::IntelAction::Ban);
    let mut fresh = TcpStream::connect(gw).await.unwrap();
    let head = "GET / HTTP/1.1\r\nhost: x\r\nx-forwarded-for: 2001:db8:1:2:bbbb::7\r\n\r\n";
    assert_eq!(roundtrip(&mut fresh, head, b"").await, 403);
}
