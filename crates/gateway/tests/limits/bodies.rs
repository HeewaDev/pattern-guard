//! Request bodies: the body timeout, the shared budget for buffered bodies, the
//! in-flight cap per client and the body limit.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::harness::{
    closed, eventually, read_response, roundtrip, start_gateway, start_gateway_for,
    start_recording_upstream, start_upload, start_upload_with,
};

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
