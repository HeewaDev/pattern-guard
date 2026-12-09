//! Slow upstream answers: what came within the upstream timeout is scanned and passed on.

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::harness::{eventually, read_some, roundtrip, start_gateway_for};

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
