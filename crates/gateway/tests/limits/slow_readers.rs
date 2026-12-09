//! Slow readers: a client that stops reading is cut after the write timeout, a slow
//! download that keeps moving is not.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::harness::{eventually, read_some, start_gateway_for};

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
