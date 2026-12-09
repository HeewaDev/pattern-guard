//! Malformed requests: what the HTTP parser or the body framing refuses is counted.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::harness::{closed, eventually, read_response, roundtrip, start_gateway, start_upload};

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
