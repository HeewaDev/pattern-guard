//! Slow headers: the header timeout, and what it counts.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::harness::{closed, eventually, roundtrip, start_gateway};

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
