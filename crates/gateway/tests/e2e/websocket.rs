//! `[websocket]`: upgrades judged then tunnelled, idle tunnels, the caps.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::harness::{
    raw_status, send, start_gateway_for, start_gateway_toml, start_ws_upstream, wait_for,
};

/// A WebSocket handshake on a raw connection: the status line, and the stream to talk on.
async fn ws_handshake(gw: SocketAddr, path: &str, ip: &str) -> (String, tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         X-Forwarded-For: {ip}\r\n\r\n"
    );
    // a connection over the per-IP cap is closed unanswered: an empty status line
    let _ = s.write_all(req.as_bytes()).await;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if !matches!(s.read(&mut b).await, Ok(1)) {
            break;
        }
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    (head.lines().next().unwrap_or("").to_string(), s)
}

#[tokio::test]
async fn websocket_upgrades_are_judged_then_tunnelled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = start_ws_upstream().await;
    let gw = start_gateway_for(up, "[websocket]\nenabled = true\npaths = [\"/ws\"]\n").await;
    // an allowed handshake: 101, then bytes both ways
    let (status, mut s) = ws_handshake(gw.addr, "/ws/chat", "198.51.100.30").await;
    assert!(status.contains("101"), "{status}");
    s.write_all(b"hello through the gateway").await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello through the gateway");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_websocket_tunnels 1")
            && m.contains("pattern_guard_websocket_upgrades_total{result=\"tunnelled\"} 1"),
        "{m}"
    );
    drop(s);
    // the handshake is inspected like any request
    let (status, _) = ws_handshake(
        gw.addr,
        "/ws/chat?room=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        "198.51.100.31",
    )
    .await;
    assert!(status.contains("403"), "{status}");
    // a path not listed doesn't upgrade: the app answers the plain request
    let (status, _) = ws_handshake(gw.addr, "/api/stream", "198.51.100.32").await;
    assert!(status.contains("426"), "{status}");
}

/// A tunnel is idle by nature: with no bytes waiting for the client, the write timeout
/// (`limits.write_timeout_secs`) never runs, however long the quiet spell.
#[tokio::test]
async fn websocket_tunnels_stay_open_past_the_write_timeout_while_idle() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = start_ws_upstream().await;
    let extra = "[websocket]\nenabled = true\n[limits]\nwrite_timeout_secs = 1\n";
    let gw = start_gateway_for(up, extra).await;
    let (status, mut s) = ws_handshake(gw.addr, "/ws", "198.51.100.33").await;
    assert!(status.contains("101"), "{status}");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    s.write_all(b"still here").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"still here");
    let cut = gw
        .state
        .runtime
        .metrics
        .rejected_write_timeout
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(cut, 0);
}

#[tokio::test]
async fn websocket_is_off_by_default_and_capped() {
    let up = start_ws_upstream().await;
    let gw = start_gateway_for(up, "").await;
    let (status, _) = ws_handshake(gw.addr, "/ws", "198.51.100.40").await;
    assert!(
        status.contains("426"),
        "not passed through by default: {status}"
    );
    let gw = start_gateway_for(up, "[websocket]\nenabled = true\nmax_tunnels = 1\n").await;
    let (first, _keep) = ws_handshake(gw.addr, "/ws", "198.51.100.41").await;
    assert!(first.contains("101"), "{first}");
    let (second, _) = ws_handshake(gw.addr, "/ws", "198.51.100.42").await;
    assert!(second.contains("503"), "max_tunnels: {second}");
}

/// hyper ends a connection's task when it hands the connection over to a tunnel, and the
/// task held the connection's slot of `limits.max_connections_per_ip`: with a cap of 2,
/// two open tunnels left the address's count at 0, and a third connection and a third
/// tunnel were let in (so one address could hold `max_tunnels`). A tunnel now holds the
/// slot for its whole life: tunnels and connections from one address share the cap, and
/// a page's tunnels and its requests fit in it together as before.
#[tokio::test]
async fn websocket_tunnels_hold_their_connection_slot() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = start_ws_upstream().await;
    // no trusted proxy: the per-IP cap applies to this test's own 127.0.0.1
    let gw = start_gateway_toml(&format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[websocket]\nenabled = true\n\
         [limits]\nmax_connections_per_ip = 3\n"
    ))
    .await;
    let me: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let held = || {
        let conns = gw.state.runtime.conns.lock().unwrap();
        conns.get(&me).copied().unwrap_or(0)
    };
    // a page: two tunnels and a keep-alive connection for its requests, within the cap
    let mut tunnels = Vec::new();
    for _ in 0..2 {
        let (status, s) = ws_handshake(gw.addr, "/ws", "198.51.100.60").await;
        assert!(status.contains("101"), "{status}");
        tunnels.push(s);
    }
    let mut page = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    for _ in 0..2 {
        page.write_all(b"GET /app HTTP/1.1\r\nHost: shop.example\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(raw_status(&mut page).await, 426, "the app's own answer");
    }
    for s in &mut tunnels {
        s.write_all(b"hi").await.unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hi");
    }
    assert_eq!(held(), 3, "two tunnels and the page's connection");
    // the cap is full: one more connection and one more tunnel are closed unanswered
    let mut extra = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let _ = extra
        .write_all(b"GET /app HTTP/1.1\r\nHost: shop.example\r\n\r\n")
        .await;
    let mut b = [0u8; 64];
    let got = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut b))
        .await
        .expect("closed, not left waiting");
    assert!(
        matches!(got, Ok(0) | Err(_)),
        "one more connection: {:?}",
        got.map(|n| String::from_utf8_lossy(&b[..n]).into_owned())
    );
    let (status, _) = ws_handshake(gw.addr, "/ws", "198.51.100.60").await;
    assert_eq!(status, "", "one more tunnel");
    let rejected = &gw.state.runtime.metrics.connections_rejected;
    assert_eq!(rejected.load(Ordering::Relaxed), 2);
    // a tunnel that closes gives its slot back
    drop(tunnels.pop());
    wait_for("the closed tunnel's slot", || held() == 2).await;
    let (status, _keep) = ws_handshake(gw.addr, "/ws", "198.51.100.60").await;
    assert!(status.contains("101"), "{status}");
}
