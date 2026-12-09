//! `[tls]`: HTTP/2 and JA4 over TLS, and connections that never start a request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};

use crate::harness::{TLS_DIR, start_gateway, start_gateway_for, start_ws_upstream, wait_for};

/// A TLS connection to the gateway for `localhost`, offering `alpn`.
async fn tls_connect(
    addr: SocketAddr,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(format!("{TLS_DIR}/ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap()
}

#[tokio::test]
async fn tls_with_http2_and_ja4_fingerprints() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let log = std::env::temp_dir().join(format!("pg-tls-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "[tls]\nenabled = true\ncert = \"{TLS_DIR}/cert.pem\"\nkey = \"{TLS_DIR}/key.pem\"\n\
         [log]\ndecisions = \"{}\"\ninclude_allowed = true\n",
        log.display()
    ))
    .await;
    // HTTP/1.1 over TLS
    let mut s = tls_connect(gw.addr, &[b"http/1.1"]).await;
    s.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("upstream GET /hello"), "{out}");
    // HTTP/2 over TLS (ALPN h2)
    let s = tls_connect(gw.addr, &[b"h2", b"http/1.1"]).await;
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut send_req, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(s))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .uri("https://localhost/h2-path")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_req.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), hyper::Version::HTTP_2);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("/h2-path"));
    // the JA4 of each connection is logged: TLS 1.3, SNI, ALPN h1 then h2
    tokio::time::sleep(Duration::from_millis(300)).await;
    let lines = std::fs::read_to_string(&log).unwrap_or_default();
    let ja4: Vec<String> = lines
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["tls"]["ja4"].as_str().map(str::to_string))
        .collect();
    assert_eq!(ja4.len(), 2, "{lines}");
    assert!(
        ja4[0].starts_with("t13d") && ja4[0][8..10] == *"h1",
        "{ja4:?}"
    );
    assert!(
        ja4[1].starts_with("t13d") && ja4[1][8..10] == *"h2",
        "{ja4:?}"
    );
    assert_eq!(ja4[0].len(), 36, "{ja4:?}");
    // plain HTTP on the TLS listener: no answer, the connection is closed
    let mut plain = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    plain
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut buf)).await;
    assert!(!String::from_utf8_lossy(&buf).contains("200"), "{buf:?}");
    let _ = std::fs::remove_file(&log);
}

/// What a raw HTTP/2 client sends: the preface, an empty SETTINGS frame, and a HEADERS
/// frame on stream 1 without END_HEADERS (`:method GET`, `:scheme http`), never continued.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const H2_SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

const H2_PARTIAL_HEADERS: &[u8] = &[0, 0, 2, 1, 0, 0, 0, 0, 1, 0x82, 0x86];

/// The types of the HTTP/2 frames in what the gateway sent (6: PING).
fn h2_frame_types(mut bytes: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while bytes.len() >= 9 {
        let len =
            (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]);
        types.push(bytes[3]);
        bytes = bytes.get(9 + len..).unwrap_or(&[]);
    }
    types
}

/// hyper's protocol detection after the TLS handshake has no timeout, and its HTTP/2
/// connections had none: with `header_read_timeout_secs = 1`, a client that sent nothing
/// after the handshake (ALPN h2 or http/1.1), half the HTTP/2 preface, the preface and
/// nothing more, or a HEADERS frame it never finished, still had its connection 4 s later
/// (until it closed it itself). Now the start of the connection must come within the
/// header timeout, and an HTTP/2 connection without a new request for that long is
/// pinged, and closed when the answer doesn't come within `write_timeout_secs`. A live
/// client answers the pings: its idle connection stays. HTTP/1.1 and WebSocket tunnels
/// over TLS still work.
#[tokio::test]
async fn tls_connections_that_never_start_a_request_are_closed_live_http2_ones_kept() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tls = format!(
        "[tls]\nenabled = true\ncert = \"{TLS_DIR}/cert.pem\"\nkey = \"{TLS_DIR}/key.pem\"\n\
         [limits]\nheader_read_timeout_secs = 1\nwrite_timeout_secs = 1\n"
    );
    let gw = start_gateway(&tls).await;
    // a live HTTP/2 client: idle for longer than a ping and its answer take
    let s = tls_connect(gw.addr, &[b"h2"]).await;
    let (mut live, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(s))
            .await
            .unwrap();
    tokio::spawn(conn);
    // raw clients that answer nothing: (what, ALPN, bytes sent, closed after a PING)
    let raw: [(&str, &[u8], Vec<u8>, bool); 5] = [
        ("h2, nothing after the handshake", b"h2", vec![], false),
        (
            "http/1.1, nothing after the handshake",
            b"http/1.1",
            vec![],
            false,
        ),
        (
            "half the HTTP/2 preface",
            b"h2",
            H2_PREFACE[..10].to_vec(),
            false,
        ),
        (
            "the preface and SETTINGS, then nothing",
            b"h2",
            [H2_PREFACE, H2_SETTINGS].concat(),
            true,
        ),
        (
            "a HEADERS frame never finished",
            b"h2",
            [H2_PREFACE, H2_SETTINGS, H2_PARTIAL_HEADERS].concat(),
            true,
        ),
    ];
    let mut runs = Vec::new();
    for (what, alpn, bytes, pinged) in raw {
        let addr = gw.addr;
        runs.push(tokio::spawn(async move {
            let mut s = tls_connect(addr, &[alpn]).await;
            s.write_all(&bytes).await.unwrap();
            s.flush().await.unwrap();
            let t = std::time::Instant::now();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            let closed = loop {
                match tokio::time::timeout(Duration::from_secs(4), s.read(&mut buf)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => break true,
                    Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break false,
                }
            };
            (what, pinged, closed, t.elapsed(), got)
        }));
    }
    for run in runs {
        let (what, pinged, closed, after, got) = run.await.unwrap();
        assert!(closed, "{what}: still open after {after:?}");
        if pinged {
            let types = h2_frame_types(&got);
            assert!(types.contains(&6), "{what}: a PING first: {types:?}");
            assert!(after >= Duration::from_millis(1500), "{what}: {after:?}");
        } else {
            assert!(got.is_empty(), "{what}: closed unanswered: {got:?}");
        }
    }
    // half a preface, and the two HTTP/2 connections that never finished a request; the
    // silent ones are not counted
    let m = &gw.state.runtime.metrics;
    assert_eq!(m.rejected_header_timeout.load(Ordering::Relaxed), 3);
    // the live client answered the pings: its connection is still there
    tokio::time::sleep(Duration::from_secs(1)).await;
    let req = Request::builder()
        .uri("https://localhost/after-a-quiet-spell")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = live.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), hyper::Version::HTTP_2);
    // HTTP/1.1 over TLS: still parsed, and a request its parser refuses is counted
    let mut s = tls_connect(gw.addr, &[b"http/1.1"]).await;
    s.write_all(b"GET /a<b HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    let out = String::from_utf8_lossy(&out);
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
    wait_for("the parser's refusal", || {
        m.rejected_bad_request.load(Ordering::Relaxed) == 1
    })
    .await;
    // and a WebSocket over TLS is tunnelled
    let ws = start_gateway_for(
        start_ws_upstream().await,
        &format!("{tls}[websocket]\nenabled = true\n"),
    )
    .await;
    let mut s = tls_connect(ws.addr, &[b"http/1.1"]).await;
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).await.unwrap(), 1, "closed before the head");
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
    s.write_all(b"over TLS").await.unwrap();
    let mut echo = [0u8; 8];
    s.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"over TLS");
}
