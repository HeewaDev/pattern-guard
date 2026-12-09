//! The forward path: what reaches the application (the bot score, the origin secret)
//! and HTTPS upstreams.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use pattern_guard_gateway::config::GatewayConfig;
use tokio::net::TcpListener;

use crate::harness::{TLS_DIR, send, start_gateway, start_gateway_toml};

#[tokio::test]
async fn proxies_clean_traffic_and_forwards_bot_score() {
    let gw = start_gateway("").await;
    let r = send(
        gw.addr,
        "GET",
        "/hello?name=O%27Brien",
        &[("user-agent", "Mozilla/5.0")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body.starts_with("upstream GET /hello?name=O%27Brien"),
        "{}",
        r.body
    );
    assert!(
        !r.body.contains("bot_score=none"),
        "bot score forwarded: {}",
        r.body
    );
}

/// `[origin_auth]`: every upstream request carries the secret (a client's copy is
/// replaced), a response that echoes it doesn't reveal it to the client (headers always,
/// buffered text bodies with `[response_inspection]`), TRACE never carries it, and a
/// reload changes it.
#[tokio::test]
async fn origin_auth_secret_reaches_upstream_only() {
    let secret = "0123456789abcdef0123456789abcdef";
    let gw = start_gateway(&format!(
        "[origin_auth]\nenabled = true\nsecret = \"{secret}\""
    ))
    .await;
    let r = send(
        gw.addr,
        "GET",
        "/echo-origin",
        &[("x-origin-auth", "forged")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body,
        format!("origin={secret}"),
        "only the gateway's copy arrives"
    );
    assert!(r.headers.get("x-origin-auth").is_none(), "echo stripped");
    // without a client copy too
    let r = send(gw.addr, "GET", "/echo-origin?q=hello", &[], "").await;
    assert_eq!(r.body, format!("origin={secret}"));
    // a new secret applies on a reload
    let rotated = "fedcba9876543210fedcba9876543210";
    let mut cfg = gw.state.compiled().cfg.clone();
    cfg.origin_auth.secret = Some(rotated.into());
    pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    let r = send(gw.addr, "GET", "/echo-origin", &[], "").await;
    assert_eq!(r.body, format!("origin={rotated}"));

    // TRACE is echoed by upstreams (Apache by default) and, in detect mode, forwarded:
    // it gets no secret, and the client's copy is removed. An echo in a text body is
    // overwritten when the gateway inspects responses.
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[origin_auth]\nenabled = true\nsecret = \"{secret}\"\n[response_inspection]\nenabled = true"
    ))
    .await;
    let r = send(
        gw.addr,
        "TRACE",
        "/echo-origin",
        &[("x-origin-auth", "forged")],
        "",
    )
    .await;
    assert_eq!(r.body, "origin=", "TRACE carries no secret");
    let r = send(gw.addr, "GET", "/echo-origin", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body, format!("origin={}", "*".repeat(secret.len())));
    assert!(r.headers.get("x-origin-auth").is_none());
}

/// An HTTPS upstream (the test CA's certificate for localhost / 127.0.0.1) that answers
/// with the HTTP version it was spoken to in.
async fn start_https_upstream() -> SocketAddr {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(format!("{TLS_DIR}/cert.pem"))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("{TLS_DIR}/key.pem")).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let h = |n: &str| {
                        req.headers()
                            .get(n)
                            .map_or(String::new(), |v| v.to_str().unwrap_or("").to_string())
                    };
                    let body = format!(
                        "{:?} host={} xfh={}",
                        req.version(),
                        h("host"),
                        h("x-forwarded-host")
                    );
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn https_upstreams_are_verified_and_may_speak_http2() {
    let up = start_https_upstream().await;
    let base = |extra: &str| {
        format!(
            "upstream = \"https://localhost:{}\"\nmode = \"detect\"\npreserve_host = false\n{extra}",
            up.port()
        )
    };
    let ca = format!("upstream_ca_file = \"{TLS_DIR}/ca.pem\"\n");
    // trusted through upstream_ca_file: HTTP/1.1 by default, the upstream's own Host
    let gw = start_gateway_toml(&base(&ca)).await;
    let r = send(gw.addr, "GET", "/hello", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // the upstream's own Host; the client's in X-Forwarded-Host (a client-sent one replaced)
    assert_eq!(
        r.body,
        format!("HTTP/1.1 host=localhost:{} xfh={}", up.port(), gw.addr)
    );
    let r = send(
        gw.addr,
        "GET",
        "/hello",
        &[("x-forwarded-host", "evil.example")],
        "",
    )
    .await;
    assert!(r.body.ends_with(&format!("xfh={}", gw.addr)), "{}", r.body);
    // upstream_http2: negotiated in TLS
    let gw = start_gateway_toml(&base(&format!("{ca}upstream_http2 = true\n"))).await;
    let r = send(gw.addr, "GET", "/hello", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.starts_with("HTTP/2.0"), "{}", r.body);
    // without the CA the certificate isn't trusted: no answer from the upstream
    let gw = start_gateway_toml(&base("")).await;
    let r = send(gw.addr, "GET", "/hello", &[], "").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    // a CA file that isn't one: the gateway doesn't start
    let bad = GatewayConfig::from_toml_str(&base(&format!(
        "upstream_ca_file = \"{TLS_DIR}/README.md\"\n"
    )))
    .unwrap();
    assert!(pattern_guard_gateway::build_state(bad).is_err());
}
