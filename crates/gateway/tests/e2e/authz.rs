//! `[authz]`: the decision endpoint for nginx and Envoy.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::harness::{send, start_gateway_for};

/// An upstream that counts the requests it gets.
async fn start_counting_upstream(seen: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    seen.fetch_add(1, Ordering::Relaxed);
                    async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("app")))) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn authz_answers_nginx_and_envoy_checks_without_forwarding() {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let up = start_counting_upstream(seen.clone()).await;
    for (extra, attack_status) in [
        (
            "[authz]\nenabled = true\npath_prefix = \"/ext_authz\"\n",
            StatusCode::FORBIDDEN,
        ),
        (
            "mode = \"detect\"\n[authz]\nenabled = true\npath_prefix = \"/ext_authz\"\n",
            StatusCode::OK,
        ),
    ] {
        let gw = start_gateway_for(up, extra).await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authz = l.local_addr().unwrap();
        tokio::spawn(pattern_guard_gateway::serve_authz(gw.state.clone(), l));
        const SQLI: &str = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
        // nginx auth_request: the original in X-Original-URI / X-Original-Method
        let nginx = |uri: &'static str, ip: &'static str| async move {
            send(
                authz,
                "GET",
                "/authz",
                &[
                    ("x-original-uri", uri),
                    ("x-original-method", "GET"),
                    ("x-forwarded-for", ip),
                ],
                "",
            )
            .await
        };
        let r = nginx(SQLI, "198.51.100.60").await;
        assert_eq!(r.status, attack_status, "{extra}");
        let r = nginx("/products?id=3", "198.51.100.61").await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.headers.contains_key("x-pattern-guard-request-id"));
        assert_eq!(r.headers["x-pattern-guard-action"], "allow");
        // Envoy ext_authz: the original path after the prefix, its own method
        let r = send(
            authz,
            "POST",
            "/ext_authz/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[("x-forwarded-for", "198.51.100.62")],
            "",
        )
        .await;
        assert_eq!(r.status, attack_status);
        // a malformed check
        let r = send(authz, "GET", "/authz", &[("x-original-uri", "no path")], "").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        seen.load(Ordering::Relaxed),
        0,
        "nothing reaches the application"
    );
}
