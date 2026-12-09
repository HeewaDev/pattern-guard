//! Answers: security headers, data leaks blocked or logged, and the shared budget for
//! reading answers.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::harness::{send, start_gateway, start_gateway_for, wait_for};

#[tokio::test]
async fn responses_get_security_headers() {
    let gw =
        start_gateway("[response_headers]\ncontent_security_policy = \"default-src 'self'\"\n")
            .await;
    let r = send(gw.addr, "GET", "/", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["x-frame-options"], "SAMEORIGIN");
    assert_eq!(r.headers["content-security-policy"], "default-src 'self'");
}

#[tokio::test]
async fn data_leaks_are_blocked_or_logged() {
    let gw = start_gateway("[response_inspection]\nenabled = true\nmax_bytes = 4096\n").await;
    let r = send(gw.addr, "GET", "/leak", &[("accept", "text/html")], "").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !r.body.contains("SQL syntax"),
        "leak must not reach the client"
    );
    assert!(r.body.contains("Something went wrong"));
    // a long response: the start is inspected, the leak is still caught
    let r = send(gw.addr, "GET", "/leak?pad=50000", &[], "").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    // non-leaking responses pass through intact
    let r = send(gw.addr, "GET", "/fine", &[], "").await;
    assert!(r.body.starts_with("upstream GET /fine"));
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"data_leak\"} 2"),
        "{}",
        m.body
    );

    let logging = start_gateway(
        "[response_inspection]\nenabled = true\naction = \"log\"\nmax_bytes = 4096\n",
    )
    .await;
    let r = send(logging.addr, "GET", "/leak?pad=20000", &[], "").await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "log mode passes the response through"
    );
    assert_eq!(
        r.body.len(),
        "<html><body>You have an error in your SQL syntax; check the manual</body></html>".len()
            + 20000,
        "body intact across the inspection window"
    );
}

/// A body fed by a channel: each message is a chunk, or an error that breaks the answer
/// off; it ends when the sender is dropped.
struct Fed(tokio::sync::mpsc::UnboundedReceiver<Result<Bytes, std::io::Error>>);

impl hyper::body::Body for Fed {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        (self.get_mut().0.poll_recv(cx)).map(|m| m.map(|r| r.map(hyper::body::Frame::data)))
    }
}

type Feeds = Arc<
    std::sync::Mutex<
        Vec<(
            String,
            tokio::sync::mpsc::UnboundedSender<Result<Bytes, std::io::Error>>,
        )>,
    >,
>;

/// The first bytes of a held answer, sent at once.
const HELD: usize = 3000;

/// A page that leaks a database error, `pad` bytes longer than the error.
fn leak_page(pad: usize) -> String {
    format!(
        "<html><body>You have an error in your SQL syntax; check the manual{}</body></html>",
        "x".repeat(pad)
    )
}

/// An application whose `/held/<name>` answers (text) send `HELD` bytes (`<name>`
/// repeated) at once and the rest when the test says so, through the sender kept in
/// `feeds`; `/leak/<pad>` answers `leak_page(pad)` at once.
async fn start_holding_upstream(feeds: Feeds) -> SocketAddr {
    type Answer = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let feeds = feeds.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let feeds = feeds.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let (body, ctype): (Answer, _) =
                            if let Some(name) = path.strip_prefix("/held/") {
                                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                                let first = name.repeat(HELD / name.len());
                                tx.send(Ok(Bytes::from(first))).unwrap();
                                feeds.lock().unwrap().push((name.to_string(), tx));
                                (Fed(rx).boxed(), "text/plain")
                            } else {
                                let pad = path.trim_start_matches("/leak/").parse().unwrap_or(0);
                                let page = Full::new(Bytes::from(leak_page(pad)));
                                (page.map_err(|e| match e {}).boxed(), "text/html")
                            };
                        let mut r = Response::new(body);
                        r.headers_mut()
                            .insert("content-type", ctype.parse().unwrap());
                        Ok::<_, Infallible>(r)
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

#[tokio::test]
async fn answers_over_the_response_budget_pass_unread_and_the_budget_comes_back() {
    let feeds = Feeds::default();
    let up = start_holding_upstream(feeds.clone()).await;
    // three held answers of 3000 bytes fill the budget (each is read up to 4096 bytes)
    let gw = start_gateway_for(
        up,
        "[response_inspection]\nenabled = true\nmax_bytes = 4096\n[limits]\nmax_buffered_response_bytes = 9000\n",
    )
    .await;
    let m = gw.state.runtime.metrics.clone();
    let used = || m.buffered_response_bytes.load(Ordering::SeqCst);
    let addr = gw.addr;
    let get =
        |path: &'static str| tokio::spawn(async move { send(addr, "GET", path, &[], "").await });
    let held = [get("/held/a"), get("/held/b"), get("/held/gone")];
    wait_for("three answers read up to the budget", || used() == 9000).await;

    // more large answers while they are in progress: each would be blocked for its leak,
    // but there is no room to read it, so it passes unread, whole and unchanged
    let over: Vec<_> = (0..3).map(|_| get("/leak/20000")).collect();
    for r in over {
        let r = r.await.unwrap();
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body == leak_page(20_000), "byte-identical");
    }
    assert_eq!(m.unread_inspection.load(Ordering::SeqCst), 3);
    assert_eq!(used(), 9000, "the answers being read keep their share");

    // the held answers end (one breaks off): read whole within the budget, inspected
    for (name, tx) in feeds.lock().unwrap().drain(..) {
        if name == "gone" {
            tx.send(Err(std::io::Error::other("the application crashed")))
                .unwrap();
        }
    }
    let [a, b, gone] = held;
    let (a, b, gone) = (a.await.unwrap(), b.await.unwrap(), gone.await.unwrap());
    assert_eq!((a.status, a.body), (StatusCode::OK, "a".repeat(HELD)));
    assert_eq!((b.status, b.body), (StatusCode::OK, "b".repeat(HELD)));
    assert_eq!(gone.status, StatusCode::BAD_GATEWAY);
    wait_for("the budget given back", || used() == 0).await;

    // with room again, an answer is read and its leak caught
    let r = send(gw.addr, "GET", "/leak/20000", &[], "").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains("SQL syntax"), "{}", r.body);
    assert_eq!(used(), 0);
    let metrics = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_unread_responses_total{reader=\"inspection\"} 3",
        "pattern_guard_unread_responses_total{reader=\"deception\"} 0",
        "pattern_guard_blocked_total{layer=\"data_leak\"} 1",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }
}
