//! The sandbox `shadow` mode sends blocked requests to.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

/// One chunk, then nothing: a body that hangs halfway.
struct Stall(Option<Bytes>);

impl hyper::body::Body for Stall {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        match self.get_mut().0.take() {
            Some(b) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(b)))),
            None => std::task::Poll::Pending,
        }
    }
}

/// A sandbox for `shadow` mode: answers with `sandbox <method> <target> cookie=…
/// authorization=…` (what it received, `-` for none). `/hang…` never answers; `/stall…`
/// sends its headers and part of its body, then nothing.
pub(super) async fn start_sandbox() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    if req.uri().path().starts_with("/hang") {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                    let path = req.uri().path();
                    if path.starts_with("/stall") {
                        let mut r = Response::new(Stall(Some(Bytes::from("<p>half"))).boxed());
                        if !path.starts_with("/stall-chunked") {
                            r.headers_mut()
                                .insert("content-length", "100".parse().unwrap());
                        }
                        return Ok::<_, Infallible>(r);
                    }
                    if let Some(kib) = [("/big", 400), ("/huge", 600)]
                        .iter()
                        .find_map(|(p, n)| path.starts_with(p).then_some(*n))
                    {
                        let body = Bytes::from(vec![b'x'; kib * 1024]);
                        return Ok::<_, Infallible>(Response::new(Full::new(body).boxed()));
                    }
                    let seen = |h: &str| {
                        (req.headers().get(h))
                            .map_or("-".to_string(), |v| v.to_str().unwrap().to_string())
                    };
                    if path.starts_with("/echo-origin") {
                        let body = format!("sandbox origin={}", seen("x-origin-auth"));
                        return Ok::<_, Infallible>(Response::new(
                            Full::new(Bytes::from(body)).boxed(),
                        ));
                    }
                    let body = format!(
                        "sandbox {} {} cookie={} authorization={} x-api-token={} x-auth-token={}",
                        req.method(),
                        req.uri(),
                        seen("cookie"),
                        seen("authorization"),
                        seen("x-api-token"),
                        seen("x-auth-token")
                    );
                    // what a copy of the app sends: cacheable, and a fresh session
                    let mut r = Response::new(Full::new(Bytes::from(body)).boxed());
                    for (k, v) in [
                        ("cache-control", "public, max-age=600"),
                        ("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
                        ("etag", "\"sandbox-1\""),
                        ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
                        ("surrogate-control", "max-age=600"),
                        ("cdn-cache-control", "max-age=600"),
                        ("vary", "Accept-Encoding"),
                        ("set-cookie", "session=sandbox; Path=/; HttpOnly"),
                    ] {
                        r.headers_mut().insert(k, v.parse().unwrap());
                    }
                    Ok::<_, Infallible>(r)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}
