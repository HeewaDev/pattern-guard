use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper::header::HeaderValue;
use hyper::{Method, Response, StatusCode};

use super::super::response::collect;
use super::*;
use crate::observability::metrics::Metrics;
use crate::proxy::Body;
use crate::server::{BodyReservation, Buffered};

/// A body yielding these chunks, without a length (like a chunked upstream answer).
struct Chunks(VecDeque<Bytes>);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Poll::Ready(self.get_mut().0.pop_front().map(|b| Ok(Frame::data(b))))
    }
}

fn response(status: u16, headers: &[(&str, &str)], chunks: &[&[u8]]) -> Response<Body> {
    let body = Chunks(chunks.iter().map(|c| Bytes::from(c.to_vec())).collect());
    let mut r = Response::new(body.boxed());
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    for (k, v) in headers {
        r.headers_mut().insert(
            hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    r
}

async fn run(method: Method, path: &str, r: Response<Body>, max: usize) -> (Response<()>, Vec<u8>) {
    let m = Arc::new(Metrics::default());
    let out = super::super::inject(decoys(), max, &method, path, r, &m, None).await;
    let (parts, body) = out.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    (Response::from_parts(parts, ()), bytes)
}

const HTML: &str = "text/html; charset=utf-8";

#[tokio::test]
async fn content_length_is_fixed_and_etags_turn_weak() {
    let r = response(
        200,
        &[
            ("content-type", HTML),
            ("etag", "\"v1\""),
            ("content-length", "37"),
        ],
        &[b"<!doctype html><body>", b"<p>hi</p></body>"],
    );
    let (r, body) = run(Method::GET, "/", r, 4096).await;
    let text = String::from_utf8(body.clone()).unwrap();
    assert!(text.contains(decoys().link.as_str()));
    assert_eq!(
        r.headers()["content-length"],
        body.len().to_string().as_str()
    );
    assert_eq!(r.headers()["etag"], "W/\"v1\"");
    // speculation rules in a header: no link either
    let r = response(
        200,
        &[
            ("content-type", HTML),
            ("speculation-rules", "\"/rules.json\""),
        ],
        &[b"<!doctype html><body><p>hi</p></body>"],
    );
    let (_, body) = run(Method::GET, "/", r, 4096).await;
    let text = String::from_utf8(body).unwrap();
    assert!(!text.contains(decoys().link.as_str()) && text.contains(&decoys().comment));
}

#[tokio::test]
async fn responses_that_must_not_change_pass_through_byte_for_byte() {
    let page: &[u8] = b"<!doctype html><body><p>hi</p></body>";
    let cases: Vec<(Method, &str, Response<Body>)> = vec![
        (
            Method::HEAD,
            "/",
            response(200, &[("content-type", HTML)], &[page]),
        ),
        (
            Method::GET,
            "/",
            response(
                200,
                &[("content-type", HTML), ("content-encoding", "gzip")],
                &[page],
            ),
        ),
        (
            Method::GET,
            "/",
            response(
                206,
                &[("content-type", HTML), ("content-range", "bytes 0-9/99")],
                &[page],
            ),
        ),
        (
            Method::GET,
            "/",
            response(
                200,
                &[("content-type", HTML), ("digest", "sha-256=abc")],
                &[page],
            ),
        ),
        (
            Method::GET,
            "/",
            response(404, &[("content-type", HTML)], &[page]),
        ),
        (
            Method::GET,
            "/",
            response(200, &[("content-type", "application/json")], &[page]),
        ),
        (
            Method::GET,
            "/",
            response(
                200,
                &[("content-type", "text/html; charset=shift_jis")],
                &[page],
            ),
        ),
        (
            Method::GET,
            "/",
            response(
                200,
                &[("content-type", HTML), ("content-length", "999999")],
                &[page],
            ),
        ),
        // not UTF-8
        (
            Method::GET,
            "/",
            response(
                200,
                &[("content-type", "text/html")],
                &[b"<!doctype html><body>caf\xe9", b"</body>"],
            ),
        ),
        // the application asks intermediaries not to change it
        (
            Method::GET,
            "/",
            response(
                200,
                &[
                    ("content-type", HTML),
                    ("cache-control", "private, No-Transform"),
                ],
                &[page],
            ),
        ),
        // a download
        (
            Method::GET,
            "/",
            response(
                200,
                &[
                    ("content-type", HTML),
                    (
                        "content-disposition",
                        "attachment; filename=\"report.html\"",
                    ),
                ],
                &[page],
            ),
        ),
    ];
    for (i, (method, path, r)) in cases.into_iter().enumerate() {
        let expect = if i == 8 {
            b"<!doctype html><body>caf\xe9</body>".to_vec()
        } else {
            page.to_vec()
        };
        let (_, body) = run(method, path, r, 4096).await;
        assert_eq!(body, expect, "case {i} changed");
    }
    // larger than the cap while streaming: passed on unchanged, buffered part first
    let big = format!("<!doctype html><body>{}</body>", "x".repeat(5000));
    let chunks: Vec<&[u8]> = big.as_bytes().chunks(700).collect();
    let (r, body) = run(
        Method::GET,
        "/",
        response(200, &[("content-type", HTML)], &chunks),
        2048,
    )
    .await;
    assert_eq!(body, big.as_bytes());
    assert!(r.headers().get("content-length").is_none());
}

/// One chunk, then nothing for a long time (a page streamed slowly).
struct Stalled(Option<Bytes>);

impl hyper::body::Body for Stalled {
    type Data = Bytes;
    type Error = hyper::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.get_mut().0.take() {
            Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
            None => Poll::Pending,
        }
    }
}

#[tokio::test]
async fn a_slow_stream_is_passed_on_after_the_wait() {
    let body = Stalled(Some(Bytes::from_static(b"<!doctype html><body>shell"))).boxed();
    let started = std::time::Instant::now();
    let mut held = BodyReservation::new(Arc::new(Metrics::default()), Buffered::Responses, None);
    let Err((mut replay, _)) = collect(body, 4096, Duration::from_millis(20), &mut held).await
    else {
        panic!("a stalled body is never complete");
    };
    assert!(started.elapsed() < Duration::from_secs(1));
    let first = replay.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first, Bytes::from_static(b"<!doctype html><body>shell"));
}

#[tokio::test]
async fn a_page_over_the_response_budget_is_passed_on_unchanged_and_counted() {
    let m = Arc::new(Metrics::default());
    let used = || m.buffered_response_bytes.load(Relaxed);
    let page = format!("<!doctype html><body><p>{}</p></body>", "x".repeat(3000));
    let chunks: Vec<&[u8]> = page.as_bytes().chunks(1000).collect();
    let html = [("content-type", HTML)];
    // other answers being read hold 8 500 bytes of a 10 000-byte budget
    let mut others = BodyReservation::new(m.clone(), Buffered::Responses, None);
    assert!(others.try_reserve(8_500));
    let r = response(200, &html, &chunks);
    let out = super::super::inject(decoys(), 4096, &Method::GET, "/", r, &m, Some(10_000)).await;
    assert_eq!(m.unread_deception.load(Relaxed), 1);
    assert_eq!(
        used(),
        9_500,
        "the first frame fitted; held until handed on"
    );
    assert!(out.headers().get("content-length").is_none());
    let body = out.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, page.as_bytes(), "unchanged, the part read first");
    assert_eq!(used(), 8_500);
    // with room, the same page gets the decoys; its bytes are given back once sent
    drop(others);
    let r = response(200, &html, &chunks);
    let out = super::super::inject(decoys(), 4096, &Method::GET, "/", r, &m, Some(10_000)).await;
    assert_eq!(used(), page.len() as u64, "held until handed on");
    let len = out.headers()["content-length"]
        .to_str()
        .unwrap()
        .to_string();
    let body = out.into_body().collect().await.unwrap().to_bytes();
    assert!(body.len() > page.len(), "decoys added");
    assert_eq!(len, body.len().to_string());
    assert_eq!(used(), 0);
    assert_eq!(m.unread_deception.load(Relaxed), 1);
}

#[tokio::test]
async fn robots_txt_is_extended_or_served() {
    let d = decoys();
    let site = "User-agent: *\nDisallow: /cart\n";
    let r = response(200, &[("content-type", "text/plain")], &[site.as_bytes()]);
    let (r, body) = run(Method::GET, "/robots.txt", r, 4096).await;
    assert_eq!(
        String::from_utf8(body.clone()).unwrap(),
        robots(Some(site), d)
    );
    assert_eq!(
        r.headers()["content-length"],
        body.len().to_string().as_str()
    );
    for (status, ct) in [(404, "text/html"), (410, "text/plain"), (200, "text/html")] {
        let r = response(
            status,
            &[("content-type", ct), ("etag", "\"e\"")],
            &[b"<h1>Not found</h1>"],
        );
        let (r, body) = run(Method::GET, "/robots.txt", r, 4096).await;
        assert_eq!(r.status(), 200);
        assert_eq!(String::from_utf8(body).unwrap(), robots(None, d));
        assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
        assert!(r.headers().get("etag").is_none());
    }
    // rules served with the wrong type are still rules
    let rules = "User-agent: *\nDisallow: /x\n";
    let r = response(200, &[("content-type", "text/html")], &[rules.as_bytes()]);
    let (r, body) = run(Method::GET, "/robots.txt", r, 4096).await;
    assert_eq!(String::from_utf8(body).unwrap(), robots(Some(rules), d));
    assert_eq!(r.headers()["content-type"], "text/html");
    // an error is left as it is, and so is a HEAD
    let (r, _) = run(
        Method::GET,
        "/robots.txt",
        response(503, &[], &[b"down"]),
        4096,
    )
    .await;
    assert_eq!(r.status(), 503);
    let (r, _) = run(Method::HEAD, "/robots.txt", response(404, &[], &[]), 4096).await;
    assert_eq!(r.status(), 404);
}
