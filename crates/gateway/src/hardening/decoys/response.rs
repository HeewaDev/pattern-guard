//! Rewriting an upstream response: which ones qualify, reading the body within the wait
//! and the budget, and passing on what was read when it can't be changed.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, StatusCode};

use super::WAIT;
use super::html::inject_page;
use super::robots::robots;
use super::scan::DIGESTS;
use crate::observability::metrics::Metrics;
use crate::policy::deception::Decoys;
use crate::proxy::{Body, full};
use crate::server::{BodyReservation, Buffered, Held};

/// A body that yields already-read chunks, then the rest of the stream, or the error
/// reading it ended with.
struct Replay<B> {
    prefix: VecDeque<Bytes>,
    rest: Option<B>,
    error: Option<hyper::Error>,
}

impl<B> hyper::body::Body for Replay<B>
where
    B: hyper::body::Body<Data = Bytes, Error = hyper::Error> + Unpin,
{
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if let Some(b) = this.prefix.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        if let Some(e) = this.error.take() {
            return Poll::Ready(Some(Err(e)));
        }
        match this.rest.as_mut() {
            Some(r) => Pin::new(r).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }
}

fn content_type(h: &HeaderMap) -> String {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// UTF-8 or an ASCII-compatible charset (the decoys are ASCII), or none declared.
fn charset_ok(ct: &str) -> bool {
    ct.split(';').skip(1).all(|p| {
        let Some((k, v)) = p.split_once('=') else {
            return true;
        };
        !k.trim().eq_ignore_ascii_case("charset")
            || matches!(
                v.trim().trim_matches('"'),
                "utf-8" | "utf8" | "us-ascii" | "ascii" | "iso-8859-1" | "windows-1252"
            )
    })
}

enum Rewrite {
    Html,
    /// The application's robots.txt (200): add the decoy lines.
    Robots,
    /// The application has none (404 / 410): serve a minimal one.
    RobotsNew,
}

/// Turns `parts` into those of a minimal robots.txt (the application has none).
fn new_robots(parts: &mut hyper::http::response::Parts) {
    parts.status = StatusCode::OK;
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    for n in [header::ETAG, header::LAST_MODIFIED] {
        parts.headers.remove(n);
    }
}

/// The response with the decoys in it, when it is one that gets them (see the module
/// docs); otherwise unchanged. `path` and `method` are the request's. The bytes read
/// count against `budget` (`limits.max_buffered_response_bytes`, `None` = unlimited) until
/// they are handed on; a page that doesn't fit is passed on unchanged, the part already
/// read first, and counted.
pub async fn inject(
    d: &Decoys,
    max: usize,
    method: &Method,
    path: &str,
    resp: Response<Body>,
    metrics: &Arc<Metrics>,
    budget: Option<usize>,
) -> Response<Body> {
    let h = resp.headers();
    let has = |name: header::HeaderName, word: &str| {
        (h.get_all(name).iter()).any(|v| {
            let v = String::from_utf8_lossy(v.as_bytes()).to_ascii_lowercase();
            v.contains(word)
        })
    };
    if method == Method::HEAD
        || h.contains_key(header::CONTENT_ENCODING)
        || h.contains_key(header::CONTENT_RANGE)
        || DIGESTS.iter().any(|n| h.contains_key(*n))
        || has(header::CACHE_CONTROL, "no-transform")
        || has(header::CONTENT_DISPOSITION, "attachment")
    {
        return resp;
    }
    let ct = content_type(h);
    let speculation = h.contains_key("speculation-rules");
    let status = resp.status();
    let what = if path == "/robots.txt" && method == Method::GET {
        match status.as_u16() {
            200 => Rewrite::Robots,
            404 | 410 => Rewrite::RobotsNew,
            _ => return resp,
        }
    } else if status == StatusCode::OK && ct.starts_with("text/html") && charset_ok(&ct) {
        Rewrite::Html
    } else {
        return resp;
    };
    let (mut parts, body) = resp.into_parts();
    if let Rewrite::RobotsNew = what {
        drop(body);
        new_robots(&mut parts);
        metrics.decoys_injected_robots.fetch_add(1, Relaxed);
        return finish(parts, robots(None, d));
    }
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > max as u64) {
        return Response::from_parts(parts, body);
    }
    let mut held = BodyReservation::new(metrics.clone(), Buffered::Responses, budget);
    let text = match collect(body, max, WAIT, &mut held).await {
        Ok(bytes) => bytes,
        Err((replay, over_budget)) => {
            if over_budget {
                metrics.unread_deception.fetch_add(1, Relaxed);
            }
            return Response::from_parts(parts, Held::new(replay, held).boxed());
        }
    };
    let Ok(s) = std::str::from_utf8(&text) else {
        return Response::from_parts(parts, Held::new(full(text), held).boxed());
    };
    let new = match what {
        Rewrite::Html => match inject_page(s, d, speculation) {
            Some(new) => new,
            None => return Response::from_parts(parts, Held::new(full(text), held).boxed()),
        },
        // an app that answers every path with its HTML page has no robots.txt
        _ if s.trim_start().starts_with('<') => {
            new_robots(&mut parts);
            robots(None, d)
        }
        _ => robots(Some(s), d),
    };
    match what {
        Rewrite::Html => metrics.decoys_injected_html.fetch_add(1, Relaxed),
        _ => metrics.decoys_injected_robots.fetch_add(1, Relaxed),
    };
    // the representation changed: a strong validator would now be wrong
    if let Some(etag) = parts
        .headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
    {
        if !etag.starts_with("W/") {
            if let Ok(v) = HeaderValue::from_str(&format!("W/{etag}")) {
                parts.headers.insert(header::ETAG, v);
            }
        }
    }
    // the page read takes its place until it is handed on
    drop(text);
    let resp = finish(parts, new);
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, Held::new(body, held).boxed())
}

fn finish(mut parts: hyper::http::response::Parts, body: String) -> Response<Body> {
    parts
        .headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    Response::from_parts(parts, full(body))
}

/// The whole body, if it ends within `max` bytes and `wait`, and each frame read fits in
/// `held`'s budget; otherwise a body that replays what was read and goes on with the rest
/// (or the error that stopped it), and whether the budget was what stopped it.
pub(super) async fn collect(
    mut body: Body,
    max: usize,
    wait: Duration,
    held: &mut BodyReservation,
) -> Result<Bytes, (Body, bool)> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut chunks: VecDeque<Bytes> = VecDeque::new();
    let mut total = 0usize;
    let replay = |prefix, rest, error| {
        Replay {
            prefix,
            rest,
            error,
        }
        .boxed()
    };
    loop {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => return Err((replay(chunks, Some(body), None), false)),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err((replay(chunks, None, Some(e)), false)),
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    let fits = held.try_reserve(data.len() as u64);
                    total += data.len();
                    chunks.push_back(data);
                    if !fits || total > max {
                        return Err((replay(chunks, Some(body), None), !fits));
                    }
                }
            }
        }
    }
    if chunks.len() == 1 {
        return Ok(chunks.pop_front().unwrap_or_default());
    }
    let mut buf = Vec::with_capacity(total);
    for c in &chunks {
        buf.extend_from_slice(c);
    }
    Ok(Bytes::from(buf))
}
