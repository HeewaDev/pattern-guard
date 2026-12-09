//! Reading the start of an answer for `[response_inspection]` and `[exploit_detection]`,
//! then passing on what was read with the rest of the stream.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use hyper::{Response, StatusCode};

use super::flag::{ResponseFlag, error_page, exploit_check, judge_unread};
use crate::config::LeakAction;
use crate::hardening::classify::Sample;
use crate::hardening::exploit::{Observed, Watch};
use crate::hardening::leaks::LeakInspector;
use crate::proxy::responses::{full, respond};
use crate::proxy::{Body, Layer};
use crate::server::{BodyReservation, Buffered, Held};
use crate::state::{Compiled, State};
use crate::util::header_str;

/// Buffers up to `max_bytes` of a text response, scans it for data leaks (and, with
/// `watch`, for an exploit success) and either replaces it (block, prevent mode) or
/// passes it on unchanged (prefix + rest of stream). A sampled response is classified
/// from the same prefix. The bytes read count against
/// `limits.max_buffered_response_bytes` until they are handed on; an answer that doesn't
/// fit is passed on unread (the part already read first), as an answer the gateway
/// doesn't buffer, and counted. The prefix must come within `upstream_timeout_secs`;
/// what has come by then is the prefix.
pub(super) async fn inspect_response(
    state: &State,
    c: &Compiled,
    to: Inspect<'_>,
    rp: hyper::http::response::Parts,
    mut body: Incoming,
    status: u16,
) -> (Response<Body>, u16, Option<ResponseFlag>) {
    let Inspect {
        insp,
        scan_leaks,
        html,
        id,
        sample,
        watch,
    } = to;
    let metrics = &state.runtime.metrics;
    let budget = c.cfg.response_budget();
    let mut held = BodyReservation::new(metrics.clone(), Buffered::Responses, budget);
    let mut chunks: VecDeque<Bytes> = VecDeque::new();
    let mut total = 0usize;
    let mut complete = false;
    // what is read for inspection must come within upstream_timeout_secs, as the head
    // had to: an answer the upstream stalls in is scanned as far as it got and passed on
    // with the rest to come (it held its bytes of the budget, and its client got
    // nothing, for as long as the stall)
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(c.cfg.upstream_timeout_secs.max(1));
    loop {
        let Ok(next) = tokio::time::timeout_at(deadline, body.frame()).await else {
            break;
        };
        match next {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    let fits = held.try_reserve(data.len() as u64);
                    total += data.len();
                    chunks.push_back(data);
                    if !fits {
                        // no room: not inspected (nor sampled), passed on as it comes
                        metrics.unread_inspection.fetch_add(1, Relaxed);
                        let flag = judge_unread(state, c, watch, &rp.headers, status);
                        if flag.as_ref().is_some_and(|f| f.blocked) {
                            return (error_page(c, html, id), 500, flag);
                        }
                        let unread = Rejoin {
                            prefix: chunks,
                            rest: body,
                        };
                        let resp = Response::from_parts(rp, Held::new(unread, held).boxed());
                        return (resp, status, flag);
                    }
                    if total >= insp.max_bytes {
                        break;
                    }
                }
            }
            Some(Err(e)) => {
                state.runtime.metrics.upstream_errors.fetch_add(1, Relaxed);
                eprintln!("pattern-guard-gateway: upstream body error: {e}");
                return (
                    respond(
                        StatusCode::BAD_GATEWAY,
                        "text/plain",
                        "upstream unavailable",
                    ),
                    502,
                    None,
                );
            }
            None => {
                complete = true;
                break;
            }
        }
    }
    let mut buf = Vec::with_capacity(total);
    for c in &chunks {
        buf.extend_from_slice(c);
    }
    // the copy takes their place (and their reservation) while the answer is scanned
    drop(chunks);
    // an application that echoes request headers in the body (a debug page) must not
    // reveal the origin secret: overwritten in what was buffered, and reported
    let echoed = c.origin_auth.as_ref().is_some_and(|a| a.redact(&mut buf));
    if let Some(s) = sample {
        s.finish(Bytes::copy_from_slice(
            &buf[..buf.len().min(insp.max_bytes)],
        ));
    }
    let leak = (scan_leaks)
        .then(|| insp.scan(&buf[..buf.len().min(insp.max_bytes)]))
        .flatten();
    // `detect_layers`: a leak block only watched is passed on, and logged as it would be
    let watched =
        leak.is_some() && insp.action == LeakAction::Block && c.watched.contains(Layer::DataLeak);
    if let Some(sig) = leak {
        if insp.action == LeakAction::Block && c.enforces(Layer::DataLeak) {
            state
                .runtime
                .metrics
                .inc_blocked_by(Layer::DataLeak.as_str());
            return (
                error_page(c, html, id),
                500,
                Some(ResponseFlag::leak(sig, true, false)),
            );
        }
    }
    if let Some((w, latency)) = watch {
        let o = Observed {
            status,
            latency,
            size: complete.then_some(buf.len()).or_else(|| {
                // longer than was read: at least that much
                header_str(&rp.headers, "content-length")
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .or(w.probe.is_some().then_some(buf.len()))
            }),
            body: Some((&buf, complete)),
        };
        if let Some(f) = exploit_check(state, c, w, &o) {
            if f.blocked {
                return (error_page(c, html, id), 500, Some(f));
            }
            return (rejoin(rp, buf, complete, body, held), status, Some(f));
        }
    }
    let leak = leak.or(echoed.then_some("origin_auth_secret"));
    (
        rejoin(rp, buf, complete, body, held),
        status,
        leak.map(|s| ResponseFlag::leak(s, false, watched)),
    )
}

/// The answer from what was buffered and the rest of the stream; `held` (the buffered
/// bytes' reservation) is given back once they are handed on.
fn rejoin(
    rp: hyper::http::response::Parts,
    buf: Vec<u8>,
    complete: bool,
    rest: Incoming,
    held: BodyReservation,
) -> Response<Body> {
    let out: Body = if complete {
        Held::new(full(Bytes::from(buf)), held).boxed()
    } else {
        let prefix = VecDeque::from([Bytes::from(buf)]);
        Held::new(Rejoin { prefix, rest }, held).boxed()
    };
    Response::from_parts(rp, out)
}

/// What [`inspect_response`] reads an answer for.
pub(super) struct Inspect<'a> {
    pub(super) insp: &'a LeakInspector,
    /// The leak signatures apply (a text answer).
    pub(super) scan_leaks: bool,
    pub(super) html: bool,
    pub(super) id: &'a str,
    pub(super) sample: Option<Sample>,
    pub(super) watch: Option<(&'a Watch, Duration)>,
}

/// A body that yields already-read chunks, then the rest of the upstream stream.
struct Rejoin {
    prefix: VecDeque<Bytes>,
    rest: Incoming,
}

impl hyper::body::Body for Rejoin {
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
        Pin::new(&mut this.rest).poll_frame(cx)
    }
}
