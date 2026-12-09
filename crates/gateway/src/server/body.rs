//! The request-body reader: the whole body for inspection, at a minimum rate, within the
//! size limit and the global budget of buffered body bytes.

use std::io;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::{Body as _, Incoming};
use hyper::{Response, StatusCode};

use crate::proxy;
use crate::state::{Compiled, State};

use super::budget::{BodyReservation, Buffered};
use super::refusal::refused;

/// Whether a request body failed because the client broke its HTTP/1.1 framing (a chunk
/// size that isn't hex, a chunk without its line end): hyper reports those as
/// `InvalidData` / `InvalidInput`. A client gone mid-body (`UnexpectedEof`, a reset) is
/// not that, nor is an HTTP/2 stream error (no I/O error behind it).
fn broken_framing(e: &hyper::Error) -> bool {
    let mut cause = std::error::Error::source(e);
    while let Some(c) = cause {
        if let Some(io) = c.downcast_ref::<io::Error>() {
            return matches!(
                io.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput
            );
        }
        cause = c.source();
    }
    false
}

/// Reads the whole request body for inspection, or returns the response to send instead:
///
/// - **413** over `max_body_bytes` (checked against `Content-Length` before reading);
/// - **408** when the body doesn't keep arriving: every `body_read_timeout_secs` period
///   must bring `body_min_bytes_per_sec × body_read_timeout_secs` bytes or the end of the
///   body (a trickle of a few bytes per second, or a client that stops sending);
/// - **503** when buffering it would take all bodies being buffered over
///   `max_buffered_body_bytes` (reserved frame by frame, so a stalled upload holds only
///   what it has sent);
/// - **400** when the client breaks the body framing (counted) or disconnects (not
///   counted: nobody is left to refuse).
///
/// The returned reservation must live as long as the body bytes.
pub(crate) async fn read_body(
    state: &State,
    c: &Compiled,
    mut body: Incoming,
) -> Result<(Bytes, BodyReservation), Box<Response<proxy::Body>>> {
    let metrics = &state.runtime.metrics;
    let max = c.cfg.max_body_bytes;
    if body.size_hint().lower() > max as u64 {
        metrics.body_too_large.fetch_add(1, Relaxed);
        return Err(refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large",
        ));
    }
    let lim = &c.cfg.limits;
    let period = Duration::from_secs(lim.body_read_timeout_secs.max(1));
    let per_period = lim.body_min_bytes_per_sec.saturating_mul(period.as_secs());
    let mut reservation =
        BodyReservation::new(metrics.clone(), Buffered::Requests, c.cfg.body_budget());
    let mut chunks: Vec<Bytes> = Vec::new();
    let mut total = 0usize;
    let mut deadline = tokio::time::Instant::now() + period;
    let mut this_period = 0u64;
    loop {
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => {
                metrics.rejected_body_timeout.fetch_add(1, Relaxed);
                return Err(refused(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body too slow",
                ));
            }
            Ok(None) => break,
            Ok(Some(Err(e))) => {
                if broken_framing(&e) {
                    metrics.rejected_bad_body.fetch_add(1, Relaxed);
                }
                return Err(refused(StatusCode::BAD_REQUEST, "bad request body"));
            }
            Ok(Some(Ok(frame))) => frame,
        };
        let Ok(data) = frame.into_data() else {
            continue; // trailers
        };
        total += data.len();
        if total > max {
            metrics.body_too_large.fetch_add(1, Relaxed);
            return Err(refused(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }
        if !reservation.try_reserve(data.len() as u64) {
            metrics.rejected_body_budget.fetch_add(1, Relaxed);
            return Err(refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many request bodies in progress, retry shortly",
            ));
        }
        this_period += data.len() as u64;
        if this_period >= per_period {
            this_period = 0;
            deadline = tokio::time::Instant::now() + period;
        }
        chunks.push(data);
    }
    let body = match chunks.len() {
        0 => Bytes::new(),
        1 => chunks.pop().unwrap_or_default(),
        _ => {
            let mut b = BytesMut::with_capacity(total);
            for c in chunks {
                b.extend_from_slice(&c);
            }
            b.freeze()
        }
    };
    Ok((body, reservation))
}
