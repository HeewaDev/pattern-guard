//! What an answer showed (a data leak, an exploit success), the `[exploit_detection]`
//! checks that see it, and the error page that replaces a blocked answer.

use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use hyper::header::HeaderMap;
use hyper::{Response, StatusCode};

use crate::config::LeakAction;
use crate::hardening::exploit::{Observed, Watch};
use crate::proxy::responses::respond;
use crate::proxy::{Body, Layer};
use crate::state::{Compiled, State};
use crate::util::header_str;

/// What the answer showed: a data leak (`[response_inspection]`) or an exploit success
/// (`[exploit_detection]`), and whether the answer was replaced.
#[derive(Debug, Clone)]
pub(in crate::proxy) struct ResponseFlag {
    pub layer: Layer,
    /// `data_leak:<signature>`, `exploit:<kind> on <route> (…)`.
    pub reason: String,
    pub blocked: bool,
    /// Prevent mode would have replaced the answer, but the layer is in `detect_layers`:
    /// it was passed on.
    pub watched: bool,
}

impl ResponseFlag {
    pub(super) fn leak(signature: &str, blocked: bool, watched: bool) -> Self {
        Self {
            layer: Layer::DataLeak,
            reason: format!("data_leak:{signature}"),
            blocked,
            watched,
        }
    }
}

/// `[exploit_detection]` on an answer whose body is not read: what needs no body (its
/// status, its latency, its size from `Content-Length`).
pub(super) fn judge_unread(
    state: &State,
    c: &Compiled,
    watch: Option<(&Watch, Duration)>,
    headers: &HeaderMap,
    status: u16,
) -> Option<ResponseFlag> {
    let (w, latency) = watch?;
    let size = header_str(headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
    let seen = Observed {
        status,
        latency,
        size,
        body: None,
    };
    exploit_check(state, c, w, &seen)
}

/// `[exploit_detection]` on one answer: a probe's answer judged, a clean one learned.
/// The flag is blocking in prevent mode with `action = "block"`.
pub(super) fn exploit_check(
    state: &State,
    c: &Compiled,
    w: &Watch,
    o: &Observed<'_>,
) -> Option<ResponseFlag> {
    let x = c.exploit.as_ref()?;
    let base = &state.learned.exploit;
    // judged first: a request that asked for a file is clean to the WAF
    let Some(d) = x.judge(base, w, o) else {
        x.learn(base, w, o);
        return None;
    };
    state.runtime.metrics.inc_exploit(d.metric_kind());
    let blocked = x.cfg.action == LeakAction::Block && c.enforces(Layer::Exploit);
    if blocked {
        state.runtime.metrics.exploit_blocked.fetch_add(1, Relaxed);
        state
            .runtime
            .metrics
            .inc_blocked_by(Layer::Exploit.as_str());
    }
    let probe = (w.probe.as_deref())
        .map(|p| format!(", probe: {p}"))
        .or_else(|| w.weak.as_deref().map(|p| format!(", weak probe: {p}")))
        .unwrap_or_default();
    Some(ResponseFlag {
        layer: Layer::Exploit,
        reason: format!("exploit:{} on {} ({}{probe})", d.kind, w.route, d.detail),
        blocked,
        watched: false,
    })
}

/// The generic error page that replaces a blocked answer (it looks like the
/// application failing, not like a block).
pub(super) fn error_page(c: &Compiled, html: bool, id: &str) -> Response<Body> {
    let mut r = if html {
        respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/html; charset=utf-8",
            format!(
                "<!doctype html><html lang=en><head><meta charset=utf-8><title>Internal Server Error</title></head>\
                 <body style=\"font:16px/1.5 system-ui,sans-serif;max-width:30rem;margin:4rem auto;padding:0 1rem\"><h1>Something went wrong</h1><p>Reference: <code>{id}</code></p></body></html>"
            ),
        )
    } else {
        respond(
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            format!("{{\"error\":\"internal_error\",\"request_id\":\"{id}\"}}"),
        )
    };
    c.security_headers.apply(r.headers_mut());
    r
}
