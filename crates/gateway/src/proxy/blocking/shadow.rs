//! `shadow`: the request forwarded to a sandbox, and its answer made safe to pass on.

use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::Response;
use hyper::http::request::Parts;
use pattern_guard::Assessment;

use super::Blocked;
use super::fake_success::fake_success;
use super::slot::{Gauge, Slot};
use crate::config::BlockMode;
use crate::proxy::Body;
use crate::proxy::forward::{CloneHead, forward_to};
use crate::proxy::responses::full;
use crate::state::{Compiled, State};

/// `shadow`: the sandbox's answer, within `shadow_max` and `shadow_timeout_secs`.
pub(super) async fn shadow(
    state: &State,
    c: &Compiled,
    b: Blocked<'_>,
    parts: &Parts,
    body: Bytes,
    assessment: &Assessment,
) -> (Response<Body>, BlockMode) {
    let cfg = &c.cfg.block_response;
    let fake = || (fake_success(c, parts), BlockMode::FakeSuccess);
    let sandbox = (cfg.shadow_upstream.as_deref())
        .and_then(|u| u.parse::<hyper::Uri>().ok())
        .and_then(|u| Some((u.scheme().cloned()?, u.authority().cloned()?)));
    let Some((scheme, authority)) = sandbox else {
        return fake();
    };
    let keep = cfg.shadow_forward_credentials;
    // a login's or an operation's body holds a password, payment details or a transfer:
    // the sandbox never gets it (an empty body would get an answer no real login does)
    if !keep && c.operations.covers(parts) {
        return fake();
    }
    // a flood of blocks (a rate limit, a ban) must not tie up the sandbox: beyond the
    // cap, the answer that costs nothing and keeps the deception
    let Some(slot) = Slot::take(&state.runtime.metrics, Gauge::Shadow, cfg.shadow_max) else {
        return fake();
    };
    let mut head = parts.clone_head();
    if !keep {
        strip_credentials(&mut head, c);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs_f64(cfg.shadow_timeout_secs);
    let to = (&scheme, &authority);
    // The whole answer, read within the deadline: a client never gets a page cut short,
    // and the slot and the sandbox connection are free before the client reads (a client
    // that stops reading holds only the buffered answer).
    let answer = tokio::time::timeout_at(deadline, async {
        let (resp, status, _) = forward_to(
            state,
            c,
            to,
            head,
            body,
            b.peer.ip(),
            b.ip,
            b.id,
            Some(assessment),
            false,
            None,
            None,
        )
        .await;
        if matches!(status, 502 | 504) {
            return None;
        }
        let (head, body) = resp.into_parts();
        let bytes = http_body_util::Limited::new(body, SHADOW_MAX_BYTES)
            .collect()
            .await
            .ok()?
            .to_bytes();
        Some((head, bytes))
    })
    .await;
    drop(slot);
    match answer {
        Ok(Some((mut head, bytes))) => {
            sanitise(&mut head.headers, keep);
            (Response::from_parts(head, full(bytes)), BlockMode::Shadow)
        }
        // the sandbox is down, failing, slow or too large: never a gateway error page
        _ => fake(),
    }
}

/// The largest sandbox answer passed on; a larger one gets `fake_success`.
pub(super) const SHADOW_MAX_BYTES: usize = 512 * 1024;

/// A sandbox's caching headers: its answer is for one client, so no cache may keep it
/// (a CDN in front would otherwise serve the honeypot's page to everyone).
const SANDBOX_CACHING: &[&str] = &[
    "expires",
    "etag",
    "last-modified",
    "age",
    "vary",
    "surrogate-control",
    "cdn-cache-control",
    "cloudflare-cdn-cache-control",
];

/// Makes a sandbox's answer safe to pass on: `Cache-Control: no-store` and none of its
/// caching headers; without `keep` (`shadow_forward_credentials`), none of its cookies,
/// which would replace the real session of a person blocked by mistake. Its length is
/// set again from the body.
pub(super) fn sanitise(h: &mut hyper::HeaderMap, keep: bool) {
    for name in SANDBOX_CACHING.iter().chain(&["content-length"]) {
        h.remove(*name);
    }
    if !keep {
        h.remove(hyper::header::SET_COOKIE);
    }
    h.insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
}

/// Removes what the gateway knows to be credentials from a request for the sandbox:
/// `Cookie`, `Authorization`, the `[[operations]]` / `[[logins]]` identities (headers and
/// query parameters) and `shadow_strip_headers`.
fn strip_credentials(head: &mut Parts, c: &Compiled) {
    let listed = c
        .cfg
        .block_response
        .shadow_strip_headers
        .iter()
        .map(String::as_str);
    let names = ["cookie", "authorization"]
        .into_iter()
        .chain(c.operations.credential_headers())
        .chain(listed);
    for name in names {
        head.headers.remove(name);
    }
    let params = c.operations.credential_query_params();
    if let Some(uri) = without_params(&head.uri, &params) {
        head.uri = uri;
    }
}

/// `uri` (path and query) without the query parameters named `names`; `None` when it
/// has none of them.
pub(super) fn without_params(uri: &hyper::Uri, names: &[&str]) -> Option<hyper::Uri> {
    let query = uri.query()?;
    let named = |pair: &str| {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        names.iter().any(|n| crate::util::form_decode(key) == *n)
    };
    if !query.split('&').any(named) {
        return None;
    }
    let kept: Vec<&str> = query.split('&').filter(|p| !named(p)).collect();
    let target = if kept.is_empty() {
        uri.path().to_string()
    } else {
        format!("{}?{}", uri.path(), kept.join("&"))
    };
    target.parse().ok()
}
