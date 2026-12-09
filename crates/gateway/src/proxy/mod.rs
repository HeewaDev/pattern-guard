//! Request path: access lists → threat intel → WAF → behavioural ML → one decision →
//! enforce (or log, in detect mode) → forward → feed the response back to the engine.
//!
//! Here: [`handle`], the glue. The request is read (`ctx.rs`: the verify path, a refused
//! body and the WebSocket cap answer at once); the allow list and an `allow` rule forward
//! it as trusted; `pipeline/` decides; `enforce.rs` counts the decision, makes its ban and
//! answers a block or a challenge (or waits out a delay); otherwise the request is
//! forwarded and `settle.rs` settles it with the answer.

pub(crate) mod authz;
mod blocking;
mod client_ip;
mod ctx;
mod decision_log;
mod enforce;
mod forward;
pub mod payload;
mod pipeline;
pub(crate) mod responses;
mod settle;
mod tunnel;
mod verdict;
mod verify;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::{Request, Response};

pub use client_ip::client_ip;
pub use responses::full;
pub use verdict::{
    Action, Decided, Layer, LayerSet, Respond, Signal, Unsure, Verdict, watched_note,
};

use ctx::RequestCtx;
use forward::{CloneHead, forward};

use crate::config::RuleAction;
use crate::ipnet::any_contains;
use crate::observability::discovery;
use crate::state::{Compiled, State};

pub type Body = BoxBody<Bytes, hyper::Error>;

/// Parameter name of a WAF location (`query:id`, `body:comment`, `cookie:sid`, `json.user.name`).
fn param_name(location: &str) -> Option<&str> {
    if let Some((_, n)) = location.split_once(':') {
        return Some(n);
    }
    location.strip_prefix("json").map(|r| {
        r.trim_end_matches("-key")
            .rsplit('.')
            .next()
            .unwrap_or(r)
            .split('[')
            .next()
            .unwrap_or("")
    })
}

/// Handles one request. `c` is the config snapshot taken when the request head arrived
/// (see `server::serve`); it sets the body-read limits. Once the body is in, the request
/// takes the current snapshot and keeps it to the end, so the decision and the forward
/// never mix two configs, and an upload that trickled in across a reload is judged on
/// the new config.
pub async fn handle(
    state: Arc<State>,
    c: Arc<Compiled>,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let (ctx, c, mut upgrade) = match RequestCtx::read(&state, c, peer, req).await {
        Ok(read) => read,
        Err(answer) => return Ok(*answer),
    };

    // Trusted requests skip inspection; they only mark the documented operation they call
    // as used, so an operation only a partner calls is no zombie.
    if any_contains(&c.allow, ctx.ip) {
        return Ok(trusted(&state, &c, ctx, upgrade.take()).await);
    }

    // ---- custom rules (an `allow` rule bypasses inspection like the allow list) ----
    let country = c.geo_db.as_ref().and_then(|g| g.lookup(ctx.ip));
    let rule = c.rules.evaluate(ctx.ip, &ctx.parts, country);
    if matches!(rule.terminal, Some((RuleAction::Allow, _))) {
        return Ok(trusted(&state, &c, ctx, upgrade.take()).await);
    }

    // ---- every layer, fused into one decision (pipeline/) ----
    let (mut r, tickets) = pipeline::decide(&state, &c, &ctx, &rule, country);
    let decide_us = enforce::count(&state, &ctx, &r);
    enforce::bans(&state, &c, &ctx, &mut r);
    settle::waf_notes(&mut r);
    let log = settle::log_ctx(&ctx, &c, &r, country, decide_us);
    let delay = enforce::delay(&state, &c, &r);

    // ---- `[authz]`: the decision is the answer; nothing is forwarded ----
    if ctx.parts.extensions.get::<authz::Check>().is_some() {
        return Ok(enforce::answer_authz(&state, &c, &ctx, &r, &log, delay).await);
    }

    // ---- enforce: a block or a challenge is the answer; a delay waits ----
    if let Some(answer) = enforce::enforce(&state, &c, &ctx, &r, &log, delay).await {
        return Ok(answer);
    }

    // ---- forward, then settle with the answer ----
    let watch = settle::watch(&state, &c, &ctx, &r);
    let answer = forward(
        &state,
        &c,
        ctx.parts.clone_head(),
        ctx.body.clone(),
        peer.ip(),
        ctx.ip,
        &ctx.id,
        Some(&r.assessment),
        r.violation.is_none(),
        watch.as_ref(),
        upgrade.take(),
    )
    .await;
    Ok(settle::settle(&state, &c, &ctx, &r, tickets, &log, answer))
}

/// A trusted request (the allow list, an `allow` rule): forwarded without inspection. It
/// only marks the documented operation it calls as used.
async fn trusted(
    state: &State,
    c: &Compiled,
    ctx: RequestCtx,
    upgrade: Option<tunnel::Upgrade>,
) -> Response<Body> {
    let method = ctx.parts.method.clone();
    let (resp, status, _) = forward(
        state,
        c,
        ctx.parts,
        ctx.body,
        ctx.peer.ip(),
        ctx.ip,
        &ctx.id,
        None,
        false,
        None,
        upgrade,
    )
    .await;
    discovery::record_trusted(state, c, method.as_str(), &ctx.path_q, status);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn param_names() {
        assert_eq!(param_name("query:password"), Some("password"));
        assert_eq!(param_name("json.user.password"), Some("password"));
        assert_eq!(param_name("json.items[2]"), Some("items"));
        assert_eq!(param_name("path"), None);
    }
}
