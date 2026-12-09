//! Request path: access lists → threat intel → WAF → behavioural ML → one decision →
//! enforce (or log, in detect mode) → forward → feed the response back to the engine.

pub(crate) mod authz;
mod blocking;
mod client_ip;
mod ctx;
mod decision_log;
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
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use pattern_guard::Decision;

pub use client_ip::client_ip;
pub use responses::full;
pub use verdict::{
    Action, Decided, Layer, LayerSet, Respond, Signal, Unsure, Verdict, watched_note,
};

use ctx::RequestCtx;
use decision_log::{LogCtx, log_decision};
use forward::{CloneHead, forward};
use responses::{respond, wants_html};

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

    let decide_us = ctx.started.elapsed().as_micros() as u64;
    state
        .runtime
        .metrics
        .duration_us_sum
        .fetch_add(decide_us, Relaxed);
    state.runtime.metrics.requests.fetch_add(1, Relaxed);
    let counter = match (r.action, &r.assessment.decision) {
        (Action::Block, _) => &state.runtime.metrics.block,
        (Action::Challenge, _) => &state.runtime.metrics.challenge,
        (Action::Delay, _) => &state.runtime.metrics.delay,
        (Action::Allow, Decision::Warn) => &state.runtime.metrics.warn,
        // allowed although the engine was unsure (an app or server route): as a warning
        (Action::Allow, _) if r.forwarded_unsure => &state.runtime.metrics.warn,
        _ => &state.runtime.metrics.allow,
    };
    counter.fetch_add(1, Relaxed);
    if r.action == Action::Block {
        state.runtime.metrics.inc_blocked_by(r.layer.as_str());
    }
    if !r.enforce && r.action > Action::Allow {
        state.runtime.metrics.would_mitigate.fetch_add(1, Relaxed);
    }

    // Repeat offenders get banned (bans and traps don't count, they already are one; nor
    // does `[bola]`, a user's signal: see `Layer::counts_towards_bans`). Nor does a WAF
    // block for size alone (`inspection_limit`): a client whose bodies are too large to
    // inspect is refused each time, but that is no sign of an attack.
    let counts = |layer: Layer| {
        layer.counts_towards_bans()
            && !(layer == Layer::Waf
                && r.waf
                    .findings
                    .iter()
                    .filter(|f| f.score >= c.cfg.waf.block_score)
                    .all(|f| f.indicators == ["inspection_limit"]))
    };
    // A block that isn't enforced (detect mode, or a layer in `detect_layers`) is only
    // counted towards the ban it would make, which is noted (live finding A-5): the log
    // then shows which clients enforcing it would ban, a real user among them.
    if r.enforce && r.action == Action::Block {
        if counts(r.layer) {
            if let Some(d) =
                (c.bans).record_block(&state.learned.offenders, ctx.ip, &state.learned.intel)
            {
                r.verdict.note(format!("banned for {}s", d.as_secs()));
            }
        }
    } else if r.would == Action::Block && counts(r.would_layer) {
        if let Some(d) = c.bans.would_ban(&state.learned.offenders, ctx.ip) {
            r.verdict.note(format!("would ban for {}s", d.as_secs()));
        }
    }

    settle::waf_notes(&mut r);
    let log = settle::log_ctx(&ctx, &c, &r, country, decide_us);

    // How long a delay lasts, at most `delay_max_secs`: the engine's own delay for its
    // `Delay` and for an unsure verdict delayed instead of challenged; the longest for a
    // delay another layer decided (always, when `behaviour` only watches).
    let max_delay = Duration::from_secs_f64(c.cfg.delay_max_secs.max(0.0));
    let engine_enforced = !c.watched.contains(Layer::Behaviour);
    let delay = match r.assessment.decision {
        Decision::Delay(d) if engine_enforced => d,
        _ if engine_enforced && r.unsure == Some(Unsure::Delayed) => {
            let engine = state.learned.guard.config();
            let secs = engine.guard.for_actor(&r.event.actor).delay_secs;
            Duration::try_from_secs_f64(secs).unwrap_or(max_delay)
        }
        _ => max_delay,
    }
    .min(max_delay);

    // ---- `[authz]`: the decision is the answer; nothing is forwarded ----
    if ctx.parts.extensions.get::<authz::Check>().is_some() {
        if r.enforce && r.action == Action::Delay {
            tokio::time::sleep(delay).await;
        }
        let status = authz::status(&c.cfg.authz, r.enforce, r.action);
        log_decision(&state, &ctx.parts, &log, status);
        return Ok(authz::answer(status, &ctx.id, &r.assessment, r.action));
    }

    // ---- enforce ----
    if r.enforce {
        match r.action {
            Action::Block => {
                // the ML, the inventory and the log see the decided status, whatever the
                // `[block_response]` mode sends
                let respond = r.verdict.respond();
                let status = respond.status().as_u16();
                state.learned.guard.observe_response(&r.event, status);
                settle::discover(&state, &c, &ctx, &r, status, true);
                let to = blocking::Blocked {
                    layer: r.layer,
                    respond,
                    peer,
                    ip: ctx.ip,
                    id: &ctx.id,
                };
                let (resp, mode) =
                    blocking::answer(&state, &c, to, &ctx.parts, ctx.body.clone(), &r.assessment)
                        .await;
                state.runtime.metrics.inc_block_response(mode.as_str());
                let log = LogCtx {
                    response_mode: Some(mode.as_str()),
                    ..log
                };
                log_decision(&state, &ctx.parts, &log, status);
                return Ok(resp);
            }
            Action::Challenge => {
                // Neutral for the behavioural engine: a human who meets a challenge must
                // not look like a client collecting failures.
                settle::discover(&state, &c, &ctx, &r, 403, true);
                log_decision(&state, &ctx.parts, &log, 403);
                let resp = if wants_html(&ctx.parts.headers) {
                    // A browser: the proof-of-work page. A challenged form POST is sent again
                    // once solved when it came from this origin, else the user returns to
                    // the form (see challenge::resubmission).
                    let page = if ctx.parts.method == hyper::Method::GET {
                        c.challenger.page(ctx.ip, &ctx.path_q)
                    } else if let Some(fields) = crate::challenge::resubmission(
                        &ctx.parts.headers,
                        &ctx.parts.method,
                        &ctx.body,
                    ) {
                        c.challenger.page_resubmit(ctx.ip, &ctx.path_q, &fields)
                    } else {
                        c.challenger.page(
                            ctx.ip,
                            &crate::challenge::return_after_post(&ctx.parts.headers),
                        )
                    };
                    respond(StatusCode::FORBIDDEN, "text/html; charset=utf-8", page)
                } else {
                    respond(
                        StatusCode::FORBIDDEN,
                        "application/json",
                        format!(
                            "{{\"error\":\"challenge_required\",\"request_id\":\"{}\"}}",
                            ctx.id
                        ),
                    )
                };
                return Ok(resp);
            }
            Action::Delay => tokio::time::sleep(delay).await,
            Action::Allow => {}
        }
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
