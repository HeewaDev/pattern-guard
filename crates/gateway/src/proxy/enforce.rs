//! What a decision does. It is counted, and its ban made, or only noted when the block
//! isn't enforced (`count`, `bans`); a delay lasts so long (`delay`). `[authz]` answers
//! with the decision itself (`answer_authz`). Otherwise an enforced block or challenge
//! is the answer, and an enforced delay waits before the request is forwarded
//! (`enforce`). In detect mode, and for the layers in `detect_layers`, nothing is
//! enforced: the request is forwarded and its line logged as it would have been decided.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use hyper::{Response, StatusCode};
use pattern_guard::Decision;

use super::ctx::RequestCtx;
use super::decision_log::{LogCtx, log_decision};
use super::pipeline::Ruling;
use super::responses::{respond, wants_html};
use super::settle::discover;
use super::{Action, Body, Layer, Unsure, authz, blocking};
use crate::state::{Compiled, State};

/// Counts the decision in the metrics; returns how long it took (`decide_us`).
pub(super) fn count(state: &State, ctx: &RequestCtx, r: &Ruling) -> u64 {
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
    decide_us
}

/// Repeat offenders get banned (bans and traps don't count, they already are one; nor
/// does `[bola]`, a user's signal: see `Layer::counts_towards_bans`). Nor does a WAF
/// block for size alone (`inspection_limit`): a client whose bodies are too large to
/// inspect is refused each time, but that is no sign of an attack. The ban is noted in
/// the decision's reasons.
pub(super) fn bans(state: &State, c: &Compiled, ctx: &RequestCtx, r: &mut Ruling) {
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
}

/// How long a delay lasts, at most `delay_max_secs`: the engine's own delay for its
/// `Delay` and for an unsure verdict delayed instead of challenged; the longest for a
/// delay another layer decided (always, when `behaviour` only watches).
pub(super) fn delay(state: &State, c: &Compiled, r: &Ruling) -> Duration {
    let max_delay = Duration::from_secs_f64(c.cfg.delay_max_secs.max(0.0));
    let engine_enforced = !c.watched.contains(Layer::Behaviour);
    match r.assessment.decision {
        Decision::Delay(d) if engine_enforced => d,
        _ if engine_enforced && r.unsure == Some(Unsure::Delayed) => {
            let engine = state.learned.guard.config();
            let secs = engine.guard.for_actor(&r.event.actor).delay_secs;
            Duration::try_from_secs_f64(secs).unwrap_or(max_delay)
        }
        _ => max_delay,
    }
    .min(max_delay)
}

/// `[authz]`: the decision is the answer; nothing is forwarded (an enforced delay waits
/// first).
pub(super) async fn answer_authz(
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
    r: &Ruling,
    log: &LogCtx<'_>,
    delay: Duration,
) -> Response<Body> {
    if r.enforce && r.action == Action::Delay {
        tokio::time::sleep(delay).await;
    }
    let status = authz::status(&c.cfg.authz, r.enforce, r.action);
    log_decision(state, &ctx.parts, log, status);
    authz::answer(status, &ctx.id, &r.assessment, r.action)
}

/// What an enforced decision does to the answer: a block or a challenge is the answer
/// (`Some`); a delay waits, and the request is then forwarded as an allowed one is
/// (`None`). Nothing, when the decision isn't enforced.
pub(super) async fn enforce(
    state: &Arc<State>,
    c: &Compiled,
    ctx: &RequestCtx,
    r: &Ruling,
    log: &LogCtx<'_>,
    delay: Duration,
) -> Option<Response<Body>> {
    if !r.enforce {
        return None;
    }
    match r.action {
        Action::Block => Some(block(state, c, ctx, r, log).await),
        Action::Challenge => Some(challenge(state, c, ctx, r, log)),
        Action::Delay => {
            tokio::time::sleep(delay).await;
            None
        }
        Action::Allow => None,
    }
}

/// An enforced block, answered as `[block_response]` says.
async fn block(
    state: &Arc<State>,
    c: &Compiled,
    ctx: &RequestCtx,
    r: &Ruling,
    log: &LogCtx<'_>,
) -> Response<Body> {
    // the ML, the inventory and the log see the decided status, whatever the
    // `[block_response]` mode sends
    let respond = r.verdict.respond();
    let status = respond.status().as_u16();
    state.learned.guard.observe_response(&r.event, status);
    discover(state, c, ctx, r, status, true);
    let to = blocking::Blocked {
        layer: r.layer,
        respond,
        peer: ctx.peer,
        ip: ctx.ip,
        id: &ctx.id,
    };
    let (resp, mode) =
        blocking::answer(state, c, to, &ctx.parts, ctx.body.clone(), &r.assessment).await;
    state.runtime.metrics.inc_block_response(mode.as_str());
    let log = LogCtx {
        response_mode: Some(mode.as_str()),
        ..*log
    };
    log_decision(state, &ctx.parts, &log, status);
    resp
}

/// An enforced challenge: a browser gets the proof-of-work page, another client a JSON
/// error with the request id.
fn challenge(
    state: &Arc<State>,
    c: &Compiled,
    ctx: &RequestCtx,
    r: &Ruling,
    log: &LogCtx<'_>,
) -> Response<Body> {
    // Neutral for the behavioural engine: a human who meets a challenge must
    // not look like a client collecting failures.
    discover(state, c, ctx, r, 403, true);
    log_decision(state, &ctx.parts, log, 403);
    if wants_html(&ctx.parts.headers) {
        // A browser: the proof-of-work page. A challenged form POST is sent again
        // once solved when it came from this origin, else the user returns to
        // the form (see challenge::resubmission).
        let page = if ctx.parts.method == hyper::Method::GET {
            c.challenger.page(ctx.ip, &ctx.path_q)
        } else if let Some(fields) =
            crate::challenge::resubmission(&ctx.parts.headers, &ctx.parts.method, &ctx.body)
        {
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
    }
}
