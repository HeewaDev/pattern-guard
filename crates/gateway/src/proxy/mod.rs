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
use payload::WafFindings;
use pipeline::{Ruling, Tickets, sessions};
use responses::{respond, wants_html};

use crate::config::RuleAction;
use crate::hardening::exploit::Watch;
use crate::ipnet::any_contains;
use crate::observability::discovery;
use crate::policy::sessions::{Evidence, Stage};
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
    let (ruling, tickets) = pipeline::decide(&state, &c, &ctx, &rule, country);
    let Ruling {
        mut verdict,
        action,
        layer,
        enforce,
        would,
        would_layer,
        suspected,
        unsure,
        forwarded_unsure,
        user,
        event,
        assessment,
        waf:
            WafFindings {
                findings,
                excluded: waf_excluded,
                detection_only,
            },
        seen,
        had_blocks,
        intel,
        violation,
        bola_hit,
        mut session,
        rule_logged,
        decoy_logged,
        trap_logged,
    } = ruling;
    let Tickets {
        op: op_ticket,
        bola: bola_ticket,
    } = tickets;

    let decide_us = ctx.started.elapsed().as_micros() as u64;
    state
        .runtime
        .metrics
        .duration_us_sum
        .fetch_add(decide_us, Relaxed);
    state.runtime.metrics.requests.fetch_add(1, Relaxed);
    let counter = match (action, &assessment.decision) {
        (Action::Block, _) => &state.runtime.metrics.block,
        (Action::Challenge, _) => &state.runtime.metrics.challenge,
        (Action::Delay, _) => &state.runtime.metrics.delay,
        (Action::Allow, Decision::Warn) => &state.runtime.metrics.warn,
        // allowed although the engine was unsure (an app or server route): as a warning
        (Action::Allow, _) if forwarded_unsure => &state.runtime.metrics.warn,
        _ => &state.runtime.metrics.allow,
    };
    counter.fetch_add(1, Relaxed);
    if action == Action::Block {
        state.runtime.metrics.inc_blocked_by(layer.as_str());
    }
    if !enforce && action > Action::Allow {
        state.runtime.metrics.would_mitigate.fetch_add(1, Relaxed);
    }

    // Repeat offenders get banned (bans and traps don't count, they already are one; nor
    // does `[bola]`, a user's signal: see `Layer::counts_towards_bans`). Nor does a WAF
    // block for size alone (`inspection_limit`): a client whose bodies are too large to
    // inspect is refused each time, but that is no sign of an attack.
    let counts = |layer: Layer| {
        layer.counts_towards_bans()
            && !(layer == Layer::Waf
                && findings
                    .iter()
                    .filter(|f| f.score >= c.cfg.waf.block_score)
                    .all(|f| f.indicators == ["inspection_limit"]))
    };
    // A block that isn't enforced (detect mode, or a layer in `detect_layers`) is only
    // counted towards the ban it would make, which is noted (live finding A-5): the log
    // then shows which clients enforcing it would ban, a real user among them.
    if enforce && action == Action::Block {
        if counts(layer) {
            if let Some(d) =
                (c.bans).record_block(&state.learned.offenders, ctx.ip, &state.learned.intel)
            {
                verdict.note(format!("banned for {}s", d.as_secs()));
            }
        }
    } else if would == Action::Block && counts(would_layer) {
        if let Some(d) = c.bans.would_ban(&state.learned.offenders, ctx.ip) {
            verdict.note(format!("would ban for {}s", d.as_secs()));
        }
    }

    // Requests refused by `[protocol]` (oversized, malformed) aren't API routes: they stay
    // out of the inventory, so they can't fill it with attacker-sized templates.
    let discover = |status: u16, blocked: bool| {
        if violation.is_none() {
            let clean = would == Action::Allow && findings.is_empty();
            let seen = discovery::Seen {
                parts: &ctx.parts,
                body: &ctx.body,
                ip: ctx.ip,
                id: &ctx.id,
                clean,
            };
            discovery::record(&state, &c, &seen, status, blocked);
        }
    };
    // after the decision's own reasons: what the WAF was told to leave out, and what a
    // higher paranoia level would have blocked
    for name in &waf_excluded {
        verdict.note(format!("waf exclusion: {name}"));
    }
    if let Some(why) = detection_only {
        verdict.note(why);
    }
    let log = LogCtx {
        id: &ctx.id,
        ip: ctx.ip,
        peer,
        assessment: &assessment,
        findings: &findings,
        intel: intel.as_ref(),
        reasons: verdict.reasons(),
        action,
        layer,
        enforced: enforce,
        country,
        response_mode: None,
        mask: c.cfg.log.mask,
        user,
        bola: bola_hit.as_ref(),
        decide_us,
    };

    // How long a delay lasts, at most `delay_max_secs`: the engine's own delay for its
    // `Delay` and for an unsure verdict delayed instead of challenged; the longest for a
    // delay another layer decided (always, when `behaviour` only watches).
    let max_delay = Duration::from_secs_f64(c.cfg.delay_max_secs.max(0.0));
    let engine_enforced = !c.watched.contains(Layer::Behaviour);
    let delay = match assessment.decision {
        Decision::Delay(d) if engine_enforced => d,
        _ if engine_enforced && unsure == Some(Unsure::Delayed) => {
            let engine = state.learned.guard.config();
            let secs = engine.guard.for_actor(&event.actor).delay_secs;
            Duration::try_from_secs_f64(secs).unwrap_or(max_delay)
        }
        _ => max_delay,
    }
    .min(max_delay);

    // ---- `[authz]`: the decision is the answer; nothing is forwarded ----
    if ctx.parts.extensions.get::<authz::Check>().is_some() {
        if enforce && action == Action::Delay {
            tokio::time::sleep(delay).await;
        }
        let status = authz::status(&c.cfg.authz, enforce, action);
        log_decision(&state, &ctx.parts, &log, status);
        return Ok(authz::answer(status, &ctx.id, &assessment, action));
    }

    // ---- enforce ----
    if enforce {
        match action {
            Action::Block => {
                // the ML, the inventory and the log see the decided status, whatever the
                // `[block_response]` mode sends
                let respond = verdict.respond();
                let status = respond.status().as_u16();
                state.learned.guard.observe_response(&event, status);
                discover(status, true);
                let to = blocking::Blocked {
                    layer,
                    respond,
                    peer,
                    ip: ctx.ip,
                    id: &ctx.id,
                };
                let (resp, mode) =
                    blocking::answer(&state, &c, to, &ctx.parts, ctx.body, &assessment).await;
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
                discover(403, true);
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

    let watch = (c.exploit.as_ref())
        .filter(|x| !x.excluded(ctx.parts.uri.path()))
        .map(|x| {
            let probe = match (&seen.top, suspected) {
                (Some((s, class, at)), _) if *s >= x.cfg.probe_score => {
                    Some(format!("waf {} at {at} score {s:.1}", class.as_str()))
                }
                (_, Some(l)) => Some(format!("{} suspected it", l.as_str())),
                _ if had_blocks => Some("client had a WAF block".to_string()),
                _ => None,
            };
            // a delay (a new client the engine is unsure of) is no suspicion of an attack
            let learn = probe.is_none()
                && would <= Action::Delay
                && findings.is_empty()
                && violation.is_none();
            let route = (state.learned.inventory).route_of(
                ctx.parts.method.as_str(),
                ctx.parts.uri.path(),
                c.api_spec.as_deref(),
            );
            let mut mentions = seen.mentions;
            let mut weak = None;
            if probe.is_none() {
                weak = type_violation(&state, &route, &ctx.parts, &ctx.body, x.cfg.min_samples);
                if weak.is_some() {
                    mentions |= crate::hardening::exploit::mention::TYPE;
                } else if mentions & crate::hardening::exploit::mention::QUERY != 0 {
                    weak = Some("sql traces".to_string());
                }
            }
            // a value with SQL traces (any score), or of another type than its parameter's,
            // is no clean answer to learn from either
            let learn = learn && mentions & crate::hardening::exploit::mention::WEAK == 0;
            Watch {
                route,
                probe,
                weak,
                learn,
                mentions,
            }
        });
    let (resp, status, flag) = forward(
        &state,
        &c,
        ctx.parts.clone_head(),
        ctx.body.clone(),
        peer.ip(),
        ctx.ip,
        &ctx.id,
        Some(&assessment),
        violation.is_none(),
        watch.as_ref(),
        upgrade.take(),
    )
    .await;
    op_ticket.complete(status);
    let resp = bola_ticket.settle(&state, &ctx.parts.method, status, resp);
    state.learned.guard.observe_response(&event, status);
    discover(status, false);
    // `[sessions]`: what the answer showed (a missing path, an exploit, another user's
    // object read); a decision now bans for the requests to come
    let mut reasons = verdict.reasons().to_vec();
    if let Some(k) = session.keys {
        let mut e = Evidence::default();
        if status == 404 {
            e.not_found = Some(ctx.parts.uri.path().to_string());
        }
        if flag.as_ref().is_some_and(|f| f.layer == Layer::Exploit) {
            e.saw(Stage::Exploit, "exploit");
        }
        if bola_hit.is_some() && (200..300).contains(&status) {
            e.saw(Stage::Exploit, "bola_read");
        }
        if let Some(reason) = session.record(&state, &c, k, &e) {
            session.logged = true;
            let mut after = Verdict::default();
            sessions::decided(&state, &c, &mut after, ctx.ip, &reason, session.block);
            reasons.extend(after.reasons().iter().cloned());
        }
    }
    if let Some(f) = flag {
        let mut leak_reasons = reasons;
        leak_reasons.push(f.reason.clone());
        // an answer that shows an exploit worked: the client is banned (prevent mode,
        // `action = "block"`), as for near-duplicates
        if f.layer == Layer::Exploit && f.blocked {
            if let Some(d) = (c.bans).ban_offender(
                &state.learned.offenders,
                ctx.ip,
                &state.learned.intel,
                f.reason,
            ) {
                leak_reasons.push(format!("banned for {}s", d.as_secs()));
            }
        }
        // `detect_layers`: the request's decision and the answer's flag, one enforced and
        // the other only watched. The line shows the enforced one and notes the other; a
        // watched leak block alone is logged as detect mode logs a leak.
        let mut enforced = enforce || f.blocked;
        if f.blocked && !enforce && action > Action::Allow {
            leak_reasons.push(watched_note(layer, action));
        }
        if f.watched {
            if action == Action::Allow {
                enforced = false;
            } else if enforce {
                leak_reasons.push(watched_note(f.layer, Action::Block));
            }
        }
        let log = LogCtx {
            reasons: &leak_reasons,
            action: if f.blocked { Action::Block } else { action },
            layer: if f.blocked { f.layer } else { layer },
            enforced,
            ..log
        };
        log_decision(&state, &ctx.parts, &log, status);
    } else if action > Action::Allow
        || !findings.is_empty()
        || rule_logged
        || decoy_logged
        || trap_logged
        || bola_hit.is_some()
        || session.logged
        || forwarded_unsure
        || c.cfg.log.include_allowed
    {
        let log = LogCtx {
            reasons: &reasons,
            ..log
        };
        log_decision(&state, &ctx.parts, &log, status);
    } else {
        // a clean, allowed request: not logged, but counted in the analytics
        decision_log::record_analytics(&state, &ctx.parts, &log, status);
    }
    Ok(resp)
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

/// The first parameter of the request whose value is of another type than its usual one
/// on this route (or on the `GET` of its template: an application that reads
/// `$_REQUEST` answers a `POST` like the `GET`), as `query:id is integer, got string`.
fn type_violation(
    state: &State,
    route: &str,
    parts: &hyper::http::request::Parts,
    body: &[u8],
    min_seen: u32,
) -> Option<String> {
    use crate::observability::inventory::ValueType;
    let inv = &state.learned.inventory;
    let get = route.split_once(' ').map(|(_, t)| format!("GET {t}"));
    let params = crate::observability::discovery::request_params(parts, body, 64 * 1024);
    params.iter().find_map(|(key, t)| {
        let name = key.split_once(':').map_or(key.as_str(), |(_, n)| n);
        let usual = inv
            .usual_type(route, name, u64::from(min_seen))
            .or_else(|| {
                get.as_deref()
                    .and_then(|g| inv.usual_type(g, name, u64::from(min_seen)))
            })?;
        let strict = matches!(
            usual,
            ValueType::Integer
                | ValueType::Number
                | ValueType::Boolean
                | ValueType::Uuid
                | ValueType::Date
                | ValueType::DateTime
                | ValueType::Email
        );
        // an integer is a number too; a JSON client may quote a number
        let fits = *t == usual
            || (usual == ValueType::Number && *t == ValueType::Integer)
            || *t == ValueType::Null;
        (strict && !fits).then(|| format!("{key} is {}, got {}", usual.as_str(), t.as_str()))
    })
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
