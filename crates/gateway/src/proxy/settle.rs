//! After the decision: the decision log's context (`log_ctx`, with the WAF's notes after
//! the decision's own reasons: `waf_notes`), the inventory (`discover`, also for a block
//! and a challenge), what the forwarded request's answer is watched for (`watch`), and
//! settling the request with that answer (`settle`): the tickets, the behavioural
//! engine's feedback, the inventory, `[sessions]` and the decision log.

use std::sync::Arc;

use hyper::Response;
use hyper::http::request::Parts;

use super::ctx::RequestCtx;
use super::decision_log::{self, LogCtx, log_decision};
use super::forward::ResponseFlag;
use super::pipeline::{Ruling, Tickets, sessions};
use super::{Action, Body, Layer, Verdict, watched_note};
use crate::hardening::exploit::Watch;
use crate::observability::discovery;
use crate::policy::sessions::{Evidence, Stage};
use crate::state::{Compiled, State};

/// Records the request in the inventory, with the status it was answered with. Requests
/// refused by `[protocol]` (oversized, malformed) aren't API routes: they stay out of the
/// inventory, so they can't fill it with attacker-sized templates.
pub(super) fn discover(
    state: &Arc<State>,
    c: &Compiled,
    ctx: &RequestCtx,
    r: &Ruling,
    status: u16,
    blocked: bool,
) {
    if r.violation.is_none() {
        let clean = r.would == Action::Allow && r.waf.findings.is_empty();
        let seen = discovery::Seen {
            parts: &ctx.parts,
            body: &ctx.body,
            ip: ctx.ip,
            id: &ctx.id,
            clean,
        };
        discovery::record(state, c, &seen, status, blocked);
    }
}

/// After the decision's own reasons (and its ban): what the WAF was told to leave out,
/// and what a higher paranoia level would have blocked (moved into the reasons).
pub(super) fn waf_notes(r: &mut Ruling) {
    for name in &r.waf.excluded {
        r.verdict.note(format!("waf exclusion: {name}"));
    }
    if let Some(why) = r.waf.detection_only.take() {
        r.verdict.note(why);
    }
}

/// The decision log's context: the request, the decision and its reasons. A block's
/// answer mode, and what the forwarded request's answer showed, are added where known.
pub(super) fn log_ctx<'a>(
    ctx: &'a RequestCtx,
    c: &Compiled,
    r: &'a Ruling,
    country: Option<&'a str>,
    decide_us: u64,
) -> LogCtx<'a> {
    LogCtx {
        id: &ctx.id,
        ip: ctx.ip,
        peer: ctx.peer,
        assessment: &r.assessment,
        findings: &r.waf.findings,
        intel: r.intel.as_ref(),
        reasons: r.verdict.reasons(),
        action: r.action,
        layer: r.layer,
        enforced: r.enforce,
        country,
        response_mode: None,
        mask: c.cfg.log.mask,
        user: r.user,
        bola: r.bola_hit.as_ref(),
        decide_us,
    }
}

/// What the forwarded request's answer is watched for (`[exploit_detection]`, but on
/// its excluded paths): an exploit's success after a probe, or a clean answer its route
/// learns from.
pub(super) fn watch(state: &State, c: &Compiled, ctx: &RequestCtx, r: &Ruling) -> Option<Watch> {
    (c.exploit.as_ref())
        .filter(|x| !x.excluded(ctx.parts.uri.path()))
        .map(|x| {
            let probe = match (&r.seen.top, r.suspected) {
                (Some((s, class, at)), _) if *s >= x.cfg.probe_score => {
                    Some(format!("waf {} at {at} score {s:.1}", class.as_str()))
                }
                (_, Some(l)) => Some(format!("{} suspected it", l.as_str())),
                _ if r.had_blocks => Some("client had a WAF block".to_string()),
                _ => None,
            };
            // a delay (a new client the engine is unsure of) is no suspicion of an attack
            let learn = probe.is_none()
                && r.would <= Action::Delay
                && r.waf.findings.is_empty()
                && r.violation.is_none();
            let route = (state.learned.inventory).route_of(
                ctx.parts.method.as_str(),
                ctx.parts.uri.path(),
                c.api_spec.as_deref(),
            );
            let mut mentions = r.seen.mentions;
            let mut weak = None;
            if probe.is_none() {
                weak = type_violation(state, &route, &ctx.parts, &ctx.body, x.cfg.min_samples);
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
        })
}

/// The first parameter of the request whose value is of another type than its usual one
/// on this route (or on the `GET` of its template: an application that reads
/// `$_REQUEST` answers a `POST` like the `GET`), as `query:id is integer, got string`.
fn type_violation(
    state: &State,
    route: &str,
    parts: &Parts,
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

/// Settles a forwarded request with the application's answer (`answer`: as `forward`
/// returns it): the tickets, the engine's feedback, the inventory, what the answer showed
/// `[sessions]`, and the decision line (or, for a clean allowed request, the analytics).
pub(super) fn settle(
    state: &Arc<State>,
    c: &Compiled,
    ctx: &RequestCtx,
    r: &Ruling,
    tickets: Tickets<'_>,
    log: &LogCtx<'_>,
    answer: (Response<Body>, u16, Option<ResponseFlag>),
) -> Response<Body> {
    let (resp, status, flag) = answer;
    tickets.op.complete(status);
    let resp = tickets.bola.settle(state, &ctx.parts.method, status, resp);
    state.learned.guard.observe_response(&r.event, status);
    discover(state, c, ctx, r, status, false);
    // `[sessions]`: what the answer showed (a missing path, an exploit, another user's
    // object read); a decision now bans for the requests to come
    let mut reasons = r.verdict.reasons().to_vec();
    let mut session_logged = r.session.logged;
    if let Some(k) = r.session.keys {
        let mut e = Evidence::default();
        if status == 404 {
            e.not_found = Some(ctx.parts.uri.path().to_string());
        }
        if flag.as_ref().is_some_and(|f| f.layer == Layer::Exploit) {
            e.saw(Stage::Exploit, "exploit");
        }
        if r.bola_hit.is_some() && (200..300).contains(&status) {
            e.saw(Stage::Exploit, "bola_read");
        }
        if let Some(reason) = r.session.record(state, c, k, &e) {
            session_logged = true;
            let mut after = Verdict::default();
            sessions::decided(state, c, &mut after, ctx.ip, &reason, r.session.block);
            reasons.extend(after.reasons().iter().cloned());
        }
    }
    let (action, layer, enforce) = (r.action, r.layer, r.enforce);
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
            ..*log
        };
        log_decision(state, &ctx.parts, &log, status);
    } else if action > Action::Allow
        || !r.waf.findings.is_empty()
        || r.rule_logged
        || r.decoy_logged
        || r.trap_logged
        || r.bola_hit.is_some()
        || session_logged
        || r.forwarded_unsure
        || c.cfg.log.include_allowed
    {
        let log = LogCtx {
            reasons: &reasons,
            ..*log
        };
        log_decision(state, &ctx.parts, &log, status);
    } else {
        // a clean, allowed request: not logged, but counted in the analytics
        decision_log::record_analytics(state, &ctx.parts, log, status);
    }
    resp
}
