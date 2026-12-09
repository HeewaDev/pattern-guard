//! The gatekeeper layers: `[protocol]`, the honeypot traps and `[deception]`'s decoys, the
//! custom rules, `[geo]`, the rate limits, and the business operations and logins. What
//! the traps and decoys read off a request (each a ban at once, so they are read in the
//! evidence's order), and the signal each of these layers raises, one function per layer.

use hyper::StatusCode;

use crate::config::{LimitAction, OperationAction, RuleAction};
use crate::policy::browser::made_for_a_page;
use crate::policy::deception::Deceived;
use crate::policy::operations::OpHit;
use crate::policy::protocol::Violation;
use crate::policy::rate_limit::LimitHit;
use crate::policy::rules::RuleOutcome;
use crate::proxy::ctx::RequestCtx;
use crate::proxy::{Action, Layer, Respond, Signal, Verdict};
use crate::state::{Compiled, State};

/// The honeypot trap the request's path names, and why a hit on it is only logged. A
/// hit that isn't only logged bans the client at once.
pub(in crate::proxy) fn trap(
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
) -> (Option<String>, Option<&'static str>) {
    let trap = c.bans.trap(ctx.parts.uri.path()).map(str::to_string);
    // A browser fetching a trap path for a page (`<img src=/wp-login.php>` in a comment)
    // or a previewer fetching a posted link may do so for someone else: logged, not
    // banned (as for decoys).
    let trap_logged = trap.as_ref().and_then(|_| made_for_a_page(&ctx.parts));
    if let (Some(t), None) = (&trap, trap_logged) {
        c.bans.ban_now(
            &state.learned.offenders,
            ctx.ip,
            &state.learned.intel,
            format!("honeypot trap {t}"),
        );
    }
    (trap, trap_logged)
}

/// `[deception]`: touching a decoy is a trap hit (banned at once, also in detect mode),
/// unless a browser did it for a page (logged only); an earlier touch marks the account,
/// subnet and fingerprint. `payload`: whether the request's target and body are
/// inspected.
pub(in crate::proxy) fn decoy(
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
    payload: bool,
) -> Deceived {
    let decoy = crate::policy::deception::check(
        c,
        &state.learned,
        ctx.ip,
        ctx.peer.ip(),
        &ctx.parts,
        &ctx.body,
        payload,
    );
    if let Some(k) = decoy.touch {
        state.runtime.metrics.inc_decoy_touch(k.as_str(), "banned");
    }
    if let Some((k, _)) = decoy.logged {
        state.runtime.metrics.inc_decoy_touch(k.as_str(), "logged");
    }
    decoy
}

/// `[protocol]`: a request refused for its form, with the violation's own status.
pub(in crate::proxy) fn raise_protocol(verdict: &mut Verdict, violation: Option<&Violation>) {
    if let Some(v) = violation {
        verdict.raise(
            Signal::new(
                Action::Block,
                Layer::Protocol,
                format!("protocol:{}", v.reason),
            )
            .respond(Respond::Status {
                status: v.status,
                reason: v.reason.clone(),
            }),
        );
    }
}

/// A trap hit: a block, or an allowed line when it was only logged.
pub(in crate::proxy) fn raise_trap(
    verdict: &mut Verdict,
    trap: Option<&str>,
    logged: Option<&'static str>,
) {
    match (trap, logged) {
        (Some(t), None) => {
            verdict.raise(Signal::new(Action::Block, Layer::Trap, format!("trap:{t}")));
        }
        (Some(t), Some(why)) => {
            let reason = format!("trap-log:{t} ({why})");
            verdict.raise(Signal::new(Action::Allow, Layer::Trap, reason));
        }
        (None, _) => {}
    }
}

/// A decoy touched: a block (layer `trap`), or an allowed line when it was only logged.
pub(in crate::proxy) fn raise_decoy(verdict: &mut Verdict, decoy: &Deceived) {
    if let Some(k) = decoy.touch {
        let reason = format!("trap:decoy:{}", k.as_str());
        verdict.raise(Signal::new(Action::Block, Layer::Trap, reason));
    }
    if let Some((k, why)) = decoy.logged {
        let reason = format!("trap-log:decoy:{} ({why})", k.as_str());
        verdict.raise(Signal::new(Action::Allow, Layer::Trap, reason));
    }
}

/// The first terminal custom rule (an `allow` rule never gets here: it is a shortcut).
pub(in crate::proxy) fn raise_rule(verdict: &mut Verdict, rule: &RuleOutcome) {
    if let Some((a, name)) = &rule.terminal {
        let a = match a {
            RuleAction::Block => Action::Block,
            RuleAction::Challenge => Action::Challenge,
            _ => Action::Delay,
        };
        verdict.raise(Signal::new(a, Layer::Rule, format!("rule:{name}")));
    }
}

/// `[geo]`: the client's country, blocked or challenged.
pub(in crate::proxy) fn raise_geo(verdict: &mut Verdict, c: &Compiled, country: Option<&str>) {
    let geo = match c.geo_policy.verdict(country) {
        Some(crate::geo::GeoVerdict::Block) => Some(Action::Block),
        Some(crate::geo::GeoVerdict::Challenge) => Some(Action::Challenge),
        None => None,
    };
    if let Some(a) = geo {
        verdict.raise(Signal::new(
            a,
            Layer::Geo,
            format!("geo:{}", country.unwrap_or("?")),
        ));
    }
}

/// A rate limit exceeded: a block answers 429 with `Retry-After`.
pub(in crate::proxy) fn raise_rate_limit(verdict: &mut Verdict, limit: Option<&LimitHit>) {
    if let Some(hit) = limit {
        let a = match hit.action {
            LimitAction::Block => Action::Block,
            LimitAction::Challenge => Action::Challenge,
            LimitAction::Delay => Action::Delay,
        };
        verdict.raise(
            Signal::new(a, Layer::RateLimit, format!("rate_limit:{}", hit.name)).respond(
                Respond::TooManyRequests {
                    retry_after: hit.retry_after,
                },
            ),
        );
    }
}

/// A business operation's or a login's check that failed, answered with its own status.
pub(in crate::proxy) fn raise_operation(verdict: &mut Verdict, op_hit: Option<&OpHit>) {
    if let Some(hit) = op_hit {
        let a = match hit.action {
            OperationAction::Block => Action::Block,
            OperationAction::Challenge => Action::Challenge,
            OperationAction::Delay => Action::Delay,
            OperationAction::Log => Action::Allow,
        };
        let account = hit
            .account
            .as_deref()
            .map(|a| format!(" account={a}"))
            .unwrap_or_default();
        let respond = if hit.status == 429 {
            Respond::TooManyRequests {
                retry_after: hit.retry_after.unwrap_or(1),
            }
        } else {
            Respond::Status {
                status: StatusCode::from_u16(hit.status).unwrap_or(StatusCode::FORBIDDEN),
                reason: hit.kind.to_string(),
            }
        };
        verdict.raise(
            Signal::new(
                a,
                Layer::Operation,
                format!("operation:{}:{}{account}", hit.name, hit.kind),
            )
            .respond(respond),
        );
    }
}

/// The `log` rules that matched: a reason each, never an action.
pub(in crate::proxy) fn raise_rule_logged(verdict: &mut Verdict, rule: &RuleOutcome) {
    for name in &rule.logged {
        verdict.raise(Signal::new(
            Action::Allow,
            Layer::Rule,
            format!("rule-log:{name}"),
        ));
    }
}
