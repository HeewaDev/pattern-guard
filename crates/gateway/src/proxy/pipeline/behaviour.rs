//! The behavioural engine's layer: the request as an [`Event`] of its actor and the
//! engine's assessment of it (recorded on every request, even one another layer blocks),
//! and the signal the engine raises.

use std::time::SystemTime;

use pattern_guard::{Assessment, Decision, Event};

use crate::config::ClientKind;
use crate::identity::User;
use crate::proxy::ctx::RequestCtx;
use crate::proxy::{Action, Verdict};
use crate::state::{Compiled, State};
use crate::util::header_str;

/// The request as the engine sees it, the kind of client its route has, and the engine's
/// assessment (always recorded, even if another layer blocks).
pub(in crate::proxy) fn assess(
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
    user: Option<User>,
) -> (Event, ClientKind, Assessment) {
    let actor = match user {
        Some(u) if c.identity.as_ref().is_some_and(|i| i.engine_actor) => {
            format!("user:{}", u.id())
        }
        _ => format!("ip:{}", ctx.ip),
    };
    let mut event = Event::new(
        actor,
        ctx.parts.method.as_str(),
        ctx.path_q.clone(),
        SystemTime::now(),
    )
    .with_ip(ctx.ip);
    // `[clients]`: what calls this route. The engine doesn't count a first write on a
    // route other servers call, and its unsure verdict is eased by the same kind (`raise`).
    let client_kind = c.clients.kind(&ctx.parts.method, ctx.parts.uri.path());
    if client_kind == ClientKind::Server {
        event = event.server_to_server();
    }
    if let Some(ua) = header_str(&ctx.parts.headers, "user-agent") {
        event = event.with_user_agent(ua);
    }
    if let Some(fp) = c
        .cfg
        .client_ip
        .fingerprint_header
        .as_deref()
        .and_then(|h| header_str(&ctx.parts.headers, h))
    {
        event = event.with_fingerprint(fp);
    } else if let Some(f) = ctx.parts.extensions.get::<crate::tls::Fingerprint>() {
        // `[tls]`: the connection's JA4
        event = event.with_fingerprint(f.0.to_string());
    }
    let assessment = state.learned.guard.assess(&event);
    (event, client_kind, assessment)
}

/// The engine's decision: only noted for a crawler from its published ranges
/// (`[verified_bots]`); otherwise raised, an unsure engine (`Challenge`) as what the
/// route's clients can answer.
pub(in crate::proxy) fn raise(
    verdict: &mut Verdict,
    c: &Compiled,
    assessment: &Assessment,
    client_kind: ClientKind,
    verified_crawler: Option<&str>,
) {
    let ml = match assessment.decision {
        Decision::Block => Action::Block,
        Decision::Challenge => Action::Challenge,
        Decision::Delay(_) => Action::Delay,
        Decision::Allow | Decision::Warn => Action::Allow,
    };
    if ml > Action::Allow {
        let why: Vec<String> = assessment.reasons.iter().map(|r| r.to_string()).collect();
        match verified_crawler {
            Some(name) => verdict.note(format!(
                "verified crawler {name}: behavioural {} skipped (ml:{})",
                ml.as_str(),
                why.join(",")
            )),
            // an unsure engine (`Challenge`) gets what the route's clients can answer
            None => verdict.raise_behaviour(
                ml,
                format!("ml:{}", why.join(",")),
                || client_kind,
                c.cfg.challenge.enabled,
            ),
        }
    } else if let Some(name) = verified_crawler {
        verdict.note(format!("verified crawler {name}"));
    }
}
