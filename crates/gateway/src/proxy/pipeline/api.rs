//! The API layers: verified identity (who the request's user is), `[bola]` (a user's
//! reads of other users' objects) and `[api] enforce` (what the OpenAPI spec doesn't
//! allow). What identity and BOLA read off a request, and the signals BOLA and the spec
//! raise.

use std::sync::atomic::Ordering::Relaxed;

use hyper::StatusCode;

use crate::config::{BolaAction, SpecEnforce};
use crate::identity::User;
use crate::policy::bola::{self, BolaHit};
use crate::proxy::ctx::RequestCtx;
use crate::proxy::{Action, Layer, Respond, Signal, Verdict};
use crate::state::{Compiled, State};

/// Verified identity: only a token that checks out names a user.
pub(in crate::proxy) fn user(
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
    now: u64,
) -> Option<User> {
    c.identity.as_ref().and_then(|i| {
        let counts = &state.runtime.metrics.identity_tokens;
        i.user(&ctx.parts.headers, now, counts)
    })
}

/// BOLA: a verified user on an object endpoint (settled with the response, through the
/// ticket), with the route's data label: personal data makes its thresholds stricter.
pub(in crate::proxy) fn bola<'a>(
    state: &State,
    c: &'a Compiled,
    ctx: &RequestCtx,
    user: Option<User>,
    now: u64,
) -> (Option<BolaHit>, bola::Ticket<'a>) {
    let label = || {
        (state.learned.inventory).sensitivity_of(
            ctx.parts.method.as_str(),
            ctx.parts.uri.path(),
            c.api_spec.as_deref(),
        )
    };
    (c.bola).check_labelled(
        &state.learned.bola,
        &state.runtime.metrics,
        user,
        &ctx.parts,
        &ctx.body,
        now,
        &label,
    )
}

/// `[api] enforce`: what the OpenAPI spec doesn't allow, under `enforce_paths`: a block
/// (400) with `enforce = "block"`, else a note.
pub(in crate::proxy) fn raise_schema(
    verdict: &mut Verdict,
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
) {
    let acfg = &c.cfg.api;
    if let (Some(spec), true) = (c.api_spec.as_deref(), acfg.enforce != SpecEnforce::Off) {
        let view = crate::policy::path::PathView::new(ctx.parts.uri.path());
        if acfg.enforce_paths.iter().any(|p| view.protects_prefix(p)) {
            let params = if acfg.enforce_params {
                crate::observability::discovery::request_params(
                    &ctx.parts,
                    &ctx.body,
                    c.cfg.waf.inspect_body_bytes,
                )
            } else {
                Vec::new()
            };
            let (method, path) = (ctx.parts.method.as_str(), ctx.parts.uri.path());
            if let Some(v) =
                crate::policy::api_schema::check(spec, method, path, &params, acfg.enforce_params)
            {
                let m = &state.runtime.metrics;
                match v {
                    crate::policy::api_schema::Violation::Undocumented => &m.api_undocumented,
                    crate::policy::api_schema::Violation::Undeclared(_) => &m.api_undeclared,
                }
                .fetch_add(1, Relaxed);
                let why = v.reason(method, path);
                if acfg.enforce == SpecEnforce::Block {
                    verdict.raise(Signal::new(Action::Block, Layer::Api, why.clone()).respond(
                        Respond::Status {
                            status: StatusCode::BAD_REQUEST,
                            reason: why,
                        },
                    ));
                } else {
                    verdict.note(why);
                }
            }
        }
    }
}

/// `[bola]`: what the user's reads of other users' objects come to.
pub(in crate::proxy) fn raise_bola(verdict: &mut Verdict, bola_hit: Option<&BolaHit>) {
    if let Some(hit) = bola_hit {
        let a = match hit.action {
            BolaAction::Block => Action::Block,
            BolaAction::Challenge => Action::Challenge,
            BolaAction::Log => Action::Allow,
        };
        verdict.raise(Signal::new(a, Layer::Bola, hit.reason()));
    }
}
