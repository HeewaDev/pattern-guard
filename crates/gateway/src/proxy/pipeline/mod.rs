//! The decision: every layer's evidence about one request, fused into one [`Verdict`]
//! ([`decide`]), with what enforcing it, forwarding the request and settling it read
//! ([`Ruling`], [`Tickets`]). No sockets: nothing here answers or forwards.
//!
//! [`decide`] lists the layers in order, one call each (the pipeline as data). First the
//! evidence, in the order the layers read it: several keep what they see (rate buckets,
//! operation caches, the BOLA baseline, bans, the behavioural engine), and a ban made
//! here (a trap, a decoy) is what threat intel reads next. Then the signals, in the order
//! they are raised, which is the tie-break order (see `verdict/`) and the order of the
//! reasons in the log.
//!
//! One file per group of layers: `gatekeeper.rs` (protocol, traps and decoys, rules, geo,
//! rate limits, operations and logins), `api.rs` (identity, BOLA, the OpenAPI spec),
//! `waf.rs` (the WAF and near-duplicates), `behaviour.rs` (the engine), `intel.rs`
//! (reputation, decoy marks, verified crawlers), `lists.rs` (the deny and challenge
//! lists) and `sessions.rs` (an attack's stages across requests, also read once the
//! request is answered).

use pattern_guard::{Assessment, Event};

use crate::config::Mode;
use crate::hardening::exploit::Seen;
use crate::identity::User;
use crate::intel::IntelEntry;
use crate::policy::bola::{self, BolaHit};
use crate::policy::operations;
use crate::policy::protocol::Violation;
use crate::policy::rules::RuleOutcome;
use crate::policy::sessions::{Evidence, Stage, recon_path};
use crate::proxy::ctx::RequestCtx;
use crate::proxy::payload::{self, WafFindings};
use crate::proxy::{Action, Decided, Layer, Unsure, Verdict};
use crate::state::{Compiled, State};
use crate::util::header_str;

mod api;
mod behaviour;
mod gatekeeper;
mod intel;
mod lists;
pub(super) mod sessions;
mod waf;

use sessions::Session;

/// One request's decision, and what enforcing it, forwarding the request and settling
/// it read.
pub(in crate::proxy) struct Ruling {
    /// Every layer's signals, fused; its reasons are the decision log's.
    pub(in crate::proxy) verdict: Verdict,
    /// What the line shows, and whether it is enforced ([`Verdict::decide`]).
    pub(in crate::proxy) action: Action,
    pub(in crate::proxy) layer: Layer,
    pub(in crate::proxy) enforce: bool,
    /// Every layer's decision, watched ones included (`action` without
    /// `detect_layers`): what learning reads, and the would-be bans.
    pub(in crate::proxy) would: Action,
    pub(in crate::proxy) would_layer: Layer,
    /// What another layer suspected (or would have, watched) before a clearance lifted
    /// it, or the unsure engine: an exploit probe.
    pub(in crate::proxy) suspected: Option<Layer>,
    /// The engine's challenge, as `raise_behaviour` eased it for the route.
    pub(in crate::proxy) unsure: Option<Unsure>,
    /// Allowed although the engine was unsure (an app or server route).
    pub(in crate::proxy) forwarded_unsure: bool,
    /// The verified user.
    pub(in crate::proxy) user: Option<User>,
    /// The request as the behavioural engine saw it, and its assessment.
    pub(in crate::proxy) event: Event,
    pub(in crate::proxy) assessment: Assessment,
    /// What the WAF found, left out, and would block at a higher paranoia level.
    pub(in crate::proxy) waf: WafFindings,
    /// Every value's score, also below `log_score`: what `[exploit_detection]` reads.
    pub(in crate::proxy) seen: Seen,
    /// The client had a WAF block (`[waf.near_duplicate]`).
    pub(in crate::proxy) had_blocks: bool,
    /// What threat intel holds against the client.
    pub(in crate::proxy) intel: Option<IntelEntry>,
    /// `[protocol]`: the request was refused for its form.
    pub(in crate::proxy) violation: Option<Violation>,
    pub(in crate::proxy) bola_hit: Option<BolaHit>,
    pub(in crate::proxy) session: Session,
    /// Layers that allow the request but have it logged: a `log` rule, a decoy or a trap
    /// touched for a page.
    pub(in crate::proxy) rule_logged: bool,
    pub(in crate::proxy) decoy_logged: bool,
    pub(in crate::proxy) trap_logged: bool,
}

/// What is settled once the application has answered (or, dropped unsettled, when it
/// isn't asked): the operations' and logins' budgets, and the BOLA baseline.
pub(in crate::proxy) struct Tickets<'a> {
    pub(in crate::proxy) op: operations::Ticket<'a>,
    pub(in crate::proxy) bola: bola::Ticket<'a>,
}

/// Decides on a request that no shortcut took (`rule`: the custom rules' outcome,
/// `country`: the client's).
pub(super) fn decide<'a>(
    state: &'a State,
    c: &'a Compiled,
    ctx: &RequestCtx,
    rule: &RuleOutcome,
    country: Option<&str>,
) -> (Ruling, Tickets<'a>) {
    // ---- verified identity: only a token that checks out names a user ----
    let now = crate::util::now_secs();
    let user = api::user(state, c, ctx, now);
    let limit = c
        .rate_limits
        .check(&state.learned.rate_buckets, ctx.ip, &ctx.parts);
    // business operations and logins (settled with the upstream status)
    let (op_hit, op_ticket) =
        c.operations
            .check(&state.learned.operations, ctx.ip, &ctx.parts, &ctx.body);
    // BOLA: a verified user on an object endpoint (settled with the response)
    let (bola_hit, mut bola_ticket) = api::bola(state, c, ctx, user, now);
    let violation = c.protocol.check(&ctx.parts);
    let (trap, trap_logged) = gatekeeper::trap(state, c, ctx);
    // Payload inspection (the WAF, the decoy key and field) is off for exempted paths
    // and `skip_waf` rules.
    let payload = payload::inspected(c, ctx.parts.uri.path(), rule.skip_waf);
    let decoy = gatekeeper::decoy(state, c, ctx, payload);

    // ---- behavioural ML (always recorded, even if another layer blocks) ----
    let (event, client_kind, assessment) = behaviour::assess(state, c, ctx, user);

    // ---- WAF (and near-duplicates of payloads this client had blocked) ----
    let (near, seen, found) = waf::inspect(state, c, ctx, payload);

    // ---- reputation ----
    let intel = state.learned.intel.lookup(ctx.ip);

    // ---- fuse: raise order = tie-break order (see verdict/); `detect_layers` (prevent
    // mode) only watch ----
    let mut verdict = Verdict::watching(c.watched);
    lists::raise_deny(&mut verdict, c, ctx.ip);
    gatekeeper::raise_protocol(&mut verdict, violation.as_ref());
    gatekeeper::raise_trap(&mut verdict, trap.as_deref(), trap_logged);
    gatekeeper::raise_decoy(&mut verdict, &decoy);
    gatekeeper::raise_rule(&mut verdict, rule);
    gatekeeper::raise_geo(&mut verdict, c, country);
    gatekeeper::raise_rate_limit(&mut verdict, limit.as_ref());
    gatekeeper::raise_operation(&mut verdict, op_hit.as_ref());
    gatekeeper::raise_rule_logged(&mut verdict, rule);
    lists::raise_challenge(&mut verdict, c, ctx.ip);
    intel::raise_reputation(&mut verdict, intel.as_ref());
    intel::raise_decoy_mark(&mut verdict, decoy.mark);
    // `[sessions]`: an account a decision blocked, from any address
    let skeys = sessions::raise_account(&mut verdict, state, c, ctx, user);
    let waf_block = waf::raise(&mut verdict, c, &found.findings);
    let (had_blocks, near_hit) = waf::raise_near_duplicate(&mut verdict, state, c, near, ctx.ip);
    let verified_crawler = intel::raise_crawler(&mut verdict, state, c, ctx);
    behaviour::raise(&mut verdict, c, &assessment, client_kind, verified_crawler);
    api::raise_schema(&mut verdict, state, c, ctx);
    api::raise_bola(&mut verdict, bola_hit.as_ref());
    // `[sessions]`: what this request shows of an attack's stages; a session that went
    // through `block_after` of them in order is decided here (blocking this request)
    let mut session = Session::new(c, skeys);
    if let Some(k) = skeys {
        let mut e = Evidence::default();
        if recon_path(ctx.parts.uri.path()) {
            e.saw(Stage::Recon, "recon_path");
        }
        if decoy.touch.is_some() || decoy.logged.is_some() {
            e.saw(Stage::Recon, "decoy");
        }
        if trap.is_some() {
            e.saw(Stage::Recon, "trap");
        }
        if !found.findings.is_empty() {
            e.saw(Stage::Probe, "waf");
        }
        if violation.is_some() {
            e.saw(Stage::Probe, "protocol");
        }
        if bola_hit.is_some() {
            e.saw(Stage::Probe, "bola");
        }
        if near_hit {
            e.saw(Stage::Mutation, "near_duplicate");
        }
        e.waf_block = waf_block;
        if let Some(reason) = session.record(state, c, k, &e) {
            session.logged = true;
            sessions::decided(state, c, &mut verdict, ctx.ip, &reason, session.block);
        }
    }
    if !c.cfg.challenge.enabled {
        verdict.challenge_disabled();
    }
    // the engine's challenge, as `raise_behaviour` eased it for this route
    let unsure = verdict.unsure();
    let forwarded_unsure = matches!(unsure, Some(Unsure::Forwarded(_)));
    // what another layer suspected (or would have, watched), before a clearance lifts it
    // (an exploit probe); an unsure engine, delayed or forwarded instead of challenged,
    // suspected it too
    let (would, would_layer) = verdict.would();
    let suspected = (would >= Action::Challenge)
        .then_some(would_layer)
        .or(unsure.map(|_| Layer::Behaviour));
    if verdict.clearable()
        && c.challenger
            .has_clearance(ctx.ip, header_str(&ctx.parts.headers, "cookie"))
    {
        verdict.clear();
    }
    // What is enforced, and what the line shows: in prevent mode, a decision only
    // `detect_layers` would make is logged as detect mode logs it (`Verdict::decide`).
    let Decided {
        action,
        layer,
        enforced: enforce,
    } = verdict.decide(c.cfg.mode == Mode::Prevent);
    // every layer's decision, watched ones included (`action` without `detect_layers`):
    // what learning reads, and the would-be bans
    let (would, would_layer) = verdict.would();
    if would >= Action::Challenge {
        // (a refused request's window says nothing about normal use: kept out of the
        // BOLA baseline, in detect mode and when only watched too)
        bola_ticket.refused(&state.learned.bola, would == Action::Block);
    }

    let ruling = Ruling {
        verdict,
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
        waf: found,
        seen,
        had_blocks,
        intel,
        violation,
        bola_hit,
        session,
        rule_logged: !rule.logged.is_empty(),
        decoy_logged: decoy.logged.is_some(),
        trap_logged: trap_logged.is_some(),
    };
    let tickets = Tickets {
        op: op_ticket,
        bola: bola_ticket,
    };
    (ruling, tickets)
}
