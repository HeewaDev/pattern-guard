//! `[sessions]`: an attack's stages across one client's requests. An account a decision
//! blocked is blocked from any address (`raise_account`); what a request, and later its
//! answer, shows of the stages is recorded ([`Session::record`]), and a session that went
//! through `block_after` of them in order is decided ([`decided`]).

use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use crate::identity::User;
use crate::policy::sessions::{Evidence, Keys};
use crate::proxy::ctx::RequestCtx;
use crate::proxy::{Action, Layer, Signal, Verdict};
use crate::state::{Compiled, State};

/// `[sessions]` for one request.
pub(in crate::proxy) struct Session {
    /// The request's session keys; `None` with `[sessions]` off.
    pub(in crate::proxy) keys: Option<Keys>,
    /// A decision blocks (`action = "block"`, enforced): see [`decided`].
    pub(in crate::proxy) block: bool,
    /// How long a decided account stays blocked (`block_accounts`).
    block_for: Option<Duration>,
    /// A decision was made on this request: its line is logged.
    pub(in crate::proxy) logged: bool,
}

impl Session {
    pub(in crate::proxy) fn new(c: &Compiled, keys: Option<Keys>) -> Self {
        let scfg = &c.cfg.sessions;
        let block = scfg.action == crate::config::LeakAction::Block && c.enforces(Layer::Session);
        let block_for =
            (block && scfg.block_accounts).then(|| Duration::from_secs(c.cfg.bans.ban_secs));
        Self {
            keys,
            block,
            block_for,
            logged: false,
        }
    }

    /// Records what the request (or its answer) showed; returns the decision's reason
    /// when the session is decided now.
    pub(in crate::proxy) fn record(
        &self,
        state: &State,
        c: &Compiled,
        k: Keys,
        e: &Evidence,
    ) -> Option<String> {
        let sessions = &state.learned.sessions;
        let d = sessions.record(&c.cfg.sessions, k, e, self.block_for, Instant::now())?;
        Some(d.reason)
    }
}

/// An account a decision blocked, from any address. Returns the request's session keys
/// (`None` with `[sessions]` off).
pub(in crate::proxy) fn raise_account(
    verdict: &mut Verdict,
    state: &State,
    c: &Compiled,
    ctx: &RequestCtx,
    user: Option<User>,
) -> Option<Keys> {
    let sessions = &state.learned.sessions;
    let scfg = &c.cfg.sessions;
    let skeys =
        (scfg.enabled).then(|| sessions.keys(ctx.ip, user.map(|u| u.hash), &ctx.parts.headers));
    if let Some(why) = skeys.and_then(|k| sessions.blocked(scfg, k, Instant::now())) {
        state
            .runtime
            .metrics
            .session_account_blocks
            .fetch_add(1, Relaxed);
        verdict.raise(Signal::new(
            Action::Block,
            Layer::Session,
            format!("session:account blocked after {why}"),
        ));
    }
    skeys
}

/// A `[sessions]` decision: raised on `verdict` (a block in prevent mode with `action =
/// "block"`, which also bans the client through `[bans]`; otherwise logged).
pub(in crate::proxy) fn decided(
    state: &State,
    c: &Compiled,
    verdict: &mut Verdict,
    ip: IpAddr,
    reason: &str,
    block: bool,
) {
    state.runtime.metrics.session_decided.fetch_add(1, Relaxed);
    let why = format!("session:{reason}");
    if !block {
        verdict.raise(Signal::new(Action::Allow, Layer::Session, why));
        verdict.note("session: would block");
        return;
    }
    verdict.raise(Signal::new(Action::Block, Layer::Session, why.clone()));
    if let Some(d) = (c.bans).ban_offender(&state.learned.offenders, ip, &state.learned.intel, why)
    {
        verdict.note(format!("banned for {}s", d.as_secs()));
    }
}
