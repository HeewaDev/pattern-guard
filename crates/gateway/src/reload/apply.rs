//! Applying a new config: everything that can fail first, then the swap.

use std::sync::{Arc, PoisonError};

use super::{RESTART_ONLY, Reloaded};
use crate::config::GatewayConfig;
use crate::intel;
use crate::state::{Compiled, State};

/// Replaces `new` with `old` when they differ, and records `key`.
fn keep<T: PartialEq + Clone>(
    kept: &mut Vec<&'static str>,
    key: &'static str,
    old: &T,
    new: &mut T,
) {
    if new != old {
        *new = old.clone();
        kept.push(key);
    }
}

/// The [`RESTART_ONLY`] keys of `new` set back to their running values.
fn keep_restart_only(old: &GatewayConfig, new: &mut GatewayConfig) -> Vec<&'static str> {
    let mut kept = Vec::new();
    let k = &mut kept;
    keep(k, RESTART_ONLY[0], &old.listen, &mut new.listen);
    keep(k, RESTART_ONLY[1], &old.admin_listen, &mut new.admin_listen);
    keep(
        k,
        RESTART_ONLY[2],
        &old.log.decisions,
        &mut new.log.decisions,
    );
    let (o, n) = (&old.limits, &mut new.limits);
    keep(
        k,
        RESTART_ONLY[3],
        &o.decision_log_queue_bytes,
        &mut n.decision_log_queue_bytes,
    );
    keep(k, RESTART_ONLY[4], &o.max_bans, &mut n.max_bans);
    keep(
        k,
        RESTART_ONLY[5],
        &o.max_intel_entries_per_source,
        &mut n.max_intel_entries_per_source,
    );
    keep(
        k,
        RESTART_ONLY[6],
        &old.persistence.path,
        &mut new.persistence.path,
    );
    keep(
        k,
        RESTART_ONLY[7],
        &old.upstream_ca_file,
        &mut new.upstream_ca_file,
    );
    keep(
        k,
        RESTART_ONLY[8],
        &old.upstream_http2,
        &mut new.upstream_http2,
    );
    kept
}

pub(super) fn apply(state: &State, mut cfg: GatewayConfig) -> Result<Reloaded, String> {
    let _one_at_a_time = state
        .runtime
        .reload_lock
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let old = state.compiled();
    // everything that can fail, without side effects
    let mut kept = keep_restart_only(&old.cfg, &mut cfg);
    let crowdsec_key = intel::tasks::crowdsec_key(&cfg)?;
    let engine = match &cfg.guard_config {
        Some(p) => pattern_guard::Config::load(p),
        None => pattern_guard::Config::from_toml_str(""),
    }
    .map_err(|e| format!("guard_config: {e}"))?;
    let mut new = Compiled::compile_with(cfg, &state.runtime.jwks)?;
    if new.cfg.challenge.secret == old.cfg.challenge.secret {
        // the same key (also a random one): clearances and open challenges stay valid
        new.challenger = new.challenger.with_key_of(&old.challenger);
    }
    // the last step that can fail; it changes nothing unless it succeeds
    let engine = state
        .learned
        .guard
        .reload(engine)
        .map_err(|e| format!("guard_config: {e}"))?;
    kept.extend(engine.kept);
    let warnings: Vec<String> = (engine.model_warning.into_iter())
        .map(|w| format!("guard_config: {w}"))
        .collect();
    let new = Arc::new(new);
    state.replace_compiled(new.clone());
    let learned = &state.learned;
    let forgotten = learned
        .rate_buckets
        .forget_removed(&old.rate_limits, &new.rate_limits)
        + learned
            .operations
            .forget_removed(&old.operations, &new.operations);
    let tasks = state.runtime.intel_tasks.update(&new.cfg, crowdsec_key);
    // [identity] jwks_url may have changed: fetch soon
    if old.cfg.identity.as_ref().and_then(|i| i.jwks_url.as_ref())
        != new.cfg.identity.as_ref().and_then(|i| i.jwks_url.as_ref())
    {
        state.runtime.jwks.wake();
    }
    Ok(Reloaded {
        kept,
        tasks,
        warnings,
        forgotten,
    })
}
