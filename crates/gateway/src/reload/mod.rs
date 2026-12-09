//! Hot reload of the config: on `SIGHUP` ([`watch_sighup`]), or from code ([`reload`]).
//!
//! A reload builds everything first: the new `Compiled` snapshot (every section
//! validated and compiled), the engine config and its model. Only when all of it is
//! valid does anything change, and then the engine settings and the snapshot are
//! swapped. On an error the running config stays as it was.
//!
//! Nothing is interrupted. Connections stay open. A request is judged on the snapshot
//! current when its body has arrived and keeps it to the end, so one waiting on the
//! upstream during a reload finishes on the old config, and an upload still arriving is
//! judged on the new one. Learned state (baselines, reputation, bans, buckets,
//! caches, clearances) is kept, except the entries of rate limits, operations and logins
//! that the new config no longer defines.
//!
//! A few keys own what was built once at startup and can't change without a restart
//! ([`RESTART_ONLY`]). A reload keeps their running values and warns.
//!
//! `apply.rs` builds the new config and swaps it in; `sighup.rs` (Unix) reloads on
//! `SIGHUP`.

use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;

use crate::config::GatewayConfig;
use crate::state::State;

mod apply;
#[cfg(unix)]
mod sighup;
#[cfg(test)]
mod tests;

use apply::apply;
#[cfg(unix)]
pub use sighup::watch_sighup;
#[cfg(unix)]
pub(crate) use sighup::{hangup, spawn_reloads};

/// Gateway keys a reload can't change: the listeners are bound, the decision-log
/// writer owns its file and queue, the caps size the reputation store, and the state
/// files were loaded from `persistence.path` (saving elsewhere would lose them). The
/// engine adds `guard.time_source`, `guard.max_actors` and `guard.adaptive` (see
/// `pattern_guard::Guard::reload`). `persistence.interval_secs` and
/// `limits.shutdown_grace_secs` do reload: they are read when they are used.
pub const RESTART_ONLY: &[&str] = &[
    "listen",
    "admin_listen",
    "log.decisions",
    "limits.decision_log_queue_bytes",
    "limits.max_bans",
    "limits.max_intel_entries_per_source",
    "persistence.path",
    "upstream_ca_file",
    "upstream_http2",
];

/// What an applied reload did.
#[derive(Debug, Default)]
pub struct Reloaded {
    /// Keys whose new value needs a restart: the running value was kept.
    pub kept: Vec<&'static str>,
    /// CrowdSec and feed tasks started, restarted or stopped.
    pub tasks: Vec<String>,
    /// Things that were accepted but deserve a look (a model kept although it doesn't
    /// match this version's features).
    pub warnings: Vec<String>,
    /// Learned entries dropped because their rate limit, operation or login is gone.
    pub forgotten: usize,
}

/// Validates and compiles `cfg`, then makes it the running config. On an error nothing
/// changes. Either way one line goes to stderr and `pattern_guard_config_reloads_total`
/// counts the result.
///
/// Paths in `cfg` are used as they are; [`GatewayConfig::load`] resolves the relative
/// ones. Compiling is CPU and file work (regexes, the geo database, the model): from
/// async code, call it with `spawn_blocking`.
pub fn reload(state: &State, cfg: GatewayConfig) -> Result<Reloaded, String> {
    let result = apply(state, cfg).map_err(|e| one_line(&e));
    report(state, &result);
    result
}

/// [`reload`] with the config read again from `path`.
pub fn reload_from_path(state: &State, path: &Path) -> Result<Reloaded, String> {
    let result = GatewayConfig::load(path)
        .and_then(|cfg| apply(state, cfg))
        .map_err(|e| one_line(&e));
    report(state, &result);
    result
}

/// An error on one line: a TOML parse error comes with a source snippet (`7 | [[rules]]`,
/// `  | ^^^`), which is dropped; the location and the message are kept.
fn one_line(e: &str) -> String {
    let snippet = |l: &str| {
        let t = l.trim_start_matches(|c: char| c.is_ascii_digit() || c == ' ');
        t.starts_with('|')
    };
    (e.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty() && !snippet(l))
        .collect::<Vec<_>>()
        .join(": ")
}

fn report(state: &State, result: &Result<Reloaded, String>) {
    let metrics = &state.runtime.metrics;
    match result {
        Ok(r) => {
            metrics.reloads_ok.fetch_add(1, Relaxed);
            let mut notes = vec![format!(
                "model: {}",
                state.learned.guard.model().description
            )];
            notes.extend(r.tasks.iter().cloned());
            if r.forgotten > 0 {
                notes.push(format!(
                    "{} entries of removed limits, operations or logins dropped",
                    r.forgotten
                ));
            }
            eprintln!(
                "pattern-guard-gateway: config reloaded ({})",
                notes.join(", ")
            );
            for w in &r.warnings {
                eprintln!("pattern-guard-gateway: reload: {w}");
            }
            if !r.kept.is_empty() {
                eprintln!(
                    "pattern-guard-gateway: reload: {} can only change with a restart; the running values are kept",
                    r.kept.join(", ")
                );
            }
        }
        Err(e) => {
            metrics.reloads_failed.fetch_add(1, Relaxed);
            eprintln!("pattern-guard-gateway: reload refused, the running config is kept: {e}");
        }
    }
}
