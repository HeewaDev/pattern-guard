//! Reloads on `SIGHUP`. Unix only: the module is `#[cfg(unix)]`.

use std::path::PathBuf;
use std::sync::Arc;

use super::reload_from_path;
use crate::state::State;

/// Reloads the config from `path` on every `SIGHUP` (`systemctl reload`, `kill -HUP`).
/// The handler is in place when this returns, so a `SIGHUP` no longer ends the process.
pub fn watch_sighup(state: Arc<State>, path: PathBuf) -> Result<(), String> {
    spawn_reloads(state, path, hangup()?);
    Ok(())
}

/// Installs the `SIGHUP` handler: from here on a `SIGHUP` is queued (several coalesce
/// into one) instead of ending the process. [`spawn_reloads`] acts on them.
pub(crate) fn hangup() -> Result<tokio::signal::unix::Signal, String> {
    use tokio::signal::unix::{SignalKind, signal};
    signal(SignalKind::hangup()).map_err(|e| format!("cannot watch SIGHUP: {e}"))
}

/// Reloads the config from `path` for every `SIGHUP` that `hup` received, including one
/// queued before this was called.
pub(crate) fn spawn_reloads(
    state: Arc<State>,
    path: PathBuf,
    mut hup: tokio::signal::unix::Signal,
) {
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            let (st, p) = (state.clone(), path.clone());
            // the result is reported (stderr, metric) by reload_from_path
            let _ = tokio::task::spawn_blocking(move || reload_from_path(&st, &p)).await;
        }
    });
}
