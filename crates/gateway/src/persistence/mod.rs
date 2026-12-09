//! Learned state across restarts (`[persistence]`).
//!
//! Three files, so that one can't cost another:
//!
//! - `path`: every live reputation entry of the sources the config produces (gateway
//!   bans, CrowdSec, the configured feeds) with its expiry as Unix time, the
//!   `[deception]` marks (subnets and fingerprints challenged, accounts banned: hashes
//!   only, as the gateway holds them), and the challenge HMAC key, only when it was
//!   generated (no usable `challenge.secret`) and something uses it: challenges, so
//!   clearance cookies stay valid, or `[deception]` without its own secret, so the
//!   decoys stay the same. A configured key is never written. Small: about 80 bytes per
//!   entry.
//! - `<path>.engine`: the behavioural engine's snapshot (`pattern_guard::Snapshot`:
//!   actor / client / subnet / route tables, route baselines, rule windows, cooldowns,
//!   the clock). Large at full caps, and versioned on its own.
//! - `<path>.inventory`: the API inventory (`observability::inventory::Persisted`: routes
//!   with their parameters and types, auth and status counts, the use of the spec's
//!   operations), versioned on its own. Every cap is applied again when it is read.
//! - `<path>.bola`, only while `[bola]` judges endpoints: each user's owned objects (Bloom
//!   filters of hashed ids, least recently active first) and the endpoints' baselines
//!   (`policy::bola::persist`). A few hundred bytes per user, ~4 KiB at the defaults; a
//!   file larger than `[bola]`'s limits can need is refused unread, and only the last
//!   `max_users` users are kept while it is read.
//!
//! **Load** at startup, before serving and before CrowdSec's first pull (whose full list
//! then replaces the restored CrowdSec entries). Each file is parsed on its own and
//! streamed (no copy of the file in memory). No file: that part starts empty. A file that
//! can't be read or used: one warning line, the file is kept as `<file>.bad`, and only its
//! part starts empty. A restored entry never gets more time than it had left at the save,
//! and at most what its source can give (`bans.max_ban_secs`, a feed's `block_secs`,
//! CrowdSec's year; a decoy mark, what a gateway ban can). Entries of sources the config
//! doesn't produce are dropped (they would keep blocking with nothing to lift them), and
//! so are decoy marks of a kind `[deception]` doesn't use now, and malformed ones; every
//! cap is re-applied.
//!
//! **Save** every `interval_secs` (read again on every tick, so it follows reloads) and
//! after the graceful shutdown, in `spawn_blocking`. The engine copies its tables a chunk
//! per hold of its lock, the reputation store a batch per read lock, and each file is
//! streamed to `<file>.tmp` in the same directory (mode 0600: it may hold the HMAC key),
//! fsynced, renamed over the file, and the directory is fsynced. A crash mid-save leaves
//! the previous file; a failed save leaves no temporary file. The last save holds the
//! reload lock and stops the CrowdSec and feed tasks first, so neither a reload nor a
//! poll changes the state while it is written.
//!
//! Not persisted: the `[bans]` escalation history, rate-limit buckets, operation and
//! login caches, `[bola]` windows and sharers.
//!
//! The folder: `format.rs` (the `path` file's layout), `entries.rs` (its entries across a
//! restart), `save.rs` and `restore.rs` (all the files at once), `files.rs` (where they
//! are, the atomic write, the streamed read). Starting the saves, and the last one, here.

mod entries;
mod files;
mod format;
mod restore;
mod save;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::task::JoinHandle;

use crate::state::State;

pub(crate) use files::check_path;
pub(crate) use restore::restore;
pub(crate) use save::{Saved, save};

/// How often the periodic saver checks whether a save is due.
const TICK: Duration = Duration::from_secs(1);

/// Runs the periodic saves and does the last one at shutdown.
pub(crate) struct Saver {
    path: PathBuf,
    /// One save at a time (a periodic one may still run when the shutdown starts).
    lock: Arc<Mutex<()>>,
    periodic: JoinHandle<()>,
}

/// At startup, before serving and before the background tasks: restores what the state
/// files hold, then starts the periodic saves. `None` when persistence is off.
pub(crate) async fn start(state: &Arc<State>) -> Result<Option<Saver>, String> {
    let Some(path) = state.compiled().cfg.persistence.path.clone() else {
        return Ok(None);
    };
    let (st, p) = (state.clone(), path.clone());
    tokio::task::spawn_blocking(move || restore(&st, &p))
        .await
        .map_err(|e| format!("persistence: loading the state failed: {e}"))?;
    let lock = Arc::new(Mutex::new(()));
    let (st, p, l) = (state.clone(), path.clone(), lock.clone());
    let periodic = tokio::spawn(async move {
        let mut last = Instant::now();
        loop {
            tokio::time::sleep(TICK).await;
            let every = st.compiled().cfg.persistence.interval_secs; // as reloaded
            if every == 0 || last.elapsed() < Duration::from_secs(every) {
                continue;
            }
            last = Instant::now();
            if let Err(e) = save_in_background(&st, &p, &l, false).await {
                eprintln!("pattern-guard-gateway: {e}");
            }
        }
    });
    Ok(Some(Saver {
        path,
        lock,
        periodic,
    }))
}

impl Saver {
    /// The last save, once the connections are closed.
    pub(crate) async fn finish(self, state: &Arc<State>) {
        self.periodic.abort(); // a save it already started finishes first (`lock`)
        match save_in_background(state, &self.path, &self.lock, true).await {
            Ok(s) => eprintln!(
                "pattern-guard-gateway: saved learned state to {} ({} KiB in {:.1?})",
                self.path.display(),
                s.bytes.div_ceil(1024),
                s.took
            ),
            Err(e) => eprintln!("pattern-guard-gateway: {e}"),
        }
    }
}

/// `last`: the save at shutdown, which first takes the reload lock and stops the CrowdSec
/// and feed tasks.
async fn save_in_background(
    state: &Arc<State>,
    path: &Path,
    lock: &Arc<Mutex<()>>,
    last: bool,
) -> Result<Saved, String> {
    let (st, p, l) = (state.clone(), path.to_path_buf(), lock.clone());
    tokio::task::spawn_blocking(move || {
        let _one = l.lock().unwrap_or_else(PoisonError::into_inner);
        let _no_reload =
            last.then(|| (st.runtime.reload_lock.lock()).unwrap_or_else(PoisonError::into_inner));
        if last {
            st.runtime.intel_tasks.stop();
        }
        save(&st, &p)
    })
    .await
    .map_err(|e| format!("persistence: the save task failed: {e}"))?
}
