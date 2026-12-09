//! A save: the state files written from the live state (the files are described in the
//! folder's docs, `persistence/mod.rs`).

use std::io;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};

use crate::challenge::hex;
use crate::state::{Compiled, State};
use crate::util::now_secs;

use super::entries::{export_intel, export_marks};
use super::files::{bola_path, engine_path, inventory_path, write_atomic};
use super::format::{FORMAT, Persisted};

/// What a successful save wrote.
#[derive(Debug)]
pub(crate) struct Saved {
    pub bytes: u64,
    pub took: Duration,
}

/// Writes both state files (see the module docs). Blocking.
pub(crate) fn save(state: &State, path: &Path) -> Result<Saved, String> {
    let started = Instant::now();
    let c = state.compiled();
    let engine = state.learned.guard.snapshot();
    let file = Persisted {
        format: FORMAT,
        saved_at: now_secs(),
        challenge_secret: if uses_challenge_key(&c) {
            c.challenger.generated_secret().map(hex)
        } else {
            None
        },
        intel: export_intel(&state.learned.intel),
        decoy_marks: match &c.deception {
            Some(_) => export_marks(&state.learned.decoy_marks),
            None => Vec::new(),
        },
    };
    // The small file (bans, reputation, the generated challenge key) first and on its own:
    // a disk too full or too slow for the large engine file must not cost it.
    let state_written = write_atomic(path, |w| {
        serde_json::to_writer(w, &file).map_err(io::Error::from)
    })
    .map_err(|e| (path.to_path_buf(), e));
    let engine_written = write_atomic(&engine_path(path), |w| {
        serde_json::to_writer(w, &engine).map_err(io::Error::from)
    })
    .map_err(|e| (engine_path(path), e));
    let inventory = state.learned.inventory.export();
    let inventory_written = write_atomic(&inventory_path(path), |w| {
        serde_json::to_writer(w, &inventory).map_err(io::Error::from)
    })
    .map_err(|e| (inventory_path(path), e));
    let bola_written = if c.bola.active() {
        let bola = state.learned.bola.export(c.bola.limits);
        write_atomic(&bola_path(path), |w| {
            serde_json::to_writer(w, &bola).map_err(io::Error::from)
        })
        .map_err(|e| (bola_path(path), e))
    } else {
        Ok(0)
    };
    let written = match (
        state_written,
        engine_written,
        inventory_written,
        bola_written,
    ) {
        (Ok(a), Ok(b), Ok(i), Ok(d)) => Ok(a + b + i + d),
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => Err(e),
    };
    let m = &state.runtime.metrics;
    match written {
        Ok(bytes) => {
            let took = started.elapsed();
            m.state_saves_ok.fetch_add(1, Relaxed);
            m.state_save_micros.store(took.as_micros() as u64, Relaxed);
            m.state_save_bytes.store(bytes, Relaxed);
            m.state_saved_at.store(file.saved_at, Relaxed);
            Ok(Saved { bytes, took })
        }
        Err((f, e)) => {
            m.state_saves_failed.fetch_add(1, Relaxed);
            Err(format!(
                "persistence: cannot save learned state to {}: {e}",
                f.display()
            ))
        }
    }
}

/// Whether anything uses the challenge key: challenges, or the decoys of `[deception]`
/// without a `deception.secret` (derived from it).
fn uses_challenge_key(c: &Compiled) -> bool {
    let decoys = (c.deception.as_ref()).is_some_and(|d| d.cfg.secret.is_empty());
    c.cfg.challenge.enabled || decoys
}
