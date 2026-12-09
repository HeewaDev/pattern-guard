//! A restore: the state files read back into the live state at startup, each on its own
//! (the files are described in the folder's docs, `persistence/mod.rs`).

use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;

use pattern_guard::Snapshot;

use crate::challenge::unhex;
use crate::observability::inventory;
use crate::state::State;
use crate::util::now_secs;

use super::entries::{restore_intel, restore_marks};
use super::files::{Read, bola_path, engine_path, inventory_path, read, warn};
use super::format::{FORMAT, Persisted};

/// Loads the state files into `state` (see the module docs). Blocking.
pub(crate) fn restore(state: &State, path: &Path) {
    let c = state.compiled();
    match read::<Persisted>(path) {
        Read::Missing => eprintln!(
            "pattern-guard-gateway: no saved reputation at {} yet; starting without",
            path.display()
        ),
        Read::Bad(why, keep) => warn(path, &why, keep, "no reputation or clearance key restored"),
        Read::Ok(saved) if saved.format != FORMAT => {
            let why = format!(
                "state file format {}, this build reads {FORMAT}",
                saved.format
            );
            warn(path, &why, true, "no reputation or clearance key restored");
        }
        Read::Ok(saved) => {
            let mut problems = Vec::new();
            let n = restore_intel(state, &c.cfg, saved.intel, saved.saved_at);
            if n.invalid > 0 {
                problems.push(format!(
                    "{} malformed reputation entries dropped",
                    n.invalid
                ));
            }
            let marks = &state.learned.decoy_marks;
            let m = restore_marks(&c, marks, saved.decoy_marks, saved.saved_at);
            if m.invalid > 0 {
                problems.push(format!("{} malformed decoy marks dropped", m.invalid));
            }
            let key = match saved.challenge_secret.as_deref().map(unhex) {
                None => "not saved",
                Some(Some(k)) if k.len() >= 16 => {
                    if c.challenger.restore_secret(&k) {
                        "restored"
                    } else {
                        "configured (the saved one is ignored)"
                    }
                }
                Some(_) => {
                    problems.push("the saved clearance key is invalid".into());
                    "new"
                }
            };
            let marks = match c.deception {
                Some(_) => format!(", {} decoy marks", m.restored),
                None => String::new(),
            };
            let what = format!(
                "{} reputation entries ({} expired, {} of sources not configured dropped){marks}, clearance key {key}",
                n.restored, n.expired, n.unconfigured
            );
            if problems.is_empty() {
                let age = now_secs().saturating_sub(saved.saved_at);
                eprintln!(
                    "pattern-guard-gateway: restored {what} from {} (saved {age} s ago)",
                    path.display()
                );
            } else {
                warn(
                    path,
                    &problems.join("; "),
                    true,
                    &format!("restored {what}"),
                );
            }
        }
    }

    let engine = engine_path(path);
    let none = "the behavioural engine starts with nothing learned";
    match read::<Snapshot>(&engine) {
        Read::Missing => {}
        Read::Bad(why, keep) => warn(&engine, &why, keep, none),
        Read::Ok(snap) => {
            let actors = snap.actors();
            match state.learned.guard.restore(snap) {
                Ok(()) => eprintln!(
                    "pattern-guard-gateway: restored the behaviour of {actors} actors from {}",
                    engine.display()
                ),
                Err(e) => warn(&engine, &e.to_string(), true, none),
            }
        }
    }

    let file = inventory_path(path);
    let none = "the API inventory starts empty";
    match read::<inventory::Persisted>(&file) {
        Read::Missing => {}
        Read::Bad(why, keep) => warn(&file, &why, keep, none),
        Read::Ok(saved) if saved.format != inventory::FORMAT => {
            let why = format!(
                "inventory format {}, this build reads {}",
                saved.format,
                inventory::FORMAT
            );
            warn(&file, &why, true, none);
        }
        Read::Ok(saved) => {
            let (routes, params) = state.learned.inventory.restore(saved);
            let n = state.learned.inventory.len() as u64;
            state
                .runtime
                .metrics
                .api_routes
                .store(n, std::sync::atomic::Ordering::Relaxed);
            eprintln!(
                "pattern-guard-gateway: restored {routes} API routes ({params} parameters) from {}",
                file.display()
            );
        }
    }
    if c.bola.active() {
        let file = bola_path(path);
        let none = "BOLA detection starts with no owned objects learned";
        let limits = c.bola.limits;
        let max = crate::policy::bola::persist::max_file_bytes(limits);
        match File::open(&file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => warn(&file, &format!("cannot read it ({e})"), false, none),
            Ok(f) => match f.metadata().map(|m| m.len()) {
                Ok(len) if len > max => warn(
                    &file,
                    &format!("{len} bytes, more than the {max} that [bola]'s limits can need"),
                    true,
                    none,
                ),
                Err(e) => warn(&file, &format!("cannot read it ({e})"), false, none),
                Ok(_) => {
                    // (`take`: a file that grows while it is read still ends at `max`)
                    let r = BufReader::with_capacity(1 << 20, io::Read::take(f, max));
                    let ids = c.bola.endpoint_ids();
                    match state.learned.bola.import(r, limits, &ids, now_secs()) {
                        Ok(r) => eprintln!(
                            "pattern-guard-gateway: restored the owned objects of {} users and {} BOLA baselines from {} ({} dropped)",
                            r.users,
                            r.baselines,
                            file.display(),
                            r.dropped
                        ),
                        Err(e) => warn(&file, &e, true, none),
                    }
                }
            },
        }
    }
}
