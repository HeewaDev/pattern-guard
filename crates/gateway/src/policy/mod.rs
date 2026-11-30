//! Gatekeeper policy evaluated before inspection: custom rules, rate limits, business
//! operations and logins, bans, honeypot traps and protocol enforcement; and, next to the
//! WAF, near-duplicates of blocked payloads.
//!
//! Policies that learn from traffic come in two halves: the **definitions**, compiled
//! from the config and rebuilt on a reload (`Limits`, `Operations`, `Bans`), and the
//! **learned state**, which is kept (`Buckets`, `OperationCaches`, `Offenders`). The
//! learned half is keyed by `definition_ids`, so it follows a definition by name.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Mutex, PoisonError};

use lru::LruCache;

pub mod api_schema;
pub mod bans;
pub mod bola;
pub mod browser;
pub mod clients;
pub mod deception;
mod fields;
mod logins;
pub mod near_duplicate;
pub mod operations;
pub mod path;
pub mod protocol;
pub mod rate_limit;
pub mod rules;
pub mod sessions;
pub mod verified_bots;
pub mod waf_exclusions;

/// SHA-256 of a scope and a value, 64 bits kept: how user names, accounts and object
/// ids are stored and logged.
pub(crate) use fields::hash;

/// Stable identities for definitions in config order: the `n`-th definition called
/// `name` gets a hash of `(name, n)`. Learned state is keyed by it rather than by the
/// position in the list, so a definition keeps its state when others are added or
/// removed around it, and two definitions sharing a name still keep separate state.
pub(crate) fn definition_ids<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<u64> {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    names
        .into_iter()
        .map(|name| {
            let nth = seen.entry(name).or_default();
            // `DefaultHasher::new()` hashes alike within a process; names come from
            // the operator's config, not from clients.
            let mut h = DefaultHasher::new();
            (name, *nth).hash(&mut h);
            *nth += 1;
            h.finish()
        })
        .collect()
}

/// The ids in `old` that `new` no longer has.
pub(crate) fn removed_ids(old: &[u64], new: &[u64]) -> HashSet<u64> {
    let new: HashSet<&u64> = new.iter().collect();
    old.iter().filter(|id| !new.contains(id)).copied().collect()
}

/// Drops the entries of `cache` whose definition id (`id_of(key)`) is in `gone`, and
/// returns how many. It scans the whole cache under its lock, so it only runs when a
/// definition was removed.
pub(crate) fn forget<K: Hash + Eq + Clone, V>(
    cache: &Mutex<LruCache<K, V>>,
    gone: &HashSet<u64>,
    id_of: impl Fn(&K) -> u64,
) -> usize {
    if gone.is_empty() {
        return 0;
    }
    let mut c = cache.lock().unwrap_or_else(PoisonError::into_inner);
    let keys: Vec<K> = c
        .iter()
        .map(|(k, _)| k)
        .filter(|k| gone.contains(&id_of(k)))
        .cloned()
        .collect();
    for k in &keys {
        c.pop(k);
    }
    keys.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definition_ids_follow_names_and_keep_duplicates_apart() {
        let a = definition_ids(["login", "api", "login"]);
        let b = definition_ids(["api", "login", "new", "login"]);
        assert_eq!(a.len(), 3);
        assert_ne!(a[0], a[2], "duplicates keep separate state");
        assert_eq!(
            (a[0], a[1], a[2]),
            (b[1], b[0], b[3]),
            "found again by name"
        );
        assert!(!a.contains(&b[2]));
    }
}
