//! Shared threat intelligence: IPs and ranges flagged by CrowdSec, Suricata, Wazuh, the
//! gateway's own bans, or config.
//!
//! **Bounded.** Every source (`crowdsec:CAPI`, `suricata`, `gateway:ban`, …) has a cap.
//! When a source goes over it, its entry closest to expiry is dropped (entries that never
//! expire go last): that entry would have lapsed soonest anyway. A source can only evict
//! its own entries, so a flood of gateway bans never pushes out CrowdSec decisions.
//!
//! **IPv6 aggregation.** `add_aggregated` (used for gateway bans) replaces a source's
//! single-address entries with one `/64` entry once `AGGREGATE_V6` of them fall in the
//! same `/64`. A host that rotates through its `/64` then costs one entry, and the ban
//! covers the addresses it hasn't used yet.
//!
//! Each source keeps an expiry-ordered index, so eviction and `sweep()` touch only the
//! entries they remove, and `len()` is a counter.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, RwLock, RwLockWriteGuard};
use std::time::Instant;

use inner::Inner;

mod inner;
mod push;
mod read;
#[cfg(test)]
mod tests;
mod update;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntelAction {
    Challenge,
    Ban,
}

#[derive(Debug, Clone)]
pub struct IntelEntry {
    pub action: IntelAction,
    /// e.g. `crowdsec:CAPI`, `crowdsec:cscli`, `suricata`, `wazuh`.
    pub source: String,
    /// Why (scenario / signature / rule description).
    pub reason: String,
    pub expires: Option<Instant>,
}

/// Single-address entries of one source in one IPv6 `/64` after which `add_aggregated`
/// merges them into a `/64` entry. High enough that a few hosts behind one LAN prefix
/// don't ban their neighbours, low enough that address rotation stops paying.
pub const AGGREGATE_V6: usize = 16;

/// Default cap per source (see `limits.max_intel_entries_per_source`).
pub const DEFAULT_MAX_PER_SOURCE: usize = 500_000;

/// Most expired entries removed per write-lock acquisition in `sweep()`.
const SWEEP_BATCH: usize = 4096;

/// A ban of the gateway's own, waiting to be pushed to CrowdSec (`[crowdsec] push`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedBan {
    pub ip: std::net::IpAddr,
    pub secs: u64,
    pub reason: String,
    /// When the ban began (a late push states the start and what is left of it).
    pub at: std::time::SystemTime,
}

/// Bans waiting for the push (at most `MAX_PUSH_QUEUE`; the oldest are dropped).
const MAX_PUSH_QUEUE: usize = 10_000;

pub struct IntelStore {
    /// `[crowdsec] push`: the gateway's bans to push, when a push task runs.
    push_queue: std::sync::Mutex<std::collections::VecDeque<PushedBan>>,
    push_enabled: std::sync::atomic::AtomicBool,
    inner: RwLock<Inner>,
    /// Entries in the store (kept equal to `Inner::len`), read without the lock.
    len: AtomicUsize,
    evicted: Arc<AtomicU64>,
    max_per_source: usize,
    caps: HashMap<String, usize>,
}

impl Default for IntelStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PER_SOURCE)
    }
}

impl IntelStore {
    /// A store that keeps at most `max_per_source` entries for every source.
    pub fn new(max_per_source: usize) -> Self {
        Self {
            push_queue: std::sync::Mutex::default(),
            push_enabled: std::sync::atomic::AtomicBool::new(false),
            inner: RwLock::default(),
            len: AtomicUsize::new(0),
            evicted: Arc::default(),
            max_per_source: max_per_source.max(1),
            caps: HashMap::new(),
        }
    }

    /// A different cap for one source (e.g. the gateway's own bans).
    pub fn with_source_cap(mut self, source: &str, cap: usize) -> Self {
        self.caps.insert(source.to_string(), cap.max(1));
        self
    }

    /// Counts evicted entries in `counter` (a metric).
    pub fn with_eviction_counter(mut self, counter: Arc<AtomicU64>) -> Self {
        self.evicted = counter;
        self
    }

    fn cap(&self, source: &str) -> usize {
        self.caps
            .get(source)
            .copied()
            .unwrap_or(self.max_per_source)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends a write: enforces the cap of `source` and publishes the length.
    fn settle(&self, g: &mut Inner, source: Option<&str>) {
        if let Some(source) = source {
            let n = g.evict(source, self.cap(source));
            if n > 0 {
                self.evicted.fetch_add(n, Relaxed);
            }
        }
        self.len.store(g.len, Relaxed);
    }
}
