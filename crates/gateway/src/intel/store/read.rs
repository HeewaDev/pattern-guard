//! Looking up an address, counting, listing and exporting entries.

use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use super::inner::{Deadline, key_string, prefix64};
use super::{IntelEntry, IntelStore, SWEEP_BATCH};
use crate::ipnet::normalize;

impl IntelStore {
    /// Strongest non-expired entry for `ip`.
    pub fn lookup(&self, ip: IpAddr) -> Option<IntelEntry> {
        let ip = normalize(ip);
        let now = Instant::now();
        let live = |e: &&IntelEntry| e.expires.is_none_or(|x| x > now);
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let from_ip = g.ips.get(&ip).into_iter().flatten();
        let from_net = match ip {
            IpAddr::V6(v6) => g.nets64.get(&prefix64(v6)),
            IpAddr::V4(_) => None,
        }
        .into_iter()
        .flatten();
        let from_ranges = g
            .ranges
            .iter()
            .filter(|(c, _)| c.contains(ip))
            .map(|(_, s)| s);
        from_ip
            .chain(from_net)
            .chain(from_ranges)
            .map(|s| &s.entry)
            .filter(live)
            .max_by_key(|e| e.action)
            .cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Entries in the store (including expired ones not swept yet). Lock-free.
    pub fn len(&self) -> usize {
        self.len.load(Relaxed)
    }

    /// Entries dropped because their source was at its cap.
    pub fn evicted(&self) -> u64 {
        self.evicted.load(Relaxed)
    }

    /// Live entries whose source starts with `source_prefix`, as (ip or cidr, entry),
    /// soonest-expiring first within each source.
    pub fn list(&self, source_prefix: &str) -> Vec<(String, IntelEntry)> {
        let now = Instant::now();
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (source, ix) in g
            .sources
            .iter()
            .filter(|(s, _)| s.starts_with(source_prefix))
        {
            for (&(deadline, _), &key) in ix {
                if matches!(deadline, Deadline::At(t) if t <= now) {
                    continue;
                }
                if let Some(s) = g.entries_at(key).find(|s| s.entry.source == *source) {
                    out.push((key_string(key), s.entry.clone()));
                }
            }
        }
        out
    }

    /// Every live entry of every source, as (ip or cidr, entry), for persistence. Read
    /// `SWEEP_BATCH` entries per hold of the read lock, so a large store never keeps a
    /// writer (and, behind it, the request path) waiting for the whole copy. Entries
    /// added or removed meanwhile may or may not be included.
    pub fn export(&self) -> Vec<(String, IntelEntry)> {
        use std::ops::Bound::{Excluded, Unbounded};
        let now = Instant::now();
        let read = || self.inner.read().unwrap_or_else(|e| e.into_inner());
        let sources: Vec<String> = read().sources.keys().cloned().collect();
        let mut out = Vec::with_capacity(self.len());
        for source in sources {
            let mut after: Option<(Deadline, u64)> = None;
            loop {
                let g = read();
                let Some(ix) = g.sources.get(&source) else {
                    break;
                };
                let batch = match after {
                    None => ix.range(..),
                    Some(a) => ix.range((Excluded(a), Unbounded)),
                };
                let mut seen = 0;
                for (&index_key @ (deadline, _), &key) in batch.take(SWEEP_BATCH) {
                    seen += 1;
                    after = Some(index_key);
                    if matches!(deadline, Deadline::At(t) if t <= now) {
                        continue;
                    }
                    if let Some(s) = g.entries_at(key).find(|s| s.entry.source == source) {
                        out.push((key_string(key), s.entry.clone()));
                    }
                }
                if seen < SWEEP_BATCH {
                    break;
                }
            }
        }
        out
    }
}
