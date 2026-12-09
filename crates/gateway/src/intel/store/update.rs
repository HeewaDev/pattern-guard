//! Adding, removing and expiring entries.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

use super::inner::{Deadline, Key, key_of, later, net64_addr, prefix64};
use super::{AGGREGATE_V6, IntelAction, IntelEntry, IntelStore, SWEEP_BATCH};
use crate::ipnet::{Cidr, normalize};

impl IntelStore {
    pub fn add(&self, cidr: Cidr, entry: IntelEntry) {
        let source = entry.source.clone();
        let mut g = self.write();
        g.insert(key_of(cidr), entry);
        self.settle(&mut g, Some(&source));
    }

    /// Adds an entry for one address. For IPv6, an address inside a `/64` the same source
    /// already covers extends that entry instead, and once `AGGREGATE_V6` addresses of the
    /// same `/64` are listed by the source, they are replaced by one `/64` entry (the
    /// strongest action, the latest expiry).
    pub fn add_aggregated(&self, ip: IpAddr, entry: IntelEntry) {
        let ip = normalize(ip);
        let source = entry.source.clone();
        let mut g = self.write();
        let IpAddr::V6(v6) = ip else {
            g.insert(Key::Ip(ip), entry);
            self.settle(&mut g, Some(&source));
            return;
        };
        let p = prefix64(v6);
        let covering = g
            .nets64
            .get(&p)
            .and_then(|l| l.iter().find(|s| s.entry.source == source))
            .map(|s| s.entry.clone());
        if let Some(mut net) = covering {
            net.expires = later(net.expires, entry.expires);
            net.action = net.action.max(entry.action);
            g.insert(Key::Net64(p), net);
            self.settle(&mut g, Some(&source));
            return;
        }
        let (action, reason, expires) = (entry.action, entry.reason.clone(), entry.expires);
        g.insert(Key::Ip(ip), entry);
        let lo = IpAddr::V6(net64_addr(p));
        let hi = IpAddr::V6(Ipv6Addr::from(
            u128::from(net64_addr(p)) | u128::from(u64::MAX),
        ));
        let singles: Vec<(IpAddr, IntelAction, Option<Instant>)> = g
            .ips
            .range(lo..=hi)
            .filter_map(|(a, l)| {
                l.iter()
                    .find(|s| s.entry.source == source)
                    .map(|s| (*a, s.entry.action, s.entry.expires))
            })
            .collect();
        if singles.len() >= AGGREGATE_V6 {
            let mut net = IntelEntry {
                action,
                source: source.clone(),
                reason: format!(
                    "{} addresses of {}/64 listed (last: {reason})",
                    singles.len(),
                    net64_addr(p)
                ),
                expires,
            };
            for (a, act, exp) in singles {
                net.action = net.action.max(act);
                net.expires = later(net.expires, exp);
                g.remove(Key::Ip(a), &source);
            }
            g.insert(Key::Net64(p), net);
        }
        self.settle(&mut g, Some(&source));
    }

    /// Removes entries for `cidr` whose source starts with `source_prefix`.
    pub fn remove(&self, cidr: Cidr, source_prefix: &str) {
        let key = key_of(cidr);
        let mut g = self.write();
        let sources: Vec<String> = g
            .entries_at(key)
            .filter(|s| s.entry.source.starts_with(source_prefix))
            .map(|s| s.entry.source.clone())
            .collect();
        for s in sources {
            g.remove(key, &s);
        }
        self.settle(&mut g, None);
    }

    pub fn clear_source(&self, source_prefix: &str) {
        let mut g = self.write();
        for source in g.matching(source_prefix) {
            let keys: Vec<Key> = g
                .sources
                .get(&source)
                .map(|ix| ix.values().copied().collect())
                .unwrap_or_default();
            for k in keys {
                g.remove(k, &source);
            }
        }
        self.settle(&mut g, None);
    }

    /// Drops expired entries (call periodically). Works in batches of `SWEEP_BATCH`,
    /// releasing the write lock in between, and only visits expired entries.
    pub fn sweep(&self) {
        self.sweep_at(Instant::now());
    }

    pub(super) fn sweep_at(&self, now: Instant) {
        loop {
            let mut g = self.write();
            let expired: Vec<(String, Key)> = g
                .sources
                .iter()
                .flat_map(|(source, ix)| {
                    ix.iter()
                        .take_while(|((d, _), _)| matches!(d, Deadline::At(t) if *t <= now))
                        .map(move |(_, k)| (source.clone(), *k))
                })
                .take(SWEEP_BATCH)
                .collect();
            if expired.is_empty() {
                break;
            }
            for (source, k) in expired {
                g.remove(k, &source);
            }
            self.settle(&mut g, None);
        }
    }
}
