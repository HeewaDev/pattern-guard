//! The store's table behind the lock: entries by address or range, and each source's
//! expiry-ordered index.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

use super::IntelEntry;
use crate::ipnet::{Cidr, normalize};

/// Expiry order: `At` sorts before `Never`, earlier instants first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Deadline {
    At(Instant),
    Never,
}

impl Deadline {
    fn of(e: &IntelEntry) -> Self {
        e.expires.map_or(Deadline::Never, Deadline::At)
    }
}

/// Where an entry lives.
#[derive(Debug, Clone, Copy)]
pub(super) enum Key {
    Ip(IpAddr),
    /// The upper 64 bits of an IPv6 `/64`.
    Net64(u64),
    Range(Cidr),
}

pub(super) struct Stored {
    pub(super) entry: IntelEntry,
    /// Insertion sequence: makes the index key unique.
    seq: u64,
}

#[derive(Default)]
pub(super) struct Inner {
    /// Single addresses. Ordered, so the addresses of one `/64` can be enumerated.
    pub(super) ips: BTreeMap<IpAddr, Vec<Stored>>,
    pub(super) nets64: HashMap<u64, Vec<Stored>>,
    /// Other ranges (scanned linearly on lookup).
    pub(super) ranges: Vec<(Cidr, Stored)>,
    /// Per source: (deadline, seq) → key, soonest-expiring first.
    pub(super) sources: HashMap<String, BTreeMap<(Deadline, u64), Key>>,
    seq: u64,
    pub(super) len: usize,
}

pub(super) fn prefix64(a: Ipv6Addr) -> u64 {
    (u128::from(a) >> 64) as u64
}

pub(super) fn net64_addr(p: u64) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(p) << 64)
}

pub(super) fn key_of(cidr: Cidr) -> Key {
    if cidr.is_single() {
        return Key::Ip(normalize(cidr.addr()));
    }
    if let IpAddr::V6(a) = cidr.addr() {
        if Cidr::parse(&format!("{a}/64")) == Some(cidr) {
            return Key::Net64(prefix64(a));
        }
    }
    Key::Range(cidr)
}

pub(super) fn key_string(key: Key) -> String {
    match key {
        Key::Ip(ip) => ip.to_string(),
        Key::Net64(p) => format!("{}/64", net64_addr(p)),
        Key::Range(c) => c.to_string(),
    }
}

/// The later of two expiries; `None` (never) wins.
pub(super) fn later(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    Some(a?.max(b?))
}

fn take(list: &mut Vec<Stored>, source: &str) -> Option<Stored> {
    let i = list.iter().position(|s| s.entry.source == source)?;
    Some(list.swap_remove(i))
}

impl Inner {
    pub(super) fn entries_at(&self, key: Key) -> Box<dyn Iterator<Item = &Stored> + '_> {
        match key {
            Key::Ip(ip) => Box::new(self.ips.get(&ip).into_iter().flatten()),
            Key::Net64(p) => Box::new(self.nets64.get(&p).into_iter().flatten()),
            Key::Range(c) => Box::new(
                self.ranges
                    .iter()
                    .filter(move |(rc, _)| *rc == c)
                    .map(|(_, s)| s),
            ),
        }
    }

    /// Adds `entry` at `key`, replacing the same source's entry there.
    pub(super) fn insert(&mut self, key: Key, entry: IntelEntry) {
        self.remove(key, &entry.source);
        self.seq += 1;
        let seq = self.seq;
        let index_key = (Deadline::of(&entry), seq);
        match self.sources.get_mut(&entry.source) {
            Some(ix) => {
                ix.insert(index_key, key);
            }
            None => {
                self.sources
                    .insert(entry.source.clone(), BTreeMap::from([(index_key, key)]));
            }
        }
        let stored = Stored { entry, seq };
        // Most addresses are listed by one source: don't let `push` reserve room for four.
        let one = || Vec::with_capacity(1);
        match key {
            Key::Ip(ip) => self.ips.entry(ip).or_insert_with(one).push(stored),
            Key::Net64(p) => self.nets64.entry(p).or_insert_with(one).push(stored),
            Key::Range(c) => self.ranges.push((c, stored)),
        }
        self.len += 1;
    }

    /// Removes `source`'s entry at `key`.
    pub(super) fn remove(&mut self, key: Key, source: &str) -> Option<IntelEntry> {
        let stored = match key {
            Key::Ip(ip) => {
                let list = self.ips.get_mut(&ip)?;
                let s = take(list, source)?;
                if list.is_empty() {
                    self.ips.remove(&ip);
                }
                s
            }
            Key::Net64(p) => {
                let list = self.nets64.get_mut(&p)?;
                let s = take(list, source)?;
                if list.is_empty() {
                    self.nets64.remove(&p);
                }
                s
            }
            Key::Range(c) => {
                let i = self
                    .ranges
                    .iter()
                    .position(|(rc, s)| *rc == c && s.entry.source == source)?;
                self.ranges.swap_remove(i).1
            }
        };
        if let Some(ix) = self.sources.get_mut(source) {
            ix.remove(&(Deadline::of(&stored.entry), stored.seq));
            if ix.is_empty() {
                self.sources.remove(source);
            }
        }
        self.len -= 1;
        Some(stored.entry)
    }

    /// Drops `source`'s soonest-expiring entries until it has at most `cap`.
    pub(super) fn evict(&mut self, source: &str, cap: usize) -> u64 {
        let mut n = 0;
        while let Some(ix) = self.sources.get(source) {
            if ix.len() <= cap {
                break;
            }
            let Some((_, &key)) = ix.first_key_value() else {
                break;
            };
            self.remove(key, source);
            n += 1;
        }
        n
    }

    /// Sources whose name starts with `prefix`.
    pub(super) fn matching(&self, prefix: &str) -> Vec<String> {
        self.sources
            .keys()
            .filter(|s| s.starts_with(prefix))
            .cloned()
            .collect()
    }
}
