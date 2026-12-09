//! The marks a touch leaves on a subnet, a fingerprint and an account (learned state,
//! saved by `[persistence]`).

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use lru::LruCache;
use serde::{Deserialize, Serialize};

use crate::ipnet::{Cidr, normalize};
use crate::policy::operations::AccountKey;

/// Entries per mark table (subnets, fingerprints, accounts).
const MAX_MARKS: usize = 100_000;

/// A /24 (IPv4) or /64 (IPv6): the network innocent neighbours of a client share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Subnet {
    V4(u32),
    V6(u64),
}

impl Subnet {
    pub(super) fn of(ip: IpAddr) -> Self {
        match normalize(ip) {
            IpAddr::V4(v) => Subnet::V4(u32::from(v) >> 8),
            IpAddr::V6(v) => Subnet::V6((u128::from(v) >> 64) as u64),
        }
    }
}

impl Subnet {
    /// The network as [`fmt::Display`] writes it (`203.0.113.0/24`, `2001:db8::/64`).
    fn parse(s: &str) -> Option<Self> {
        let (addr, bits) = s.split_once('/')?;
        let subnet = match (addr.parse::<IpAddr>().ok()?, bits) {
            (a @ IpAddr::V4(_), "24") | (a @ IpAddr::V6(_), "64") => Subnet::of(a),
            _ => return None,
        };
        (subnet.to_string() == s).then_some(subnet)
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Subnet::V4(n) => write!(f, "{}/24", std::net::Ipv4Addr::from(n << 8)),
            Subnet::V6(n) => write!(f, "{}/64", std::net::Ipv6Addr::from((n as u128) << 64)),
        }
    }
}

/// Until when each subnet, fingerprint and account is marked by a touch (learned).
pub struct Marks(Mutex<Tables>);

/// A mark: until when, and the client whose touch left it (`POST /bans/unban` of that
/// client lifts it).
#[derive(Clone, Copy)]
pub(super) struct Mark {
    until: Instant,
    by: IpAddr,
}

pub(super) struct Tables {
    pub(super) subnets: LruCache<Subnet, Mark>,
    pub(super) fingerprints: LruCache<u64, Mark>,
    pub(super) accounts: LruCache<AccountKey, Mark>,
}

impl Default for Marks {
    fn default() -> Self {
        Self::with_cap(MAX_MARKS)
    }
}

impl Marks {
    pub(super) fn with_cap(cap: usize) -> Self {
        let cap = NonZeroUsize::new(cap.max(1)).expect("non-zero");
        Self(Mutex::new(Tables {
            subnets: LruCache::new(cap),
            fingerprints: LruCache::new(cap),
            accounts: LruCache::new(cap),
        }))
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Tables> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Entries in the three tables.
    pub fn len(&self) -> usize {
        let t = self.lock();
        t.subnets.len() + t.fingerprints.len() + t.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lifts the marks that touches from `clients` left (an unban: the operator decided
    /// it was a mistake); returns how many. Scans the tables under their lock.
    pub fn forget(&self, clients: &Cidr) -> usize {
        fn drop_from<K: std::hash::Hash + Eq + Clone>(
            t: &mut LruCache<K, Mark>,
            clients: &Cidr,
        ) -> usize {
            let gone: Vec<K> = (t.iter())
                .filter(|(_, m)| clients.contains(m.by))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &gone {
                t.pop(k);
            }
            gone.len()
        }
        let mut t = self.lock();
        drop_from(&mut t.subnets, clients)
            + drop_from(&mut t.fingerprints, clients)
            + drop_from(&mut t.accounts, clients)
    }

    /// Every mark still live at `now`, for `[persistence]`. The tables are copied under
    /// their lock and written out after it.
    pub fn export(&self, now: Instant) -> Vec<SavedMark> {
        fn copy<K: Copy + std::hash::Hash + Eq>(
            t: &LruCache<K, Mark>,
            now: Instant,
        ) -> Vec<(K, Mark)> {
            (t.iter())
                .filter(|(_, m)| m.until > now)
                .map(|(k, m)| (*k, *m))
                .collect()
        }
        let (subnets, fingerprints, accounts) = {
            let t = self.lock();
            (
                copy(&t.subnets, now),
                copy(&t.fingerprints, now),
                copy(&t.accounts, now),
            )
        };
        let saved = |kind, target, m: Mark| SavedMark {
            kind,
            target,
            by: m.by,
            until: m.until,
        };
        let mut out = Vec::with_capacity(subnets.len() + fingerprints.len() + accounts.len());
        out.extend((subnets.into_iter()).map(|(k, m)| saved(MarkKind::Subnet, k.to_string(), m)));
        out.extend(
            (fingerprints.into_iter())
                .map(|(k, m)| saved(MarkKind::Fingerprint, format!("{k:016x}"), m)),
        );
        out.extend(accounts.into_iter().map(|(k, m)| {
            let target = format!("{:016x}:{:016x}", k.definition, k.hash);
            saved(MarkKind::Account, target, m)
        }));
        out
    }

    /// Puts back a mark `[persistence]` saved (the caller has checked the config uses
    /// its kind, and bounded `until`); `false` when its target is malformed.
    pub fn restore(&self, m: SavedMark) -> bool {
        let hash = |s: &str| -> Option<u64> {
            let hex = s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit());
            u64::from_str_radix(s, 16).ok().filter(|_| hex)
        };
        let mut t = self.lock();
        match m.kind {
            MarkKind::Subnet => match Subnet::parse(&m.target) {
                Some(k) => mark(&mut t.subnets, k, m.until, m.by),
                None => return false,
            },
            MarkKind::Fingerprint => match hash(&m.target) {
                Some(k) => mark(&mut t.fingerprints, k, m.until, m.by),
                None => return false,
            },
            MarkKind::Account => {
                let parts = m.target.split_once(':');
                match parts.and_then(|(d, h)| Some((hash(d)?, hash(h)?))) {
                    Some((definition, hash)) => {
                        let k = AccountKey { definition, hash };
                        mark(&mut t.accounts, k, m.until, m.by)
                    }
                    None => return false,
                }
            }
        }
        true
    }
}

/// What a mark is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    /// A /24 or /64, challenged.
    Subnet,
    /// A fingerprint, challenged.
    Fingerprint,
    /// An account, banned.
    Account,
}

/// A mark as `[persistence]` saves it.
#[derive(Debug, Clone, PartialEq)]
pub struct SavedMark {
    pub kind: MarkKind,
    /// The subnet (`203.0.113.0/24`), or only hashes, as the tables hold them: a
    /// fingerprint's (16 hex digits), an account's definition and identifier
    /// (`<16 hex>:<16 hex>`). Never a raw fingerprint, token or user name.
    pub target: String,
    /// The client whose touch left it.
    pub by: IpAddr,
    pub until: Instant,
}

/// Whether `k` is marked at `now`; an expired mark is dropped.
pub(super) fn live<K: std::hash::Hash + Eq>(
    t: &mut LruCache<K, Mark>,
    k: &K,
    now: Instant,
) -> bool {
    match t.get(k) {
        Some(m) if m.until > now => true,
        Some(_) => {
            t.pop(k);
            false
        }
        None => false,
    }
}

/// Marks `k` until `until` (or longer if it already is), as left by `by`.
pub(super) fn mark<K: std::hash::Hash + Eq>(
    t: &mut LruCache<K, Mark>,
    k: K,
    until: Instant,
    by: IpAddr,
) {
    let e = t.get_or_insert_mut(k, || Mark { until, by });
    if until >= e.until {
        *e = Mark { until, by };
    }
}

/// An earlier touch from this request's account (block), subnet or fingerprint
/// (challenge). Raised as layer `reputation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkHit {
    pub block: bool,
    pub reason: String,
}
