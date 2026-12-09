//! Business-operation protection: what rate limits per IP can't see.
//!
//! * **Operations** (`[[operations]]`): a route that moves money or data (checkout,
//!   transfer, payment callback) gets a budget **per account** (header, cookie, query,
//!   form or JSON field), an optional list of **allowed sources**, and **replay
//!   protection**: a unique value such as a transaction id is accepted once. It is held
//!   while its request is in flight (so concurrent duplicates, the race-condition
//!   double spend, are refused) and kept as used only if the application answered 2xx
//!   (so a provider retrying after a failure still gets through).
//! * **Logins** (`[[logins]]`, `logins.rs`): failed logins are counted **per account
//!   across all IPs** (distributed brute force) and **per IP across accounts**
//!   (credential stuffing).
//!
//! [`Operations`] are the definitions of both (compiled); [`OperationCaches`] hold the
//! budgets, unique values and login counters (learned). Cache entries are keyed by
//! their definition's identity (see `policy::definition_ids`), so they follow a
//! definition by name.
//!
//! Identifiers are hashed (SHA-256, 64 bits kept); tokens and user names are never
//! stored or logged. How they are read from a request is in `fields.rs`.

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

use super::fields::{Field, Route};
use super::logins::Login;
use crate::config::{LoginConfig, OperationAction, OperationConfig};
use crate::ipnet::Cidr;

mod caches;
mod check;
mod credentials;
#[cfg(test)]
pub(super) mod testing;
#[cfg(test)]
mod tests;
mod ticket;

pub use caches::OperationCaches;
pub use ticket::Ticket;

const MAX_ENTRIES: usize = 200_000;

struct Op {
    /// Which cache entries are this operation's (stable across reloads).
    id: u64,
    name: String,
    route: Route,
    account: Option<Field>,
    require_account: bool,
    limit: Option<(f64, f64)>, // capacity, refill per second
    allowed: Vec<Cidr>,
    unique: Option<Field>,
    unique_ttl: Duration,
    action: OperationAction,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

#[derive(Clone, Copy)]
enum Seen {
    InFlight,
    Used(Instant),
}

/// An account as one operation or login identifies it: its definition and the hash of
/// the identifier ([`Operations::credential_accounts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountKey {
    pub definition: u64,
    pub hash: u64,
}

impl AccountKey {
    /// The short hash the decision log shows (`account=<8 hex digits>`).
    pub fn short(&self) -> String {
        format!("{:08x}", self.hash >> 32)
    }
}

/// A failed check.
#[derive(Debug, Clone, PartialEq)]
pub struct OpHit {
    /// Operation or login name.
    pub name: String,
    /// `source_not_allowed`, `account_missing`, `account_limit`, `replay`,
    /// `account_locked` or `credential_stuffing`.
    pub kind: &'static str,
    pub action: OperationAction,
    /// Status to answer with when enforced.
    pub status: u16,
    pub retry_after: Option<u64>,
    /// Short hash of the account, for the log.
    pub account: Option<String>,
}

pub(super) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn cache<K: std::hash::Hash + Eq, V>() -> Mutex<LruCache<K, V>> {
    Mutex::new(LruCache::new(
        NonZeroUsize::new(MAX_ENTRIES).expect("non-zero"),
    ))
}

/// The configured `[[operations]]` and `[[logins]]` (compiled; rebuilt on reload).
pub struct Operations {
    ops: Vec<Op>,
    logins: Vec<Login>,
}

impl Operations {
    pub fn compile(ops: &[OperationConfig], logins: &[LoginConfig]) -> Result<Self, String> {
        let ids = super::definition_ids(ops.iter().map(|c| c.name.as_str()));
        let mut out = Vec::with_capacity(ops.len());
        for (c, id) in ops.iter().zip(ids) {
            let what = format!("operation {:?}", c.name);
            let bad = |m: String| format!("{what}: {m}");
            let limit = match &c.limit {
                Some(l) if l.requests == 0 || l.per_secs.is_nan() || l.per_secs <= 0.0 => {
                    return Err(bad("limit needs requests ≥ 1 and per_secs > 0".into()));
                }
                Some(l) => Some((l.requests as f64, l.requests as f64 / l.per_secs)),
                None => None,
            };
            let mut allowed = Vec::new();
            for s in &c.allowed_ips {
                allowed.push(
                    Cidr::parse(s).ok_or_else(|| bad(format!("bad allowed_ips entry {s:?}")))?,
                );
            }
            let account = c
                .account
                .as_deref()
                .map(Field::parse)
                .transpose()
                .map_err(bad)?;
            if c.require_account && account.is_none() {
                return Err(bad("require_account needs account".into()));
            }
            out.push(Op {
                id,
                route: Route::new(&what, &c.path, &c.path_regex, &c.methods)?,
                name: c.name.clone(),
                account,
                require_account: c.require_account,
                limit,
                allowed,
                unique: c
                    .unique
                    .as_deref()
                    .map(Field::parse)
                    .transpose()
                    .map_err(bad)?,
                unique_ttl: Duration::from_secs(c.unique_ttl_secs.max(1)),
                action: c.action,
            });
        }
        let ids = super::definition_ids(logins.iter().map(|c| c.name.as_str()));
        let mut lg = Vec::with_capacity(logins.len());
        for (c, id) in logins.iter().zip(ids) {
            lg.push(Login::compile(c, id)?);
        }
        Ok(Self {
            ops: out,
            logins: lg,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty() && self.logins.is_empty()
    }
}
