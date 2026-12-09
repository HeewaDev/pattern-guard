//! What a request leaves to settle once the application has answered: its budget and its
//! unique value, kept or given back.

use std::net::IpAddr;
use std::time::Instant;

use super::caches::OperationCaches;
use super::{Operations, Seen, lock};

/// State to settle once the application has answered.
pub struct Ticket<'a> {
    pub(super) ops: &'a Operations,
    pub(super) caches: &'a OperationCaches,
    /// Budget tokens reserved at check time: (operation, bucket key).
    pub(super) tokens: Vec<(usize, u64)>,
    /// Unique values held in flight: (operation, value hash).
    pub(super) unique: Vec<(usize, u64)>,
    /// Login attempts: (login, account hash, IP).
    pub(super) logins: Vec<(usize, u64, IpAddr)>,
    pub(super) done: bool,
}

impl Ticket<'_> {
    /// Records the outcome: budget tokens are given back after a 401 / 403 answer (the
    /// requester was not that account), unique values are kept as used after a 2xx
    /// answer (else released), login failures and successes update the counters.
    pub fn complete(mut self, status: u16) {
        self.done = true;
        if matches!(status, 401 | 403) {
            self.refund();
        }
        let now = Instant::now();
        let ok = (200..300).contains(&status);
        if !self.unique.is_empty() {
            let mut seen = lock(&self.caches.unique);
            for &(i, key) in &self.unique {
                let op = &self.ops.ops[i];
                if ok {
                    seen.put((op.id, key), Seen::Used(now + op.unique_ttl));
                } else {
                    seen.pop(&(op.id, key));
                }
            }
        }
        for &(i, acct, ip) in &self.logins {
            self.ops.logins[i].settle(&self.caches.logins, acct, ip, status, now);
        }
    }

    /// Gives the reserved budget tokens back (at most up to each bucket's capacity).
    fn refund(&mut self) {
        if self.tokens.is_empty() {
            return;
        }
        let mut buckets = lock(&self.caches.buckets);
        for (i, key) in self.tokens.drain(..) {
            let op = &self.ops.ops[i];
            if let (Some((capacity, _)), Some(b)) = (op.limit, buckets.peek_mut(&(op.id, key))) {
                b.tokens = (b.tokens + 1.0).min(capacity);
            }
        }
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // not forwarded (blocked, challenged, error): the request spent nothing, and
        // its in-flight values are released
        self.refund();
        if !self.unique.is_empty() {
            let mut seen = lock(&self.caches.unique);
            for &(i, key) in &self.unique {
                let k = (self.ops.ops[i].id, key);
                if matches!(seen.peek(&k), Some(Seen::InFlight)) {
                    seen.pop(&k);
                }
            }
        }
    }
}
