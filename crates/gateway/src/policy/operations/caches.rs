//! Budgets, unique values and login counters, kept across reloads.

use std::sync::Mutex;

use lru::LruCache;

use super::{Bucket, Operations, Seen, cache};
use crate::policy::logins::LoginCaches;

/// Budgets, unique values and login counters (learned; kept across reloads).
pub struct OperationCaches {
    /// (operation id, account hash) → budget.
    pub(super) buckets: Mutex<LruCache<(u64, u64), Bucket>>,
    /// (operation id, value hash) → in flight or used.
    pub(super) unique: Mutex<LruCache<(u64, u64), Seen>>,
    pub(super) logins: LoginCaches,
}

impl OperationCaches {
    /// Drops the budgets, unique values and login counters of the operations and logins
    /// in `old` that `new` no longer defines (by name). Returns how many entries.
    pub fn forget_removed(&self, old: &Operations, new: &Operations) -> usize {
        let ops = |o: &Operations| o.ops.iter().map(|op| op.id).collect::<Vec<_>>();
        let logins = |o: &Operations| o.logins.iter().map(|l| l.id).collect::<Vec<_>>();
        let gone = crate::policy::removed_ids(&ops(old), &ops(new));
        crate::policy::forget(&self.buckets, &gone, |(id, _)| *id)
            + crate::policy::forget(&self.unique, &gone, |(id, _)| *id)
            + self
                .logins
                .forget(&crate::policy::removed_ids(&logins(old), &logins(new)))
    }
}

impl Default for OperationCaches {
    fn default() -> Self {
        Self {
            buckets: cache(),
            unique: cache(),
            logins: LoginCaches::default(),
        }
    }
}
