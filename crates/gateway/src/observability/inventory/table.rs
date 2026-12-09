//! The table behind the lock: confirmed and probation routes, parameters, operations,
//! the collapser, and the alert-line budget.

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use lru::LruCache;

use super::alert::OpUse;
use super::route::Route;
use super::{
    ALERT_LINES_PER_MIN, Inventory, MAX_MATCHES, MAX_OPS, MAX_PENDING_LABELS, MAX_PROBATION,
    MAX_ROUTES, route_key,
};
use crate::observability::apispec::Operation;
use crate::observability::template::Collapse;
use crate::util::now_secs;

pub(super) struct Table {
    /// Confirmed routes, least recently seen first out.
    pub(super) routes: LruCache<String, Route>,
    /// Routes on probation, least recently seen first out.
    pub(super) probation: LruCache<String, Route>,
    /// Parameters of the confirmed routes.
    pub(super) params: usize,
    pub(super) ops: HashMap<String, OpUse>,
    pub(super) collapse: Collapse,
    /// Spec matches of raw paths (see `MAX_MATCHES`).
    pub(super) matches: LruCache<(u64, String), Option<usize>>,
    /// Labels of routes not recorded yet: (classes, responses classified).
    pub(super) pending: LruCache<String, (u8, u64)>,
    pub(super) observing_since: u64,
    alert_tokens: f64,
    alert_refilled: u64,
}

impl Table {
    /// Takes one alert line from the budget.
    pub(super) fn alert_line(&mut self, now: u64) -> bool {
        let refill = now.saturating_sub(self.alert_refilled) as f64 * ALERT_LINES_PER_MIN / 60.0;
        self.alert_tokens = (self.alert_tokens + refill).min(ALERT_LINES_PER_MIN);
        self.alert_refilled = now;
        if self.alert_tokens >= 1.0 {
            self.alert_tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Marks a spec operation as used at `now`.
    pub(super) fn use_op(&mut self, op: &Operation, now: u64) {
        let key = op.key();
        if self.ops.len() < MAX_OPS || self.ops.contains_key(&key) {
            let u = self.ops.entry(key).or_insert_with(|| OpUse {
                since: now,
                ..Default::default()
            });
            u.last_used = Some(now);
            u.zombie = false;
        }
    }

    /// Adds a confirmed route, making room by dropping the least recently seen one, and
    /// teaches the collapser its template (unless `learn` is false: a restore teaches it
    /// in its own order). A route whose segment fills its parent (the child that made it
    /// more than the collapser keeps) is stored under the collapsed template it will be
    /// seen under from now on, so its name isn't kept. Returns the key it is stored under.
    pub(super) fn confirm(&mut self, key: String, mut r: Route, learn: bool) -> String {
        let mut key = key;
        if let Some((method, template)) = key.split_once(' ') {
            if learn {
                self.collapse.remember(template);
            }
            let collapsed = self.collapse.apply(template);
            if collapsed != template {
                key = route_key(method, &collapsed);
            }
        }
        r.confirmed = true;
        r.clients = Vec::new();
        r.days = Vec::new();
        if let Some(existing) = self.routes.get_mut(&key) {
            // the collapsed route exists already: this one's traffic joins it
            existing.stats.requests = existing.stats.requests.saturating_add(r.stats.requests);
            self.params -= r.params.len().min(self.params);
            return key;
        }
        if let Some((_, old)) = self.routes.push(key.clone(), r) {
            self.params -= old.params.len().min(self.params);
        }
        key
    }
}

impl Default for Inventory {
    fn default() -> Self {
        let now = now_secs();
        let cap = |n: usize| NonZeroUsize::new(n).expect("non-zero");
        Self {
            table: Mutex::new(Table {
                routes: LruCache::new(cap(MAX_ROUTES)),
                probation: LruCache::new(cap(MAX_PROBATION)),
                params: 0,
                ops: HashMap::new(),
                collapse: Collapse::default(),
                matches: LruCache::new(cap(MAX_MATCHES)),
                pending: LruCache::new(cap(MAX_PENDING_LABELS)),
                observing_since: now,
                alert_tokens: ALERT_LINES_PER_MIN,
                alert_refilled: now,
            }),
            len: AtomicUsize::new(0),
            probation_len: AtomicUsize::new(0),
        }
    }
}

impl Inventory {
    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn update_len(&self, t: &Table) {
        self.len.store(t.routes.len(), Relaxed);
        self.probation_len.store(t.probation.len(), Relaxed);
    }
}
