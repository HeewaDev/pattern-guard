//! What the rest of the gateway reads: usual parameter types, sizes, snapshots, the
//! operations' use, the `/inventory` document.

use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;

use super::alert::OpUse;
use super::route::{Route, ValueType};
use super::{Inventory, SNAPSHOT_CHUNK};

impl Inventory {
    /// The parameter `name` (`id`, the part after `query:`, `form:` or `json:`) of `route`
    /// (`METHOD /template`): its usual type, when at least `min_seen` clean requests
    /// carried it and nearly all (95 %) with that type. Confirmed routes only.
    pub fn usual_type(&self, route: &str, name: &str, min_seen: u64) -> Option<ValueType> {
        let g = self.lock();
        let r = g.routes.peek(route)?;
        r.params
            .iter()
            .filter(|(k, _)| k.split_once(':').is_some_and(|(_, n)| n == name))
            .find_map(|(_, p)| {
                let t = p.main_type();
                let n = p.types[t.index()];
                let total: u32 = p.types.iter().sum();
                (u64::from(total) >= min_seen && f64::from(n) >= 0.95 * f64::from(total))
                    .then_some(t)
            })
    }

    /// Confirmed routes.
    pub fn len(&self) -> usize {
        self.len.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Routes on probation.
    pub fn probation_len(&self) -> usize {
        self.probation_len.load(Relaxed)
    }

    /// When the inventory started observing (restored from persistence).
    pub fn observing_since(&self) -> u64 {
        self.lock().observing_since
    }

    /// A copy of every route, confirmed ones first ([`Route::confirmed`]), taken
    /// `SNAPSHOT_CHUNK` routes per hold of the lock, so a scrape or a save never holds up
    /// requests for long.
    pub fn snapshot(&self) -> Vec<(String, Route)> {
        let keys: Vec<(String, bool)> = {
            let g = self.lock();
            (g.routes.iter().map(|(k, _)| (k.clone(), true)))
                .chain(g.probation.iter().map(|(k, _)| (k.clone(), false)))
                .collect()
        };
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(SNAPSHOT_CHUNK) {
            let g = self.lock();
            out.extend(chunk.iter().filter_map(|(k, confirmed)| {
                let r = if *confirmed {
                    g.routes.peek(k)
                } else {
                    g.probation.peek(k)
                };
                r.map(|r| (k.clone(), r.clone()))
            }));
        }
        out
    }

    /// Use of the operations of the spec (see [`Inventory::zombies`]).
    pub(crate) fn operations(&self) -> HashMap<String, OpUse> {
        self.lock().ops.clone()
    }

    /// The `/inventory` document (see [`crate::observability::discovery::inventory_json`]).
    pub fn to_json(&self) -> String {
        crate::observability::discovery::inventory_document(self, None).to_string()
    }
}
