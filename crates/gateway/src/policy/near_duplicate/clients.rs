//! Every client's remembered payloads: a matcher for a request, and settling it.

use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use lru::LruCache;

use super::matcher::Matcher;
use super::{Client, NearDuplicates, Remembered, Settled, TYPED};
use crate::config::NearDuplicateConfig;

impl NearDuplicates {
    pub(super) fn lock(&self, cap: usize) -> MutexGuard<'_, LruCache<IpAddr, Client>> {
        let mut g = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let cap = NonZeroUsize::new(cap.max(1)).unwrap_or(NonZeroUsize::MIN);
        if g.cap() != cap {
            g.resize(cap); // `max_clients` changed on a reload
        }
        g
    }

    /// A matcher for one request from `ip`, with the client's live fingerprints.
    pub fn matcher<'a>(
        &'a self,
        cfg: &'a NearDuplicateConfig,
        block_score: f64,
        ip: IpAddr,
        now: Instant,
    ) -> Matcher<'a> {
        let window = Duration::from_secs(cfg.window_secs);
        let (remembered, typed_before) = {
            let mut g = self.lock(cfg.max_clients);
            match g.get_mut(&ip) {
                Some(c) => {
                    c.blocked.retain(|r| now.duration_since(r.at) <= window);
                    let typed = if c.blocked.is_empty() {
                        Vec::new()
                    } else {
                        c.typed.iter().cloned().collect()
                    };
                    (c.blocked.iter().cloned().collect(), typed)
                }
                None => (Vec::new(), Vec::new()),
            }
        };
        Matcher {
            key: &self.key,
            cfg,
            block_score,
            remembered,
            blocked: Vec::new(),
            hit: None,
            counted: Vec::new(),
            counted_at: None,
            typed_before,
            typed: Vec::new(),
        }
    }

    /// Remembers what the request had blocked (the WAF's blocks and the near-duplicate
    /// hit, so the chain follows the variants) and counts its near-duplicates.
    pub fn settle(&self, m: Matcher<'_>, ip: IpAddr, now: Instant) -> Settled {
        let mut blocked = m.blocked;
        if let Some((h, fp)) = m.hit {
            blocked.push((fp, h.class));
        }
        if blocked.is_empty() && m.counted.is_empty() && m.typed.is_empty() {
            return Settled::default();
        }
        let cfg = m.cfg;
        let window = Duration::from_secs(cfg.window_secs);
        let mut g = self.lock(cfg.max_clients);
        let c = if blocked.is_empty() {
            // only a client that had a block has fingerprints to match
            match g.get_mut(&ip) {
                Some(c) => c,
                None => return Settled::default(),
            }
        } else {
            g.get_or_insert_mut(ip, Client::default)
        };
        for (fp, class) in blocked {
            if !c.blocked.iter().any(|r| r.fp == fp) {
                c.blocked.push_back(Remembered { fp, class, at: now });
            }
        }
        while c.blocked.len() > cfg.remember.max(1) {
            c.blocked.pop_front();
        }
        for (loc, v) in m.typed {
            c.typed.retain(|(l, _)| *l != loc);
            c.typed.push_back((loc, v));
        }
        while c.typed.len() > TYPED {
            c.typed.pop_front();
        }
        c.counted.retain(|(_, t)| now.duration_since(*t) <= window);
        let mut out = Settled::default();
        for h in m.counted {
            if !c.counted.iter().any(|(x, _)| *x == h) {
                c.counted.push_back((h, now));
                out.counted += 1;
            }
        }
        if cfg.ban_after > 0 && c.counted.len() >= cfg.ban_after as usize {
            c.counted.clear();
            out.ban = true;
        }
        out
    }

    /// Clients with an entry.
    pub fn len(&self) -> usize {
        self.clients
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
