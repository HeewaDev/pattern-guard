//! The tables behind the lock: owned objects, windows, sharers and baselines.

use lru::LruCache;

use super::baseline::Baseline;
use super::bloom::Owned;
use super::state::{Limits, nz};
use super::window::Window;

/// The first users with a 2xx for one object they don't own.
#[derive(Clone, Copy, Default)]
pub(super) struct Sharers {
    users: [u64; 4],
    pub(super) n: u8,
}

pub(in crate::policy::bola) struct Inner {
    pub(in crate::policy::bola) owned: LruCache<u64, Owned>,
    pub(in crate::policy::bola) windows: LruCache<(u64, u64), Window>,
    pub(super) sharers: LruCache<(u64, u64), Sharers>,
    pub(in crate::policy::bola) baselines: LruCache<u64, Baseline>,
}

impl Inner {
    /// Applies a changed `max_users` (a reload).
    pub(in crate::policy::bola) fn fit(&mut self, limits: Limits) {
        if self.owned.cap().get() != limits.max_users.max(1) {
            self.owned.resize(nz(limits.max_users));
            self.windows.resize(nz(limits.max_users));
        }
    }

    /// Whether `user` owns the object under any of its owned-object `keys` (one per
    /// namespace of the endpoint).
    pub(in crate::policy::bola) fn owns(&self, user: u64, keys: &[u64]) -> bool {
        (self.owned.peek(&user)).is_some_and(|o| keys.iter().any(|&k| o.contains(k)))
    }

    pub(in crate::policy::bola) fn shared(&self, endpoint: u64, object: u64, after: u32) -> bool {
        after > 0
            && self
                .sharers
                .peek(&(endpoint, object))
                .is_some_and(|s| u32::from(s.n) >= after)
    }

    /// Records a 2xx for `user` on `object`.
    pub(in crate::policy::bola) fn add_sharer(&mut self, endpoint: u64, object: u64, user: u64) {
        let s = self
            .sharers
            .get_or_insert_mut((endpoint, object), Sharers::default);
        let n = usize::from(s.n);
        if n < s.users.len() && !s.users[..n].contains(&user) {
            s.users[n] = user;
            s.n += 1;
        }
    }

    /// The current window of (`endpoint`, `user`) at `now`: a window older than
    /// `window_secs` is folded into the endpoint's baseline (unless it was flagged) and
    /// a new one starts. An evicted window is folded too, and so are up to two ended
    /// windows of users who did not come back (the least recently active first).
    pub(in crate::policy::bola) fn window(
        &mut self,
        endpoint: u64,
        user: u64,
        now: u64,
        window_secs: u64,
    ) -> &mut Window {
        for _ in 0..2 {
            let ended = (self.windows.peek_lru())
                .is_some_and(|(_, w)| now.saturating_sub(w.start) >= window_secs);
            if !ended {
                break;
            }
            if let Some(((ep, _), old)) = self.windows.pop_lru() {
                self.fold(ep, &old, now);
            }
        }
        let key = (endpoint, user);
        let expired = self
            .windows
            .peek(&key)
            .is_some_and(|w| now.saturating_sub(w.start) >= window_secs);
        if expired {
            if let Some(old) = self.windows.pop(&key) {
                self.fold(endpoint, &old, now);
            }
        }
        if !self.windows.contains(&key) {
            if let Some(((ep, _), old)) = self.windows.push(key, Window::new(now)) {
                self.fold(ep, &old, now);
            }
        }
        self.windows.get_mut(&key).expect("just inserted")
    }

    fn fold(&mut self, endpoint: u64, w: &Window, now: u64) {
        if !w.flagged {
            self.baselines
                .get_or_insert_mut(endpoint, Baseline::default)
                .fold(w, now);
        }
    }

    pub(in crate::policy::bola) fn baseline(&self, endpoint: u64) -> Option<(u32, u32)> {
        self.baselines.peek(&endpoint).and_then(Baseline::levels)
    }
}
