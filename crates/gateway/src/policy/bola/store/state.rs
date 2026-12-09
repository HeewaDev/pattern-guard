//! BOLA's learned state, what an unowned access counted, and the caps from the config.

use std::num::NonZeroUsize;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Mutex, MutexGuard, PoisonError};

use lru::LruCache;

use super::bloom::{Owned, bloom_bits};
use super::inner::Inner;
use super::{MAX_BASELINES, MAX_SHARED};

/// BOLA's learned state. One lock: it is taken only for requests of verified users on
/// configured endpoints and for the ids of their responses, and held for a few lookups.
pub struct BolaState {
    inner: Mutex<Inner>,
    /// Owned ids learned from responses (`pattern_guard_bola_learned_ids_total`).
    pub learned_ids: AtomicU64,
    /// Response bytes held for reading right now, by every [`super::learn::Tee`]
    /// together (at most [`MAX_TEED_BYTES`]).
    ///
    /// [`super::learn::Tee`]: crate::policy::bola::learn::Tee
    /// [`MAX_TEED_BYTES`]: super::MAX_TEED_BYTES
    pub teed: AtomicUsize,
    /// Responses read only in part, or not at all, because [`MAX_TEED_BYTES`] were held
    /// (`pattern_guard_bola_unread_responses_total`).
    ///
    /// [`MAX_TEED_BYTES`]: super::MAX_TEED_BYTES
    pub unread: AtomicU64,
}

pub(super) fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n.max(1)).expect("non-zero")
}

impl BolaState {
    pub fn new(max_users: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                owned: LruCache::new(nz(max_users)),
                windows: LruCache::new(nz(max_users)),
                sharers: LruCache::new(nz(MAX_SHARED)),
                baselines: LruCache::new(nz(MAX_BASELINES)),
            }),
            learned_ids: AtomicU64::new(0),
            teed: AtomicUsize::new(0),
            unread: AtomicU64::new(0),
        }
    }

    pub(in crate::policy::bola) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds the owned-object keys `keys` (one response's) to `user`'s owned objects:
    /// at most [`Limits::per_response`] new ones, so one answer never fills more than
    /// half a generation and the objects owned before it stay remembered. Returns how
    /// many were new.
    pub fn learn(&self, user: u64, keys: &[u64], limits: Limits) -> usize {
        if keys.is_empty() {
            return 0;
        }
        let mut g = self.lock();
        g.fit(limits);
        let bits = bloom_bits(limits.max_ids_per_user);
        let owned = g.owned.get_or_insert_mut(user, || Owned::new(bits));
        if owned.cur.len() * 64 != bits {
            *owned = Owned::new(bits); // `max_ids_per_user` changed on a reload
        }
        let budget = limits.per_response();
        let mut added = 0;
        for &h in keys {
            if added >= budget {
                break;
            }
            added += usize::from(owned.insert(h, limits.max_ids_per_user));
        }
        drop(g);
        self.learned_ids.fetch_add(added as u64, Relaxed);
        added
    }

    /// Users whose owned objects are remembered.
    pub fn users(&self) -> usize {
        self.lock().owned.len()
    }
}

/// An access that counted as unowned: what to take back when its answer shows the object
/// was the user's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    pub endpoint: u64,
    /// The owned-object key the object gets once it is the user's (its endpoint's first
    /// namespace).
    pub key: u64,
    /// The start of the window it was counted in.
    pub window: u64,
    /// The blocks a numeric id was counted in.
    pub blocks: Option<[u64; 2]>,
}

impl BolaState {
    /// The answer to the access `c` named `user` as the object's owner: the object is
    /// theirs, and (in the same window) the access no longer counts.
    pub fn vouch(&self, user: u64, c: &Counted, limits: Limits) {
        self.learn(user, &[c.key], limits);
        let mut g = self.lock();
        if let Some(w) = (g.windows.peek_mut(&(c.endpoint, user))).filter(|w| w.start == c.window) {
            w.unowned = w.unowned.saturating_sub(1);
            w.distinct = w.distinct.saturating_sub(1);
            if let Some(b) = c.blocks {
                w.unblock(b);
            }
        }
    }

    /// A request of `user` to `endpoint` in the window that started at `window` was
    /// refused (or would have been, in detect mode): the window stays out of the
    /// endpoint's baseline.
    pub fn refused(&self, endpoint: u64, user: u64, window: u64) {
        let mut g = self.lock();
        if let Some(w) = (g.windows.peek_mut(&(endpoint, user))).filter(|w| w.start == window) {
            w.flagged = true;
        }
    }
}

/// The caps that come from the (reloadable) config.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_users: usize,
    pub max_ids_per_user: usize,
}

impl Limits {
    /// New owned ids one response may add: half a Bloom generation, a quarter of what a
    /// user's two generations hold.
    pub fn per_response(&self) -> usize {
        (self.max_ids_per_user / 2).max(1)
    }
}
