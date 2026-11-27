//! What BOLA detection learns from traffic (`Learned::bola`), all bounded and hashed:
//!
//! * **Owned objects per user**: the object ids that came back in the user's own
//!   successful responses, as a pair of Bloom filters ([`Owned`]). One filter fills up to
//!   `bola.max_ids_per_user` ids, then becomes the previous one and a new one starts, so
//!   the last `max_ids_per_user` to `2 × max_ids_per_user` ids are remembered in fixed
//!   memory (about 1 % false "owned" answers: a missed signal, never a false one). At most
//!   `bola.max_users` users, least recently active evicted.
//! * **Windows** per (endpoint, user): the distinct objects touched in the current
//!   `window_secs` (a 512-byte Bloom filter, so a collision only ever under-counts), how
//!   many were neither owned nor shared, blocks of nearby numeric ids, and the 403 / 404
//!   answers. At most `max_users` windows.
//! * **Sharers** per (endpoint, object): the first users that got a 2xx for it without
//!   owning it and without raising a signal; after `shared_after` of them the object is
//!   shared (or public) and never counts as unowned. At most [`MAX_SHARED`] objects.
//! * **Baselines** per endpoint: decayed histograms of what a normal user's window
//!   holds (unowned and distinct objects), for the "vs the endpoint's normal level"
//!   thresholds. Windows that raised a probing signal are left out; the 95th
//!   percentile shrugs off the rest while attackers hold fewer than 5 % of the windows.
//!
//! User and object ids are 64-bit SHA-256 hashes (`crate::policy::hash`); raw values
//! are never kept.

use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};

use lru::LruCache;

/// Objects whose sharers are tracked.
pub const MAX_SHARED: usize = 100_000;
/// Bits of a window's Bloom filter of touched objects (512 bytes): at
/// [`super::MAX_THRESHOLD`] objects about 2 % of new ones are taken for seen, so counts
/// near any threshold are exact or a little low, never high.
pub const WINDOW_BITS: usize = 4096;
/// Blocks of nearby ids tracked per window.
const MAX_BLOCKS: usize = 32;
/// Endpoint baselines kept (endpoints are configured; this only bounds reload churn).
const MAX_BASELINES: usize = 4096;
/// Bloom hash functions.
const BLOOM_K: u64 = 4;
/// Windows folded into a baseline before it is used.
pub const MIN_BASELINE_WINDOWS: u64 = 30;
/// Per fold, older windows weigh this much less (a half-life of ~140 windows).
const DECAY: f64 = 0.995;
/// Histogram buckets: 0, 1, 2, 3–4, 5–8, 9–16, 17–32, 33–64, 65+.
pub const BUCKETS: usize = 9;
const BUCKET_TOP: [u32; BUCKETS] = [0, 1, 2, 4, 8, 16, 32, 64, 128];

/// Bits of one Bloom filter for `capacity` ids: ~10 bits per id, a power of two.
pub fn bloom_bits(capacity: usize) -> usize {
    (capacity.max(1) * 10).next_power_of_two().max(64)
}

/// The bit positions of `h` in a filter of `bits` bits (double hashing).
fn bloom_indices(h: u64, bits: usize) -> impl Iterator<Item = usize> {
    let (a, b) = (h & 0xffff_ffff, (h >> 32) | 1);
    (0..BLOOM_K).map(move |i| (a.wrapping_add(i.wrapping_mul(b)) % bits as u64) as usize)
}

/// Whether `h` may be in the filter `f` (an empty filter holds nothing).
fn bloom_has(f: &[u64], h: u64) -> bool {
    !f.is_empty() && bloom_indices(h, f.len() * 64).all(|i| f[i / 64] & (1 << (i % 64)) != 0)
}

/// Adds `h` to the filter `f`; returns whether it was (seemingly) there already.
fn bloom_add(f: &mut [u64], h: u64) -> bool {
    let mut had = true;
    for i in bloom_indices(h, f.len() * 64) {
        let (w, bit) = (i / 64, 1u64 << (i % 64));
        had &= f[w] & bit != 0;
        f[w] |= bit;
    }
    had
}

/// Two generations of a Bloom filter over a user's owned object hashes. The previous
/// generation is allocated only when the first one fills up.
#[derive(Debug, Clone, PartialEq)]
pub struct Owned {
    pub cur: Vec<u64>,
    /// Empty until `cur` first fills up.
    pub prev: Vec<u64>,
    /// Ids added to `cur`.
    pub n: u32,
}

impl Owned {
    pub fn new(bits: usize) -> Self {
        Self {
            cur: vec![0; bits / 64],
            prev: Vec::new(),
            n: 0,
        }
    }

    pub fn contains(&self, h: u64) -> bool {
        bloom_has(&self.cur, h) || bloom_has(&self.prev, h)
    }

    /// Adds `h`; a full generation (`capacity` ids) becomes the previous one.
    pub fn insert(&mut self, h: u64, capacity: usize) {
        if bloom_has(&self.cur, h) {
            return;
        }
        if self.n as usize >= capacity {
            let words = self.cur.len();
            self.prev = std::mem::replace(&mut self.cur, vec![0; words]);
            self.n = 0;
        }
        bloom_add(&mut self.cur, h);
        self.n += 1;
    }
}

/// One user's activity on one endpoint in the current window.
#[derive(Debug, Clone)]
pub struct Window {
    /// Unix second the window started.
    pub start: u64,
    /// The objects touched: a Bloom filter of [`WINDOW_BITS`] bits.
    seen: Vec<u64>,
    /// Distinct objects touched.
    pub distinct: u32,
    /// Distinct objects neither owned nor shared.
    pub unowned: u32,
    /// (block hash, unowned numeric ids in it).
    blocks: Vec<(u64, u32)>,
    pub responses: u32,
    /// 403 and 404 answers.
    pub errors: u32,
    /// A probing signal fired (`sequential`, `not_found`, `pollution`): this window
    /// stays out of the baseline. Windows that only crossed `unowned` or `distinct` are
    /// folded in, or a threshold set below an endpoint's normal level could never rise.
    pub probing: bool,
}

impl Window {
    fn new(start: u64) -> Self {
        Self {
            start,
            seen: vec![0; WINDOW_BITS / 64],
            distinct: 0,
            unowned: 0,
            blocks: Vec::new(),
            responses: 0,
            errors: 0,
            probing: false,
        }
    }

    /// Records an access; returns whether `object` is new in this window.
    pub fn touch(&mut self, object: u64) -> bool {
        if bloom_add(&mut self.seen, object) {
            return false;
        }
        self.distinct = self.distinct.saturating_add(1);
        true
    }

    /// Counts an unowned numeric id in each of its `blocks` and returns the largest count.
    pub fn add_blocks(&mut self, blocks: &[u64]) -> u32 {
        let mut most = 0;
        for &b in blocks {
            let n = match self.blocks.iter().position(|(k, _)| *k == b) {
                Some(i) => {
                    self.blocks[i].1 += 1;
                    self.blocks[i].1
                }
                None if self.blocks.len() < MAX_BLOCKS => {
                    self.blocks.push((b, 1));
                    1
                }
                None => 0,
            };
            most = most.max(n);
        }
        most
    }

    /// Takes back one id counted in each of `blocks`.
    pub fn unblock(&mut self, blocks: &[u64]) {
        for (k, n) in &mut self.blocks {
            if blocks.contains(k) {
                *n = n.saturating_sub(1);
            }
        }
    }

    /// The largest count among `blocks`, without counting.
    pub fn block_count(&self, blocks: &[u64]) -> u32 {
        (self.blocks.iter())
            .filter(|(k, _)| blocks.contains(k))
            .map(|(_, n)| *n)
            .max()
            .unwrap_or(0)
    }
}

/// The first users with a 2xx for one object they don't own.
#[derive(Clone, Copy, Default)]
struct Sharers {
    users: [u64; 4],
    n: u8,
}

/// A decayed histogram of per-window counts.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Histogram {
    pub w: [f64; BUCKETS],
}

impl Histogram {
    fn bucket(v: u32) -> usize {
        BUCKET_TOP
            .iter()
            .position(|&t| v <= t)
            .unwrap_or(BUCKETS - 1)
    }

    fn add(&mut self, v: u32) {
        for x in &mut self.w {
            *x *= DECAY;
        }
        self.w[Self::bucket(v)] += 1.0;
    }

    /// The top of the bucket holding the 95th percentile.
    pub fn p95(&self) -> u32 {
        let total: f64 = self.w.iter().sum();
        let mut above = 0.0;
        for i in (0..BUCKETS).rev() {
            above += self.w[i];
            if above >= total * 0.05 {
                return BUCKET_TOP[i];
            }
        }
        0
    }
}

/// What a normal window on one endpoint holds.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Baseline {
    /// Windows folded in.
    pub folded: u64,
    pub unowned: Histogram,
    pub distinct: Histogram,
}

impl Baseline {
    fn fold(&mut self, w: &Window) {
        self.folded = self.folded.saturating_add(1);
        self.unowned.add(w.unowned);
        self.distinct.add(w.distinct);
    }

    /// `(unowned, distinct)` 95th percentiles, once enough windows were seen.
    pub fn levels(&self) -> Option<(u32, u32)> {
        (self.folded >= MIN_BASELINE_WINDOWS).then(|| (self.unowned.p95(), self.distinct.p95()))
    }
}

pub(super) struct Inner {
    pub(super) owned: LruCache<u64, Owned>,
    pub(super) windows: LruCache<(u64, u64), Window>,
    sharers: LruCache<(u64, u64), Sharers>,
    pub(super) baselines: LruCache<u64, Baseline>,
}

/// BOLA's learned state. One lock: it is taken only for requests of verified users on
/// configured endpoints and for the ids of their responses, and held for a few lookups.
pub struct BolaState {
    inner: Mutex<Inner>,
    /// Owned ids learned from responses (`pattern_guard_bola_learned_ids_total`).
    pub learned_ids: std::sync::atomic::AtomicU64,
}

fn nz(n: usize) -> NonZeroUsize {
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
            learned_ids: Default::default(),
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds `ids` to `user`'s owned objects.
    pub fn learn(&self, user: u64, ids: &[u64], limits: Limits) {
        if ids.is_empty() {
            return;
        }
        let mut g = self.lock();
        g.fit(limits);
        let bits = bloom_bits(limits.max_ids_per_user);
        let owned = g.owned.get_or_insert_mut(user, || Owned::new(bits));
        if owned.cur.len() * 64 != bits {
            *owned = Owned::new(bits); // `max_ids_per_user` changed on a reload
        }
        for &h in ids {
            owned.insert(h, limits.max_ids_per_user);
        }
        drop(g);
        self.learned_ids
            .fetch_add(ids.len() as u64, std::sync::atomic::Ordering::Relaxed);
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
    pub object: u64,
    /// The start of the window it was counted in.
    pub window: u64,
    /// The blocks a numeric id was counted in.
    pub blocks: Option<[u64; 2]>,
}

impl BolaState {
    /// The answer to the access `c` named `user` as the object's owner: the object is
    /// theirs, and (in the same window) the access no longer counts as unowned.
    pub fn vouch(&self, user: u64, c: &Counted, limits: Limits) {
        self.learn(user, &[c.object], limits);
        let mut g = self.lock();
        if let Some(w) = (g.windows.peek_mut(&(c.endpoint, user))).filter(|w| w.start == c.window) {
            w.unowned = w.unowned.saturating_sub(1);
            if let Some(b) = &c.blocks {
                w.unblock(b);
            }
        }
    }
}

/// The caps that come from the (reloadable) config.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_users: usize,
    pub max_ids_per_user: usize,
}

impl Inner {
    /// Applies a changed `max_users` (a reload).
    pub(super) fn fit(&mut self, limits: Limits) {
        if self.owned.cap().get() != limits.max_users.max(1) {
            self.owned.resize(nz(limits.max_users));
            self.windows.resize(nz(limits.max_users));
        }
    }

    pub(super) fn owns(&self, user: u64, object: u64) -> bool {
        self.owned.peek(&user).is_some_and(|o| o.contains(object))
    }

    pub(super) fn shared(&self, endpoint: u64, object: u64, after: u32) -> bool {
        after > 0
            && self
                .sharers
                .peek(&(endpoint, object))
                .is_some_and(|s| u32::from(s.n) >= after)
    }

    /// Records a 2xx for `user` on `object`.
    pub(super) fn add_sharer(&mut self, endpoint: u64, object: u64, user: u64) {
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
    /// `window_secs` is folded into the endpoint's baseline (unless it was probing) and
    /// a new one starts. An evicted window is folded too, and so are up to two ended
    /// windows of users who did not come back (the least recently active first).
    pub(super) fn window(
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
                self.fold(ep, &old);
            }
        }
        let key = (endpoint, user);
        let expired = self
            .windows
            .peek(&key)
            .is_some_and(|w| now.saturating_sub(w.start) >= window_secs);
        if expired {
            if let Some(old) = self.windows.pop(&key) {
                self.fold(endpoint, &old);
            }
        }
        if !self.windows.contains(&key) {
            if let Some(((ep, _), old)) = self.windows.push(key, Window::new(now)) {
                self.fold(ep, &old);
            }
        }
        self.windows.get_mut(&key).expect("just inserted")
    }

    fn fold(&mut self, endpoint: u64, w: &Window) {
        if !w.probing {
            self.baselines
                .get_or_insert_mut(endpoint, Baseline::default)
                .fold(w);
        }
    }

    pub(super) fn baseline(&self, endpoint: u64) -> Option<(u32, u32)> {
        self.baselines.peek(&endpoint).and_then(Baseline::levels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_remembers_recent_ids_in_fixed_memory() {
        let cap = 512;
        let mut o = Owned::new(bloom_bits(cap));
        assert_eq!(o.cur.len() * 8, 1024, "1 KiB per generation");
        for h in 0..cap as u64 {
            o.insert(h.wrapping_mul(0x9e37_79b9_7f4a_7c15), cap);
        }
        assert!((0..cap as u64).all(|h| o.contains(h.wrapping_mul(0x9e37_79b9_7f4a_7c15))));
        // false positives stay around 1 %
        let fp = (1_000_000..1_010_000u64)
            .filter(|h| o.contains(h.wrapping_mul(0xbf58_476d_1ce4_e5b9)))
            .count();
        assert!(fp < 300, "{fp} of 10 000");
        // a second generation keeps the first; a third forgets it
        for h in 0..cap as u64 {
            o.insert(h ^ 0x5555_0000_0000, cap);
        }
        assert!(o.contains(7u64.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
        for h in 0..=cap as u64 {
            o.insert(h ^ 0xaaaa_0000_0000, cap);
        }
        let kept = (0..cap as u64)
            .filter(|h| o.contains(h.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
            .count();
        assert!(
            kept < 30,
            "the oldest generation is gone ({kept} false hits)"
        );
        // re-adding an id of the current generation doesn't use it up; one of the
        // previous generation is renewed into the current one
        let n = o.n;
        o.insert(cap as u64 ^ 0xaaaa_0000_0000, cap);
        assert_eq!(o.n, n);
        o.insert(3 ^ 0xaaaa_0000_0000, cap);
        assert_eq!(o.n, n + 1);
    }

    #[test]
    fn windows_count_distinct_objects_and_cap_memory() {
        let mut w = Window::new(0);
        assert!(w.touch(1));
        assert!(!w.touch(1));
        for i in 2..200 {
            w.touch(i);
        }
        assert_eq!(w.distinct, 199);
        assert_eq!(w.seen.len() * 8, 512, "fixed memory");
        assert!(!w.touch(150), "still deduplicated");
        // a collision under-counts, never over-counts: 500 objects count 490 to 500
        let mut w = Window::new(0);
        for i in 0..500u64 {
            w.touch(i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        }
        assert!((480..=500).contains(&w.distinct), "{}", w.distinct);
        assert_eq!(w.add_blocks(&[10, 11]), 1);
        assert_eq!(w.add_blocks(&[10, 12]), 2);
        for b in 100..200 {
            w.add_blocks(&[b]);
        }
        assert_eq!(w.blocks.len(), MAX_BLOCKS);
    }

    #[test]
    fn windows_roll_over_and_fold_into_the_baseline() {
        let s = BolaState::new(10);
        let mut g = s.lock();
        for user in 0..40 {
            let w = g.window(1, user, 1000, 900);
            w.touch(user);
            w.unowned = 1;
        }
        // 10 windows live; 30 were evicted and folded
        assert_eq!(g.windows.len(), 10);
        assert_eq!(g.baseline(1), Some((1, 1)));
        // an expired window starts over, and two ended windows of users who did not
        // come back are folded on the way
        let w = g.window(1, 39, 1000 + 900, 900);
        assert_eq!((w.start, w.distinct), (1900, 0));
        assert_eq!(g.baselines.peek(&1).unwrap().folded, 33);
        assert_eq!(g.windows.len(), 8);
        // a probing window stays out of the baseline
        let s = BolaState::new(10);
        let mut g = s.lock();
        g.window(1, 38, 1000, 900).probing = true;
        g.window(1, 37, 1000, 900).unowned = 1;
        let _ = g.window(1, 38, 5000, 900);
        assert_eq!(g.baselines.peek(&1).unwrap().folded, 1, "only user 37's");
    }

    #[test]
    fn histogram_percentile() {
        let mut h = Histogram::default();
        // decayed: the newest windows weigh most
        for i in 0..100 {
            h.add(if i < 97 { 1 } else { 40 });
        }
        assert_eq!(h.p95(), 1);
        for _ in 0..10 {
            h.add(40);
        }
        assert_eq!(h.p95(), 64);
    }

    #[test]
    fn sharers_cap_and_dedupe() {
        let s = BolaState::new(10);
        let mut g = s.lock();
        g.add_sharer(1, 9, 100);
        g.add_sharer(1, 9, 100);
        assert!(!g.shared(1, 9, 2));
        g.add_sharer(1, 9, 101);
        assert!(g.shared(1, 9, 2));
        assert!(!g.shared(2, 9, 2), "per endpoint");
        assert!(!g.shared(1, 9, 0), "0 = never shared");
        for u in 0..10 {
            g.add_sharer(1, 9, 200 + u);
        }
        assert_eq!(g.sharers.peek(&(1, 9)).unwrap().n, 4);
    }

    #[test]
    fn learning_follows_a_reloaded_cap() {
        let s = BolaState::new(4);
        let lim = Limits {
            max_users: 4,
            max_ids_per_user: 16,
        };
        for u in 0..10 {
            s.learn(u, &[u + 1000], lim);
        }
        assert_eq!(s.users(), 4);
        let g = s.lock();
        assert!(g.owns(9, 1009) && !g.owns(9, 1008) && !g.owns(0, 1000));
        drop(g);
        s.learn(
            1,
            &[1],
            Limits {
                max_users: 2,
                max_ids_per_user: 16,
            },
        );
        assert_eq!(s.users(), 2);
    }
}
