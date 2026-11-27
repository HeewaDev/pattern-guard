//! What BOLA detection learns from traffic (`Learned::bola`), all bounded and hashed:
//!
//! * **Owned objects per user**: the object ids that came back in the user's own
//!   successful responses, each hashed with its resource namespace (`names.rs`), as a
//!   pair of Bloom filters ([`Owned`]). One filter fills up to `bola.max_ids_per_user`
//!   ids, then becomes the previous one and a new one starts, so the last
//!   `max_ids_per_user` to `2 × max_ids_per_user` ids are remembered in fixed memory
//!   (about 1 % false "owned" answers: a missed signal, never a false one). One response
//!   adds at most half a generation ([`BolaState::learn`]), so no single answer can push
//!   out what the user owned before it. At most `bola.max_users` users, least recently
//!   active evicted.
//! * **Windows** per (endpoint, user): the distinct objects not owned that were touched in
//!   the current `window_secs` (a 512-byte Bloom filter, so a collision only ever
//!   under-counts), how many were neither owned nor shared, the last [`RECENT_IDS`]
//!   unowned numeric ids (as block hashes, for `sequential`), and the 403 / 404 answers.
//!   At most `max_users` windows.
//! * **Sharers** per (endpoint, object): the first users that got a 2xx for it without
//!   owning it and without raising a signal; after `shared_after` of them the object is
//!   shared (or public) and never counts as unowned. At most [`MAX_SHARED`] objects.
//! * **Baselines** per endpoint: decayed histograms of what a normal user's window
//!   holds (unowned and distinct objects), for the "vs the endpoint's normal level"
//!   thresholds. Only clean windows are folded in: a window that raised any signal or
//!   had a refused request stays out, so every folded window held less than the
//!   threshold in force. The level in use moves towards the histogram's 95th percentile
//!   by at most one bucket (×2) per [`MOVE_SECS`], in either direction, so poisoning it
//!   takes hours of windows that each stay under the current threshold.
//!
//! User and object ids are 64-bit SHA-256 hashes (`crate::policy::hash`); raw values
//! are never kept.

use std::collections::VecDeque;
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Mutex, MutexGuard, PoisonError};

use lru::LruCache;

/// Objects whose sharers are tracked.
pub const MAX_SHARED: usize = 100_000;
/// Bits of a window's Bloom filter of touched objects (512 bytes): at
/// [`super::MAX_THRESHOLD`] objects about 2 % of new ones are taken for seen, so counts
/// near any threshold are exact or a little low, never high.
pub const WINDOW_BITS: usize = 4096;
/// Unowned numeric ids per window whose blocks are remembered for `sequential` (the
/// oldest goes first, so filling the list never stops the count).
pub const RECENT_IDS: usize = 32;
/// Ids in a block: `sequential` can count at most this many distinct ids in one.
pub const BLOCK_IDS: u32 = 16;
/// Endpoint baselines kept (endpoints are configured; this only bounds reload churn).
pub const MAX_BASELINES: usize = 4096;
/// Bloom hash functions.
const BLOOM_K: u64 = 4;
/// Windows folded into a baseline before it is used.
pub const MIN_BASELINE_WINDOWS: u64 = 30;
/// Per fold, older windows weigh this much less (a half-life of ~140 windows).
const DECAY: f64 = 0.995;
/// The level in use moves by at most one histogram bucket per this many seconds.
pub const MOVE_SECS: u64 = 3600;
/// Histogram buckets: 0, 1, 2, 3–4, 5–8, 9–16, 17–32, 33–64, 65+.
pub const BUCKETS: usize = 9;
pub const BUCKET_TOP: [u32; BUCKETS] = [0, 1, 2, 4, 8, 16, 32, 64, 128];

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

    /// Adds `h`; a full generation (`capacity` ids) becomes the previous one. Returns
    /// whether it took room in the current generation (it wasn't there yet).
    pub fn insert(&mut self, h: u64, capacity: usize) -> bool {
        if bloom_has(&self.cur, h) {
            return false;
        }
        if self.n as usize >= capacity {
            let words = self.cur.len();
            self.prev = std::mem::replace(&mut self.cur, vec![0; words]);
            self.n = 0;
        }
        bloom_add(&mut self.cur, h);
        self.n += 1;
        true
    }
}

/// One user's activity on one endpoint in the current window.
#[derive(Debug, Clone)]
pub struct Window {
    /// Unix second the window started.
    pub start: u64,
    /// The objects touched that weren't the user's own: a Bloom filter of
    /// [`WINDOW_BITS`] bits.
    seen: Vec<u64>,
    /// Distinct objects touched that weren't the user's own (shared ones too).
    pub distinct: u32,
    /// Distinct objects neither owned nor shared.
    pub unowned: u32,
    /// The block hashes of the last [`RECENT_IDS`] unowned numeric ids, oldest first.
    recent: VecDeque<[u64; 2]>,
    pub responses: u32,
    /// 403 and 404 answers.
    pub errors: u32,
    /// A signal fired, or a request was refused (blocked or challenged, enforced or not):
    /// this window stays out of the baseline.
    pub flagged: bool,
}

impl Window {
    fn new(start: u64) -> Self {
        Self {
            start,
            seen: vec![0; WINDOW_BITS / 64],
            distinct: 0,
            unowned: 0,
            recent: VecDeque::new(),
            responses: 0,
            errors: 0,
            flagged: false,
        }
    }

    /// Records an access to an object that isn't the user's own; returns whether it is
    /// new in this window.
    pub fn touch(&mut self, object: u64) -> bool {
        if bloom_add(&mut self.seen, object) {
            return false;
        }
        self.distinct = self.distinct.saturating_add(1);
        true
    }

    /// Counts an unowned numeric id with its `blocks` (one per grid): returns how many of
    /// the last [`RECENT_IDS`] unowned numeric ids, this one included, share a block with
    /// it (the larger of the two grids).
    pub fn add_blocks(&mut self, blocks: [u64; 2]) -> u32 {
        let n = self.block_count(blocks) + 1;
        if self.recent.len() >= RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent.push_back(blocks);
        n
    }

    /// Takes back the latest id counted with `blocks`.
    pub fn unblock(&mut self, blocks: [u64; 2]) {
        if let Some(i) = self.recent.iter().rposition(|b| *b == blocks) {
            self.recent.remove(i);
        }
    }

    /// How many of the remembered ids share a block with `blocks` (the larger of the two
    /// grids), without counting.
    pub fn block_count(&self, blocks: [u64; 2]) -> u32 {
        let on = |g: usize| self.recent.iter().filter(|b| b[g] == blocks[g]).count();
        on(0).max(on(1)) as u32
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
    /// The `(unowned, distinct)` levels in use: the 95th percentiles, followed at most
    /// one bucket per [`MOVE_SECS`].
    pub level: [u32; 2],
    /// When each level last moved (Unix seconds).
    pub moved_at: [u64; 2],
}

/// One bucket from `level` towards `target`.
fn step(level: u32, target: u32) -> u32 {
    let at = Histogram::bucket(level);
    if target > level {
        BUCKET_TOP[(at + 1).min(BUCKETS - 1)].min(target)
    } else if at == 0 {
        target
    } else {
        BUCKET_TOP[at - 1].max(target)
    }
}

impl Baseline {
    fn fold(&mut self, w: &Window, now: u64) {
        self.folded = self.folded.saturating_add(1);
        self.unowned.add(w.unowned);
        self.distinct.add(w.distinct);
        let target = [self.unowned.p95(), self.distinct.p95()];
        for (i, &target) in target.iter().enumerate() {
            if self.folded <= MIN_BASELINE_WINDOWS {
                // forming: every folded window held less than the configured threshold
                self.level[i] = target;
                self.moved_at[i] = now;
            } else if target != self.level[i] && now.saturating_sub(self.moved_at[i]) >= MOVE_SECS {
                self.level[i] = step(self.level[i], target);
                self.moved_at[i] = now;
            }
        }
    }

    /// `(unowned, distinct)` levels in use, once enough windows were seen.
    pub fn levels(&self) -> Option<(u32, u32)> {
        (self.folded >= MIN_BASELINE_WINDOWS).then_some((self.level[0], self.level[1]))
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
    pub learned_ids: AtomicU64,
    /// Response bytes held for reading right now, by every [`super::learn::Tee`]
    /// together (at most [`MAX_TEED_BYTES`]).
    pub teed: AtomicUsize,
    /// Responses read only in part, or not at all, because [`MAX_TEED_BYTES`] were held
    /// (`pattern_guard_bola_unread_responses_total`).
    pub unread: AtomicU64,
}

/// Response bytes all response readers together hold at once; beyond it, a response is
/// read only as far as it got (and counted in [`BolaState::unread`]).
pub const MAX_TEED_BYTES: usize = 64 * 1024 * 1024;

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
            learned_ids: AtomicU64::new(0),
            teed: AtomicUsize::new(0),
            unread: AtomicU64::new(0),
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Inner> {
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

impl Inner {
    /// Applies a changed `max_users` (a reload).
    pub(super) fn fit(&mut self, limits: Limits) {
        if self.owned.cap().get() != limits.max_users.max(1) {
            self.owned.resize(nz(limits.max_users));
            self.windows.resize(nz(limits.max_users));
        }
    }

    /// Whether `user` owns the object under any of its owned-object `keys` (one per
    /// namespace of the endpoint).
    pub(super) fn owns(&self, user: u64, keys: &[u64]) -> bool {
        (self.owned.peek(&user)).is_some_and(|o| keys.iter().any(|&k| o.contains(k)))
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
    /// `window_secs` is folded into the endpoint's baseline (unless it was flagged) and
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
    }

    #[test]
    fn nearby_ids_count_among_the_recent_ones_and_never_stop_counting() {
        let mut w = Window::new(0);
        assert_eq!(w.add_blocks([10, 11]), 1);
        assert_eq!(w.add_blocks([10, 12]), 2, "the first grid");
        assert_eq!(w.add_blocks([13, 12]), 2, "the second grid");
        assert_eq!(w.block_count([10, 99]), 2);
        // filling the list with ids far apart (the old table stopped counting when full)
        for b in 100..200 {
            w.add_blocks([b, b + 1000]);
        }
        assert_eq!(w.recent.len(), RECENT_IDS, "fixed memory");
        let run: Vec<u32> = (0..5).map(|_| w.add_blocks([7, 7])).collect();
        assert_eq!(run, [1, 2, 3, 4, 5], "a run is still seen");
        // a run spread thinner than the list is long is not
        let mut w = Window::new(0);
        let mut most = 0;
        for i in 0..5u64 {
            most = most.max(w.add_blocks([7, 7]));
            for b in 0..RECENT_IDS as u64 {
                w.add_blocks([1000 * i + b + 100, 1000 * i + b + 100]);
            }
        }
        assert_eq!(most, 1);
        // taking one back
        let mut w = Window::new(0);
        w.add_blocks([1, 1]);
        w.add_blocks([1, 2]);
        w.unblock([1, 2]);
        assert_eq!(w.block_count([1, 2]), 1);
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
        // a flagged window (a signal, a refused request) stays out of the baseline
        let s = BolaState::new(10);
        let mut g = s.lock();
        g.window(1, 38, 1000, 900).flagged = true;
        g.window(1, 37, 1000, 900).unowned = 1;
        let _ = g.window(1, 38, 5000, 900);
        assert_eq!(g.baselines.peek(&1).unwrap().folded, 1, "only user 37's");
        drop(g);
        let w = s.lock().window(1, 36, 5000, 900).start;
        s.refused(1, 36, w + 1); // another window: nothing
        assert!(!s.lock().windows.peek(&(1, 36)).unwrap().flagged);
        s.refused(1, 36, w);
        assert!(s.lock().windows.peek(&(1, 36)).unwrap().flagged);
    }

    /// Folds `n` windows holding `unowned` unowned objects each into endpoint 1, ending at
    /// `now`.
    fn fold_n(g: &mut Inner, n: u64, unowned: u32, now: u64) {
        for i in 0..n {
            let user = now * 1000 + i;
            g.window(1, user, now - 900, 900).unowned = unowned;
            let _ = g.window(1, user, now, 900);
        }
    }

    #[test]
    fn the_baseline_moves_one_bucket_per_hour() {
        let s = BolaState::new(100_000);
        let mut g = s.lock();
        let t0 = 1_000_000;
        fold_n(&mut g, 30, 4, t0);
        assert_eq!(g.baseline(1).map(|l| l.0), Some(4), "formed at once");
        // windows of 40 take over the histogram at once, the level follows an hour apart
        fold_n(&mut g, 400, 40, t0 + 60);
        assert_eq!(g.baselines.peek(&1).unwrap().unowned.p95(), 64);
        assert_eq!(g.baseline(1).map(|l| l.0), Some(4), "not within the hour");
        let mut seen = vec![];
        for h in 1..=4 {
            fold_n(&mut g, 1, 40, t0 + h * MOVE_SECS);
            seen.push(g.baseline(1).unwrap().0);
        }
        assert_eq!(seen, [8, 16, 32, 64]);
        // and down again just as slowly
        fold_n(&mut g, 2000, 0, t0 + 4 * MOVE_SECS + 60);
        assert_eq!(g.baseline(1).map(|l| l.0), Some(64));
        fold_n(&mut g, 1, 0, t0 + 5 * MOVE_SECS);
        assert_eq!(g.baseline(1).map(|l| l.0), Some(32));
        assert_eq!(step(0, 128), 1);
        assert_eq!(step(128, 0), 64);
        assert_eq!(step(1, 0), 0);
        assert_eq!(step(4, 5), 5, "never past the target");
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
    fn one_response_never_pushes_out_what_was_owned_before() {
        let s = BolaState::new(4);
        let lim = Limits {
            max_users: 4,
            max_ids_per_user: 512,
        };
        assert_eq!(s.learn(1, &[1, 2, 3, 4, 5], lim), 5);
        assert_eq!(s.learn(1, &[1, 2, 3], lim), 0, "already owned");
        let catalog: Vec<u64> = (1000..3000).collect();
        assert_eq!(s.learn(1, &catalog, lim), 256, "half a generation");
        assert_eq!(s.learn(1, &catalog[256..], lim), 256);
        assert!(s.lock().owns(1, &[3]), "two answers in: still remembered");
        assert_eq!(s.learned_ids.load(Relaxed), 517);
        assert_eq!(lim.per_response(), 256);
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
        assert!(g.owns(9, &[1009]) && !g.owns(9, &[1008]) && !g.owns(0, &[1000]));
        assert!(g.owns(9, &[5, 1009]), "any of the keys");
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
