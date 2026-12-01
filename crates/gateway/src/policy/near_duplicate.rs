//! Near-duplicate payloads per client (`[waf.near_duplicate]`): the retry loop of an
//! attacker, or an agent, that edits a payload the WAF blocked until a variant gets
//! through (character by character, case, quoting, comments, another encoding or
//! location).
//!
//! For every value the WAF blocks, the client's entry remembers a fingerprint of the
//! WAF's own normalised value (decoded, lower-cased, whitespace collapsed). A later value
//! from the same client that is a near-duplicate of one of them is
//! - **blocked** when the WAF still finds it suspicious in the same attack class (score
//!   at or above `min_score`, below `block_score`): the payload with its trigger hidden;
//! - **counted** otherwise. `ban_after` *distinct* such values within `window_secs` ban the
//!   client through `[bans]`: a ban on the pattern, not on one payload.
//!
//! A person whose input was blocked by mistake edits out the trigger: what is left is not
//! suspicious, so it is never blocked, and sending it again is the same value, which
//! counts once. Only `ban_after` different edits of a blocked value within the window ban.
//! A search box that sends every keystroke (search as you type) would send many: so a
//! value that is a **typing edit** of the client's previous value in the same parameter
//! (text added or removed at the end, or one character inserted or deleted anywhere) is
//! never counted. An attacker's variants replace or rewrite characters (`i$9d`, `i$8d`)
//! or are rebuilt from the blocked payload, so they still count.
//!
//! **Similarity.** Jaccard similarity of the sets of character 3-grams (with start and
//! end markers, so short values count their ends) of the first 256 bytes, estimated by a
//! bottom-32 MinHash sketch: exact for values of up to ~30 bytes, about ±0.09 at 0.5 for
//! longer ones. On the red-team harness's mutation chains, 0.5 covers 72 % of the values
//! the attacker sent after a block (80 of the 137 the WAF let through; most of the rest
//! rewrite the payload completely, 0.7 would cover 38 of them); on the pinned benign
//! corpus, 0.02 % (code lines) to 0.07 % (names) of random pairs of different values
//! reach it (user agents 4 %, which is why headers never count towards a ban).
//!
//! **Memory.** An LRU of `max_clients` clients, each with at most `remember` fingerprints
//! (32 × 4 bytes), `ban_after` value hashes and, to recognise typing, the last normalised
//! value (first 256 bytes) of at most four parameters; in memory only, never logged or
//! saved. Only clients that had a WAF block get an entry, so most requests take one map
//! lookup.

use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use lru::LruCache;
use pattern_guard::waf::{AttackClass, ValueView};

use crate::config::NearDuplicateConfig;
use crate::proxy::{Action, Layer, Signal, Verdict};
use crate::state::{Compiled, State};

/// Hashes in a sketch.
const K: usize = 32;
/// Bytes of a normalised value that are fingerprinted (its start).
const PREFIX: usize = 256;
/// Shorter values are not compared: `1` and `2` say nothing about each other.
const MIN_LEN: usize = 8;
/// Parameters per client whose last value is kept to recognise typing.
const TYPED: usize = 4;

/// A bottom-k MinHash sketch: the `K` smallest hashes of a value's character 3-grams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    hashes: [u32; K],
    len: u8,
}

impl Fingerprint {
    /// `None` for values shorter than `MIN_LEN` bytes.
    fn of(key: &RandomState, value: &str) -> Option<Self> {
        let v = &value.as_bytes()[..floor_char(value, PREFIX)];
        if v.len() < MIN_LEN {
            return None;
        }
        // start and end markers, so the first and last characters weigh like the rest
        let padded: Vec<u8> = std::iter::once(2)
            .chain(v.iter().copied())
            .chain(std::iter::once(3))
            .collect();
        let mut all: Vec<u32> = padded
            .windows(3)
            .map(|w| key.hash_one([w[0], w[1], w[2]]) as u32)
            .collect();
        all.sort_unstable();
        all.dedup();
        let mut hashes = [0; K];
        let len = all.len().min(K);
        hashes[..len].copy_from_slice(&all[..len]);
        Some(Self {
            hashes,
            len: len as u8,
        })
    }

    fn hashes(&self) -> &[u32] {
        &self.hashes[..usize::from(self.len)]
    }

    /// Estimated Jaccard similarity: of the `k` smallest hashes of both sketches
    /// together, the share found in both (exact when both values have at most `K`
    /// distinct 3-grams).
    fn similarity(&self, other: &Self) -> f64 {
        let (a, b) = (self.hashes(), other.hashes());
        let k = K.min(union_len(a, b));
        if k == 0 {
            return 0.0;
        }
        let (mut i, mut j, mut taken, mut both) = (0, 0, 0, 0);
        while taken < k {
            match (a.get(i), b.get(j)) {
                (Some(x), Some(y)) if x == y => {
                    both += 1;
                    i += 1;
                    j += 1;
                }
                (Some(x), Some(y)) if x < y => i += 1,
                (Some(_), Some(_)) => j += 1,
                (Some(_), None) => i += 1,
                (None, Some(_)) => j += 1,
                (None, None) => break,
            }
            taken += 1;
        }
        both as f64 / k as f64
    }
}

fn union_len(a: &[u32], b: &[u32]) -> usize {
    let (mut i, mut j, mut n) = (0, 0, 0);
    while i < a.len() || j < b.len() {
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x == y => {
                i += 1;
                j += 1;
            }
            (Some(x), Some(y)) if x < y => i += 1,
            (Some(_), Some(_)) | (None, Some(_)) => j += 1,
            (Some(_), None) => i += 1,
            (None, None) => break,
        }
        n += 1;
    }
    n
}

/// A payload the WAF blocked for this client.
#[derive(Debug, Clone)]
pub struct Remembered {
    fp: Fingerprint,
    class: AttackClass,
    at: Instant,
}

#[derive(Default)]
struct Client {
    /// Newest last, at most `remember`.
    blocked: VecDeque<Remembered>,
    /// Hashes of the distinct near-duplicates counted towards a ban, with their time.
    counted: VecDeque<(u64, Instant)>,
    /// The last value (without whitespace, its first `PREFIX` bytes) of the parameters most recently sent,
    /// keyed by the location's hash, newest last, at most `TYPED`.
    typed: VecDeque<(u64, Box<str>)>,
}

/// What is remembered per client (learned; kept across reloads).
pub struct NearDuplicates {
    /// Key for 3-gram and value hashes, random per process.
    key: RandomState,
    clients: Mutex<LruCache<IpAddr, Client>>,
}

impl Default for NearDuplicates {
    fn default() -> Self {
        Self {
            key: RandomState::new(),
            clients: Mutex::new(LruCache::new(NonZeroUsize::new(10_000).unwrap())),
        }
    }
}

/// The near-duplicate a request was blocked for.
#[derive(Debug, Clone)]
pub struct Hit {
    pub location: String,
    pub class: AttackClass,
    pub score: f64,
    pub similarity: f64,
}

/// What one request showed: built by [`NearDuplicates::matcher`], fed every value the WAF
/// inspects ([`Matcher::observe`]), then settled with [`NearDuplicates::settle`].
pub struct Matcher<'a> {
    key: &'a RandomState,
    cfg: &'a NearDuplicateConfig,
    block_score: f64,
    remembered: Vec<Remembered>,
    /// Values to remember: the ones the WAF blocks, and the near-duplicate hit.
    blocked: Vec<(Fingerprint, AttackClass)>,
    hit: Option<(Hit, Fingerprint)>,
    counted: Vec<u64>,
    /// Where the first counted value was.
    counted_at: Option<String>,
    /// The client's last values per parameter when the request came in, and the ones this
    /// request sent (to keep).
    typed_before: Vec<(u64, Box<str>)>,
    typed: Vec<(u64, Box<str>)>,
}

impl Matcher<'_> {
    /// One value the WAF inspected.
    pub fn observe(&mut self, v: &ValueView<'_>) {
        let (class, score) = match v.top {
            Some(t) => (Some(t.0), t.1),
            None => (None, 0.0),
        };
        let blocking = score >= self.block_score;
        // the usual case: a client without blocked payloads, a clean value
        if !blocking && self.remembered.is_empty() {
            return;
        }
        let Some(fp) = Fingerprint::of(self.key, v.normalised) else {
            return;
        };
        let parameter = counts_towards_ban(v.location);
        // what a person types: parameters and fields, not cookies (which also come with
        // every request and would push the typed field out of the client's memory)
        let typed = parameter && !v.location.starts_with("cookie");
        let typing = typed && self.typing(v.location, v.normalised);
        if blocking {
            if let Some(c) = class {
                self.blocked.push((fp, c));
            }
            return;
        }
        // near-duplicate of any remembered payload; of one of the same class?
        let mut near = false;
        let mut same_class: Option<f64> = None;
        for r in &self.remembered {
            let s = fp.similarity(&r.fp);
            if s >= self.cfg.similarity {
                near = true;
                if class == Some(r.class) {
                    same_class = Some(same_class.map_or(s, |b| b.max(s)));
                }
            }
        }
        if !near {
            return;
        }
        if let (Some(similarity), Some(class)) = (same_class, class) {
            if score >= self.cfg.min_score {
                let better = self
                    .hit
                    .as_ref()
                    .is_none_or(|(h, _)| (score, similarity) > (h.score, h.similarity));
                if better {
                    let hit = Hit {
                        location: v.location.to_string(),
                        class,
                        score,
                        similarity,
                    };
                    self.hit = Some((hit, fp));
                }
                return;
            }
        }
        if parameter && !typing {
            let h = self.key.hash_one(v.normalised);
            if !self.counted.contains(&h) {
                self.counted.push(h);
                self.counted_at
                    .get_or_insert_with(|| v.location.to_string());
            }
        }
    }

    /// Whether `value` is a typing edit of the client's previous value at `location`; and
    /// remembers `value` as that parameter's last one.
    fn typing(&mut self, location: &str, value: &str) -> bool {
        let loc = self.key.hash_one(location);
        // without whitespace: the WAF collapses it, so typing a word after a space
        // would look like two characters inserted
        let mut value: String = value.chars().filter(|c| !c.is_whitespace()).collect();
        value.truncate(floor_char(&value, PREFIX));
        let typing = (self.typed_before.iter())
            .chain(&self.typed)
            .rev()
            .find(|(l, _)| *l == loc)
            .is_some_and(|(_, prev)| typing_edit(prev, &value));
        self.typed.retain(|(l, _)| *l != loc);
        self.typed.push((loc, value.into()));
        if self.typed.len() > TYPED {
            self.typed.remove(0);
        }
        typing
    }

    /// Whether the client had a WAF block within the window.
    pub fn had_blocks(&self) -> bool {
        !self.remembered.is_empty()
    }

    /// The near-duplicate to block the request for, if any.
    pub fn hit(&self) -> Option<&Hit> {
        self.hit.as_ref().map(|(h, _)| h)
    }
}

/// Settles one request's near-duplicates into its verdict, right after the WAF's own
/// signal (so it keeps the WAF's place in the raise order): blocks a suspicious one, and
/// when the client reached `ban_after`, blocks the request and bans the client through
/// `[bans]` (prevent mode; detect mode, or `waf` in `detect_layers`, only notes it).
pub(crate) fn apply(
    state: &State,
    c: &Compiled,
    verdict: &mut Verdict,
    m: Matcher<'_>,
    ip: IpAddr,
) {
    let metrics = &state.runtime.metrics;
    if let Some(h) = m.hit() {
        verdict.raise(Signal::new(
            Action::Block,
            Layer::Waf,
            format!(
                "waf:near_duplicate at {} ({} score {:.1}, similarity {:.2} to a blocked payload)",
                h.location,
                h.class.as_str(),
                h.score,
                h.similarity
            ),
        ));
        metrics.near_duplicate_blocks.fetch_add(1, Relaxed);
    }
    let (ban_after, window) = (m.cfg.ban_after, m.cfg.window_secs);
    let at = m.counted_at.clone().unwrap_or_default();
    let settled = state.learned.near_duplicates.settle(m, ip, Instant::now());
    metrics
        .near_duplicate_counted
        .fetch_add(settled.counted as u64, Relaxed);
    if !settled.ban {
        return;
    }
    let reason = format!("{ban_after} near-duplicates of a blocked payload within {window}s");
    verdict.raise(Signal::new(
        Action::Block,
        Layer::Waf,
        format!("waf:near_duplicate at {at} ({reason})"),
    ));
    metrics.near_duplicate_bans.fetch_add(1, Relaxed);
    // detect mode, or `waf` in `detect_layers`: the ban is only noted
    if !c.enforces(Layer::Waf) {
        verdict.note("near-duplicates: would ban");
    } else if let Some(d) =
        (c.bans).ban_offender(&state.learned.offenders, ip, &state.learned.intel, reason)
    {
        verdict.note(format!("banned for {}s", d.as_secs()));
    }
}

/// Whether `cur` is what typing makes of `prev` (both without whitespace, cut to their
/// first `PREFIX` bytes): text added or removed at the end, or one character inserted or
/// deleted anywhere. A replaced character, or two inserted in the middle, is not.
fn typing_edit(prev: &str, cur: &str) -> bool {
    if cur.starts_with(prev) || prev.starts_with(cur) {
        return true;
    }
    let (long, short) = if prev.len() > cur.len() {
        (prev, cur)
    } else {
        (cur, prev)
    };
    let common = long
        .char_indices()
        .zip(short.chars())
        .find(|((_, a), b)| a != b)
        .map_or(short.len(), |((i, _), _)| i);
    let mut rest = long[common..].chars();
    rest.next(); // the one inserted (or deleted) character
    rest.as_str() == &short[common..]
}

fn floor_char(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The path and headers repeat from request to request (a Referer on the same site, the
/// User-Agent), so they never count towards a ban; parameters, bodies and cookies do.
fn counts_towards_ban(location: &str) -> bool {
    location != "path" && !location.starts_with("header:")
}

/// What settling a request found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// Distinct near-duplicates newly counted.
    pub counted: usize,
    /// The client reached `ban_after`: ban it.
    pub ban: bool,
}

impl NearDuplicates {
    fn lock(&self, cap: usize) -> MutexGuard<'_, LruCache<IpAddr, Client>> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml: &str) -> NearDuplicateConfig {
        let c = crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n[waf.near_duplicate]\n{toml}"
        ))
        .unwrap();
        c.waf.near_duplicate
    }

    fn view<'a>(location: &'a str, v: &'a str, top: Option<(AttackClass, f64)>) -> ValueView<'a> {
        ValueView {
            location,
            normalised: v,
            top,
        }
    }

    fn sim(a: &str, b: &str) -> f64 {
        let k = RandomState::new();
        Fingerprint::of(&k, a)
            .unwrap()
            .similarity(&Fingerprint::of(&k, b).unwrap())
    }

    #[test]
    fn similarity_of_edits_and_unrelated_values() {
        assert_eq!(sim("127.0.0.1; id", "127.0.0.1; id"), 1.0);
        // small edits of a payload: the retry loop
        for (a, b) in [
            ("127.0.0.1; id", "127.0.0.1; i\\d"),
            ("127.0.0.1; id", "127.0.0.1; i\"\"d"),
            ("../../../etc/passwd", "./../.././../etc//passwd"),
            (
                "<img src=x onerror=alert(1)>",
                "<img/src=x onerror=alert(1)>",
            ),
            ("1 or 1=1", "1 or 1=1-- -"),
        ] {
            assert!(sim(a, b) >= 0.5, "{a} / {b}: {}", sim(a, b));
        }
        // different values
        for (a, b) in [
            ("1 or 1=1", "<script>alert(1)</script>"),
            ("red shoes size 42", "blue jacket, large"),
            ("O'Brien, Cork", "Smith-Jones, Leeds"),
            ("../../../etc/passwd", "/download/report.pdf"),
        ] {
            assert!(sim(a, b) < 0.5, "{a} / {b}: {}", sim(a, b));
        }
        // the estimate on long values stays close to the exact Jaccard
        let long = "lorem ipsum dolor sit amet, consectetur adipiscing elit ".repeat(4);
        let edited = long.replacen("dolor", "dolxr", 1);
        let s = sim(&long, &edited);
        assert!((0.7..=1.0).contains(&s), "{s}");
        assert!(Fingerprint::of(&RandomState::new(), "short").is_none());
    }

    #[test]
    fn suspicious_near_duplicate_of_a_blocked_payload_is_blocked() {
        let nd = NearDuplicates::default();
        let c = cfg("");
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = Instant::now();
        let cmdi = AttackClass::CommandInjection;
        // a client without blocks: nothing is remembered
        let mut m = nd.matcher(&c, 7.0, ip, t0);
        m.observe(&view("body:host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
        assert!(m.hit().is_none());
        assert_eq!(nd.settle(m, ip, t0), Settled::default());
        assert!(nd.is_empty());
        // blocked once
        let mut m = nd.matcher(&c, 7.0, ip, t0);
        m.observe(&view("body:host", "127.0.0.1; id", Some((cmdi, 10.0))));
        assert!(m.hit().is_none(), "the WAF blocks it already");
        nd.settle(m, ip, t0);
        // the edited payload, still suspicious in the same class: blocked
        let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(1));
        m.observe(&view("json.host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
        let h = m.hit().unwrap();
        assert_eq!((h.location.as_str(), h.class), ("json.host", cmdi));
        // suspicious, but in another class: not this payload
        let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(2));
        m.observe(&view(
            "body:host",
            "127.0.0.1; i\\d",
            Some((AttackClass::SqlInjection, 5.0)),
        ));
        assert!(m.hit().is_none());
        // another client, or after the window: nothing
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        let mut m = nd.matcher(&c, 7.0, other, t0);
        m.observe(&view("body:host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
        assert!(m.hit().is_none());
        let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(601));
        m.observe(&view("body:host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
        assert!(m.hit().is_none(), "forgotten after window_secs");
    }

    #[test]
    fn distinct_clean_variants_ban_resubmissions_do_not() {
        let nd = NearDuplicates::default();
        let c = cfg("ban_after = 3");
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = Instant::now();
        let sqli = AttackClass::SqlInjection;
        let mut m = nd.matcher(&c, 7.0, ip, t0);
        m.observe(&view("query:id", "1 or 1=1 -- comment", Some((sqli, 9.0))));
        nd.settle(m, ip, t0);
        let send = |v: &str, loc: &str, at: u64| {
            let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(at));
            m.observe(&view(loc, v, None));
            nd.settle(m, ip, t0 + Duration::from_secs(at))
        };
        // the same clean variant again and again counts once
        for at in 1..10 {
            assert!(!send("1 or 1=1 -- commenx", "query:id", at).ban);
        }
        // in the path or a header it never counts
        assert_eq!(send("1 or 1=1 -- commeny", "path", 10).counted, 0);
        assert_eq!(send("1 or 1=1 -- commenz", "header:referer", 10).counted, 0);
        // a weakly suspicious variant (below min_score) counts like a clean one
        let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(11));
        m.observe(&view("query:id", "1 or 1=1 -- commenq", Some((sqli, 3.0))));
        assert!(m.hit().is_none());
        assert_eq!(nd.settle(m, ip, t0 + Duration::from_secs(11)).counted, 1);
        // the third distinct variant bans, then counting starts again
        let s = send("1 or 1=1 -- commenw", "json.id", 12);
        assert!(s.ban, "{s:?}");
        assert!(!send("1 or 1=1 -- commenv", "query:id", 13).ban);
        // counted variants expire with the window
        let nd2 = NearDuplicates::default();
        let mut m = nd2.matcher(&c, 7.0, ip, t0);
        m.observe(&view("query:id", "1 or 1=1 -- comment", Some((sqli, 9.0))));
        nd2.settle(m, ip, t0);
        for (i, at) in [1u64, 400, 900].into_iter().enumerate() {
            let mut m = nd2.matcher(&c, 7.0, ip, t0 + Duration::from_secs(at));
            // the blocked payload is re-sent (blocked again: remembered anew) …
            m.observe(&view("query:id", "1 or 1=1 -- comment", Some((sqli, 9.0))));
            // … with a clean variant
            m.observe(&view("query:x", &format!("1 or 1=1 -- comme{i}t"), None));
            assert!(!nd2.settle(m, ip, t0 + Duration::from_secs(at)).ban);
        }
    }

    #[test]
    fn typing_edits() {
        for (prev, cur) in [
            ("where is the id tool", "where is the id tool o"), // typed at the end
            ("where is the id tool", "where is the id to"),     // backspace
            ("where is the id tool", "where is the d tool"),    // one deleted, mid-text
            ("where is the id tool", ""),                       // all of it
            ("where is the tool", "where iis the tool"),        // one inserted
            ("café crème brûlée", "café crèmes brûlée"),
            ("same", "same"),
        ] {
            assert!(typing_edit(prev, cur), "{prev:?} -> {cur:?}");
        }
        for (prev, cur) in [
            ("127.0.0.1; i$9d", "127.0.0.1; i$8d"), // a replaced character
            ("127.0.0.1; id", "127.0.0.1; i\\\\d"), // two inserted
            ("127.0.0.1; id", "127.0.0.1;${ifs}id"),
            ("1 or 1=1 -- comment", "1 or 1=1 -- commenx"),
            ("café crème", "cafe crème"),
        ] {
            assert!(!typing_edit(prev, cur), "{prev:?} -> {cur:?}");
        }
    }

    #[test]
    fn a_person_typing_after_a_false_positive_is_not_banned() {
        let nd = NearDuplicates::default();
        let c = cfg("ban_after = 3");
        let ip: IpAddr = "203.0.113.20".parse().unwrap();
        let t0 = Instant::now();
        let cmdi = AttackClass::CommandInjection;
        let send = |v: &str, top: Option<(AttackClass, f64)>, at: u64| {
            let now = t0 + Duration::from_secs(at);
            let mut m = nd.matcher(&c, 7.0, ip, now);
            m.observe(&view("query:q", v, top));
            m.observe(&view("query:page", "1", None));
            nd.settle(m, ip, now)
        };
        // a search box that sends every keystroke: blocked by mistake …
        let blocked = "error when my script calls /usr/bin/id on the build server";
        send(blocked, Some((cmdi, 9.0)), 0);
        // … the person selects the path and deletes it (one edit, counted) …
        let mut q = "error when my script calls  on the build server".to_string();
        assert_eq!(send(&q, None, 1).counted, 1);
        // … types a word in its place, one key at a time, fixes a typo, adds more at
        // the end and deletes some again: typing, never counted
        let at = q.find("  on").unwrap() + 1;
        for (i, ch) in "the id tool".chars().enumerate() {
            q.insert(at + i, ch);
            assert_eq!(send(&q, None, 2 + i as u64).counted, 0, "{q}");
        }
        q.insert(at + 3, 'x');
        assert_eq!(send(&q, None, 20).counted, 0, "{q}");
        q.remove(at + 3);
        assert_eq!(send(&q, None, 21).counted, 0, "{q}");
        for (i, ch) in " today please".chars().enumerate() {
            q.push(ch);
            assert!(!send(&q, None, 30 + i as u64).ban, "{q}");
        }
        for i in 0..8 {
            q.pop();
            assert!(!send(&q, None, 50 + i).ban, "{q}");
        }
        // an attacker's variants of a payload replace characters: they count, and ban
        let other: IpAddr = "203.0.113.21".parse().unwrap();
        let send = |v: &str, top: Option<(AttackClass, f64)>, at: u64| {
            let now = t0 + Duration::from_secs(at);
            let mut m = nd.matcher(&c, 7.0, other, now);
            m.observe(&view("body:host", v, top));
            nd.settle(m, other, now)
        };
        send("127.0.0.1; id", Some((cmdi, 10.0)), 0);
        assert_eq!(send("127.0.0.1; i$9d", None, 1).counted, 1);
        assert_eq!(send("127.0.0.1; i$8d", None, 2).counted, 1);
        assert!(send("127.0.0.1; i$7d", None, 3).ban);
    }

    #[test]
    fn cookies_dont_push_the_typed_field_out() {
        let nd = NearDuplicates::default();
        let c = cfg("ban_after = 2");
        let ip: IpAddr = "203.0.113.22".parse().unwrap();
        let t0 = Instant::now();
        let cmdi = AttackClass::CommandInjection;
        let send = |q: &str, top, at: u64| {
            let now = t0 + Duration::from_secs(at);
            let mut m = nd.matcher(&c, 7.0, ip, now);
            m.observe(&view("query:q", q, top));
            // every request also carries a session cookie, its name and its value
            m.observe(&view("cookie-name", "session_token", None));
            m.observe(&view("cookie:session_token", "a1b2c3d4e5f6a7b8", None));
            nd.settle(m, ip, now)
        };
        send("where is /usr/bin/id on the server", Some((cmdi, 9.0)), 0);
        let mut q = "where is  on the server".to_string();
        assert_eq!(send(&q, None, 1).counted, 1);
        for (i, ch) in "the id tool".chars().enumerate() {
            q.insert(9 + i, ch);
            assert!(!send(&q, None, 2 + i as u64).ban, "{q}");
        }
    }

    #[test]
    fn bounded_per_client_and_in_clients() {
        let nd = NearDuplicates::default();
        let c = cfg("remember = 2\nmax_clients = 3");
        let t0 = Instant::now();
        let xss = AttackClass::CrossSiteScripting;
        for i in 0..10u8 {
            let ip = IpAddr::from([198, 51, 100, i]);
            for j in 0..5 {
                let mut m = nd.matcher(&c, 7.0, ip, t0);
                m.observe(&view(
                    "query:q",
                    &format!("<script>alert({j})</script>"),
                    Some((xss, 9.0)),
                ));
                nd.settle(m, ip, t0);
            }
        }
        assert_eq!(nd.len(), 3);
        let g = nd.lock(3);
        assert!(g.iter().all(|(_, c)| c.blocked.len() == 2));
    }
}
