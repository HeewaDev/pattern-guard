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
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use lru::LruCache;
use pattern_guard::waf::AttackClass;

use crate::proxy::{Action, Layer, Signal, Verdict};
use crate::state::{Compiled, State};

mod clients;
mod fingerprint;
mod matcher;
#[cfg(test)]
mod tests;

pub use fingerprint::Fingerprint;
pub use matcher::Matcher;

/// Bytes of a normalised value that are fingerprinted (its start).
const PREFIX: usize = 256;
/// Parameters per client whose last value is kept to recognise typing.
const TYPED: usize = 4;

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

/// What settling a request found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settled {
    /// Distinct near-duplicates newly counted.
    pub counted: usize,
    /// The client reached `ban_after`: ban it.
    pub ban: bool,
}
