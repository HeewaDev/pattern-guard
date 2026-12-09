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

mod baseline;
mod bloom;
mod inner;
mod state;
#[cfg(test)]
mod tests;
mod window;

pub use baseline::{Baseline, Histogram};
pub use bloom::{Owned, bloom_bits};
pub use state::{BolaState, Counted, Limits};
pub use window::Window;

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
/// Windows folded into a baseline before it is used.
pub const MIN_BASELINE_WINDOWS: u64 = 30;
/// The level in use moves by at most one histogram bucket per this many seconds.
pub const MOVE_SECS: u64 = 3600;
/// Histogram buckets: 0, 1, 2, 3–4, 5–8, 9–16, 17–32, 33–64, 65+.
pub const BUCKETS: usize = 9;
pub const BUCKET_TOP: [u32; BUCKETS] = [0, 1, 2, 4, 8, 16, 32, 64, 128];

/// Response bytes all response readers together hold at once; beyond it, a response is
/// read only as far as it got (and counted in [`BolaState::unread`]).
pub const MAX_TEED_BYTES: usize = 64 * 1024 * 1024;
