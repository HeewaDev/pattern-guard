//! The time constants of the decayed counters, and the per-entry list sizes.

pub(super) const TAU_BURST: f64 = 10.0;
pub(super) const TAU_VOLUME: f64 = 300.0;
pub(super) const TAU_OUTCOME: f64 = 600.0;
pub(super) const TAU_OBJECTS: f64 = 600.0;
pub(super) const TAU_CLIENT: f64 = 300.0;
pub(super) const TAU_ROUTE_SHORT: f64 = 60.0;
pub(super) const TAU_FAIL_SHORT: f64 = 120.0;
/// Baselines follow quiet periods quickly but spikes only slowly, so an attack cannot
/// redefine "normal" within minutes (baseline poisoning) while real growth is absorbed.
pub(super) const TAU_BASE_DOWN: f64 = 600.0;
pub(super) const TAU_BASE_UP: f64 = 4.0 * 3600.0;
/// Requests in ~10 s that a single browser page load (html + XHR + images) can produce.
/// `actor_burst_excess` is zero below this, so a linear model can treat "bursty like a
/// page load" and "flood" differently instead of extrapolating one slope.
pub(super) const BROWSER_BURST: f64 = 30.0;
/// Smoothing for rate ratios: one request per minute.
pub(super) const RATE_FLOOR: f64 = 1.0 / 60.0;

/// Per-entry list sizes (also re-applied when a snapshot is restored).
pub(super) const ACTOR_ROUTES: usize = 16;
pub(super) const ACTOR_ROUTE_OUTCOMES: usize = 8;
pub(super) const ACTOR_IDS: usize = 32;
pub(super) const CLIENT_ROUTES: usize = 32;
pub(super) const CLIENT_IDS: usize = 64;
