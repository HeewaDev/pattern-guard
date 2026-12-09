//! Rates over decayed counters.

use super::decay::RATE_FLOOR;

/// How many seconds a decayed counter with time constant `tau` has effectively
/// integrated after `age` seconds (so young baselines are not under-estimated).
pub(super) fn effective_span(tau: f64, age: f64) -> f64 {
    (tau * (1.0 - (-age / tau).exp())).max(1.0)
}

pub(super) fn log_ratio(current_rate: f64, baseline_rate: f64) -> f64 {
    ((current_rate + RATE_FLOOR) / (baseline_rate + RATE_FLOOR))
        .ln()
        .clamp(0.0, 5.0)
}
