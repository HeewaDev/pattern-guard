//! The caps on tarpits and on requests at the sandbox: one slot is held for each.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;

use crate::observability::metrics::Metrics;

/// What a [`Slot`] is one of, counted on its gauge.
#[derive(Clone, Copy)]
pub(super) enum Gauge {
    /// `tarpit_max` tarpits.
    Tarpit,
    /// `shadow_max` requests at the sandbox.
    Shadow,
}

impl Gauge {
    fn of(self, m: &Metrics) -> &AtomicU64 {
        match self {
            Gauge::Tarpit => &m.tarpit_active,
            Gauge::Shadow => &m.shadow_active,
        }
    }
}

/// One of at most `max` answers in progress; given back when its body is done or dropped
/// (the client went away).
pub(super) struct Slot(Arc<Metrics>, Gauge);

impl Slot {
    pub(super) fn take(metrics: &Arc<Metrics>, gauge: Gauge, max: u32) -> Option<Self> {
        let g = gauge.of(metrics);
        let before = g.fetch_add(1, Relaxed);
        if before >= u64::from(max) {
            g.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Slot(metrics.clone(), gauge))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.1.of(&self.0).fetch_sub(1, Relaxed);
    }
}
