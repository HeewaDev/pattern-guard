//! An endpoint's normal level: a decayed histogram of per-window counts, and the level in
//! use.

use super::window::Window;
use super::{BUCKET_TOP, BUCKETS, MIN_BASELINE_WINDOWS, MOVE_SECS};

/// Per fold, older windows weigh this much less (a half-life of ~140 windows).
const DECAY: f64 = 0.995;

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

    pub(super) fn add(&mut self, v: u32) {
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
pub(super) fn step(level: u32, target: u32) -> u32 {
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
    pub(super) fn fold(&mut self, w: &Window, now: u64) {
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
