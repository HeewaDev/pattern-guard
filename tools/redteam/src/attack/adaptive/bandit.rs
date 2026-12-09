//! A bandit over the mutation operators, per vulnerability class.

use std::collections::HashMap;

use crate::Vuln;
use crate::attack::mutate::Op;

/// Mutation statistics per class: reward (2 confirmed, 0.5 passed but did nothing, 0
/// stopped) and tries.
#[derive(Default)]
pub(super) struct Bandit {
    arms: HashMap<(Vuln, Op), (f64, f64)>,
}

impl Bandit {
    pub(super) fn score(&self, v: Vuln, op: Op) -> f64 {
        let (r, n) = self.arms.get(&(v, op)).copied().unwrap_or((0.0, 0.0));
        op.prior() * (r + 1.0) / (n + 2.0)
    }

    pub(super) fn update(&mut self, v: Vuln, ops: &[Op], reward: f64) {
        for op in ops {
            let e = self.arms.entry((v, *op)).or_insert((0.0, 0.0));
            e.0 += reward;
            e.1 += 1.0;
        }
    }
}
