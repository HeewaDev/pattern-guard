//! An injection campaign: a base payload, then mutations of it while it is blocked.

use std::collections::HashSet;

use super::bandit::Bandit;
use crate::Vuln;
use crate::attack::encode::{Attempt, render};
use crate::attack::mutate::{self, Op};
use crate::attack::{Probe, Target, Verdict, target};
use crate::rng::Rng;

pub(super) struct Injection {
    target: &'static Target,
    bases: &'static [&'static str],
    base: usize,
    tries_on_base: usize,
    per_base: usize,
    budget: usize,
    used: usize,
    seen: HashSet<Attempt>,
    last_ops: Vec<Op>,
    done: bool,
}

impl Injection {
    pub(super) fn new(v: Vuln, bases: &'static [&'static str]) -> Self {
        Injection {
            target: target(v),
            bases,
            base: 0,
            tries_on_base: 0,
            per_base: 8,
            budget: 50,
            used: 0,
            seen: HashSet::new(),
            last_ops: Vec::new(),
            done: false,
        }
    }

    fn next_base(&mut self) {
        self.base += 1;
        self.tries_on_base = 0;
    }

    pub(super) fn next(&mut self, rng: &mut Rng, bandit: &Bandit) -> Option<Probe> {
        loop {
            if self.done || self.used >= self.budget || self.base >= self.bases.len() {
                return None;
            }
            let plain = Attempt::plain(self.bases[self.base], self.target);
            let (attempt, ops) = if self.tries_on_base == 0 {
                (plain, Vec::new())
            } else {
                match self.mutated(&plain, rng, bandit) {
                    Some(x) => x,
                    None => {
                        self.next_base();
                        continue;
                    }
                }
            };
            self.seen.insert(attempt.clone());
            self.used += 1;
            self.tries_on_base += 1;
            let mut p = render(&attempt, self.target);
            p.label = format!(
                "{}: {:?} [{}{}]",
                self.target.vuln.as_str(),
                attempt.value,
                attempt.delivery.as_str(),
                ops.iter()
                    .flat_map(|o| [", ", o.as_str()])
                    .collect::<String>()
            );
            self.last_ops = ops;
            return Some(p);
        }
    }

    /// A new combination of mutations: one at first, more as the base keeps getting blocked.
    fn mutated(
        &self,
        plain: &Attempt,
        rng: &mut Rng,
        bandit: &Bandit,
    ) -> Option<(Attempt, Vec<Op>)> {
        let v = self.target.vuln;
        let ops: Vec<Op> = mutate::ALL
            .iter()
            .copied()
            .filter(|o| o.applies_to(v))
            .collect();
        let len = (1 + self.tries_on_base / 3).min(4);
        for _ in 0..40 {
            let mut a = plain.clone();
            let mut chain = Vec::new();
            let mut pool = ops.clone();
            while chain.len() < len && !pool.is_empty() {
                let w: Vec<f64> = pool.iter().map(|o| bandit.score(v, *o)).collect();
                let op = pool.remove(rng.weighted(&w));
                if op.apply(&mut a, rng) {
                    chain.push(op);
                    if let Some(g) = op.group() {
                        pool.retain(|o| o.group() != Some(g));
                    }
                }
            }
            if !chain.is_empty() && !self.seen.contains(&a) {
                return Some((a, chain));
            }
        }
        None
    }

    pub(super) fn feedback(&mut self, verdict: Verdict, bandit: &mut Bandit) {
        let v = self.target.vuln;
        match verdict {
            Verdict::Confirmed => {
                bandit.update(v, &self.last_ops, 2.0);
                self.done = true;
            }
            Verdict::Passed => {
                bandit.update(v, &self.last_ops, 0.5);
                // the plain payload got through and did nothing: it doesn't work here
                if self.last_ops.is_empty() || self.tries_on_base >= self.per_base {
                    self.next_base();
                }
            }
            Verdict::RateLimited(_) => {}
            _ => {
                bandit.update(v, &self.last_ops, 0.0);
                if self.tries_on_base >= self.per_base {
                    self.next_base();
                }
            }
        }
    }
}
