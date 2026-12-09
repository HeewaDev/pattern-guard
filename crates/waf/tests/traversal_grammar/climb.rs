//! One variant of the product ([`Climb`]): its payload and whether it must block; and
//! the fixed sample of variants a run scores.

use crate::dims::{
    DEPTHS, ENCS, Enc, Kind, SEPS, STARTS, STEPS, SUFFIXES, Scope, Sep, Start, Step, Suffix,
};
use crate::harness::{LOCS, Loc};
use crate::values::TARGETS;

#[derive(Clone, Debug)]
pub(crate) struct Climb {
    pub(crate) enc: Enc,
    pub(crate) scope: Scope,
    pub(crate) sep: Sep,
    pub(crate) step: Step,
    pub(crate) start: Start,
    pub(crate) depth: usize,
    pub(crate) kind: Kind,
    pub(crate) target: &'static str,
    pub(crate) suffix: Suffix,
    pub(crate) loc: Loc,
}

impl Climb {
    pub(crate) fn payload(&self) -> String {
        let enc_climb = |s: &str| self.enc.all(s);
        let enc_target = |s: &str| match self.scope {
            Scope::Whole => self.enc.all(s),
            Scope::Climb => s.to_string(),
        };
        let mut out = enc_target(&self.start.write(self.sep.target()));
        for i in 0..self.depth + self.start.levels() {
            out.push_str(&enc_climb(&self.step.write(self.sep.step(i))));
        }
        out.push_str(&enc_target(&self.target.replace('/', self.sep.target())));
        out.push_str(self.suffix.write());
        out
    }

    /// Whether this variant can only be an attack: a sensitive target, a deep climb,
    /// hidden dots, a filter-bypass step, or a NUL or stream suffix. Otherwise it is a
    /// short plain climb to an ordinary file, as relative links are.
    pub(crate) fn must_block(&self) -> bool {
        matches!(self.kind, Kind::Unix | Kind::Windows | Kind::App)
            || self.depth >= 4
            || self.enc.disguised()
            || self.step.bypass()
            || matches!(self.suffix, Suffix::Nul | Suffix::NulExt | Suffix::Stream)
    }
}

/// xorshift64: a fixed sample of the product, the same on every run
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    pub(crate) fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}

pub(crate) fn climbs(n: usize) -> Vec<Climb> {
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    (0..n)
        .map(|_| {
            let (kind, target) = r.pick(TARGETS);
            Climb {
                enc: r.pick(&ENCS),
                scope: r.pick(&[Scope::Climb, Scope::Whole]),
                sep: r.pick(&SEPS),
                step: r.pick(&STEPS),
                start: r.pick(&STARTS),
                depth: r.pick(&DEPTHS),
                kind,
                target,
                suffix: r.pick(&SUFFIXES),
                loc: r.pick(&LOCS),
            }
        })
        .collect()
}
