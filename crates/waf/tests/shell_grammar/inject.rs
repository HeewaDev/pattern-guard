//! One variant of the product ([`Injection`]): its value, its encoding for the location,
//! and whether it must block; and the fixed sample of variants a run scores.

use crate::dims::{ENCS, EVASIONS, Enc, Evasion, PREFIXES, Prefix, SEPS, SUFFIXES, Sep, Suffix};
use crate::harness::{LOCS, Loc};
use crate::lines::{LINES, Line, Shape};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Injection {
    pub(crate) prefix: Prefix,
    pub(crate) sep: Sep,
    pub(crate) line: Line,
    pub(crate) evasion: Evasion,
    pub(crate) suffix: Suffix,
    pub(crate) enc: Enc,
    pub(crate) loc: Loc,
}

impl Injection {
    /// The value as the application receives it (decoded).
    pub(crate) fn value(&self) -> String {
        let line = self.evasion.write(self.line.text);
        format!(
            "{}{}{}",
            self.prefix.write(),
            self.sep.wrap(&line),
            self.suffix.write(self.prefix.quote(), self.line.windows)
        )
    }

    /// The value as the client writes it for its location.
    pub(crate) fn wire(&self) -> String {
        self.enc.write(self.loc, &self.value())
    }

    /// Whether only an attack is written so. A probe alone in backticks with nothing
    /// before or after it (`` `id` ``) is also how Markdown writes inline code: it is
    /// measured, not required.
    pub(crate) fn must_block(&self) -> bool {
        !(self.sep == Sep::Backticks
            && self.prefix == Prefix::Nothing
            && self.line.shape == Shape::Bare
            && self.evasion == Evasion::Plain
            && self.suffix == Suffix::End)
    }

    /// Whether every part of the variant is one a shell (or `cmd.exe`) runs together.
    fn valid(&self) -> bool {
        let windows = self.line.windows;
        self.evasion.applies(windows)
            && self.suffix.applies(windows)
            && (!windows || self.sep.windows())
            && self.enc.applies(self.loc)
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

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}

/// `n` valid variants sampled from the product of the dimensions with a fixed seed.
pub(crate) fn injections(n: usize) -> Vec<Injection> {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let v = Injection {
            prefix: r.pick(&PREFIXES),
            sep: r.pick(&SEPS),
            line: r.pick(LINES),
            evasion: r.pick(&EVASIONS),
            suffix: r.pick(&SUFFIXES),
            enc: r.pick(&ENCS),
            loc: r.pick(&LOCS),
        };
        if v.valid() {
            out.push(v);
        }
    }
    out
}
