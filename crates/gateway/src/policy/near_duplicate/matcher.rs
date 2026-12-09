//! What one request showed: the values the WAF inspected, compared with what the client
//! had blocked, and typing edits recognised.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

use pattern_guard::waf::{AttackClass, ValueView};

use super::fingerprint::Fingerprint;
use super::{Hit, PREFIX, Remembered, TYPED};
use crate::config::NearDuplicateConfig;

/// What one request showed: built by [`NearDuplicates::matcher`], fed every value the WAF
/// inspects ([`Matcher::observe`]), then settled with [`NearDuplicates::settle`].
///
/// [`NearDuplicates::matcher`]: super::NearDuplicates::matcher
/// [`NearDuplicates::settle`]: super::NearDuplicates::settle
pub struct Matcher<'a> {
    pub(super) key: &'a RandomState,
    pub(super) cfg: &'a NearDuplicateConfig,
    pub(super) block_score: f64,
    pub(super) remembered: Vec<Remembered>,
    /// Values to remember: the ones the WAF blocks, and the near-duplicate hit.
    pub(super) blocked: Vec<(Fingerprint, AttackClass)>,
    pub(super) hit: Option<(Hit, Fingerprint)>,
    pub(super) counted: Vec<u64>,
    /// Where the first counted value was.
    pub(super) counted_at: Option<String>,
    /// The client's last values per parameter when the request came in, and the ones this
    /// request sent (to keep).
    pub(super) typed_before: Vec<(u64, Box<str>)>,
    pub(super) typed: Vec<(u64, Box<str>)>,
}

impl Matcher<'_> {
    /// One value the WAF inspected.
    pub fn observe(&mut self, v: &ValueView<'_>) {
        let (class, score) = match v.top {
            Some(t) => (Some(t.0), t.1),
            None => (None, 0.0),
        };
        let blocking = score >= self.block_score;
        // the usual case: a client without blocked payloads, a clean value
        if !blocking && self.remembered.is_empty() {
            return;
        }
        let Some(fp) = Fingerprint::of(self.key, v.normalised) else {
            return;
        };
        let parameter = counts_towards_ban(v.location);
        // what a person types: parameters and fields, not cookies (which also come with
        // every request and would push the typed field out of the client's memory)
        let typed = parameter && !v.location.starts_with("cookie");
        let typing = typed && self.typing(v.location, v.normalised);
        if blocking {
            if let Some(c) = class {
                self.blocked.push((fp, c));
            }
            return;
        }
        // near-duplicate of any remembered payload; of one of the same class?
        let mut near = false;
        let mut same_class: Option<f64> = None;
        for r in &self.remembered {
            let s = fp.similarity(&r.fp);
            if s >= self.cfg.similarity {
                near = true;
                if class == Some(r.class) {
                    same_class = Some(same_class.map_or(s, |b| b.max(s)));
                }
            }
        }
        if !near {
            return;
        }
        if let (Some(similarity), Some(class)) = (same_class, class) {
            if score >= self.cfg.min_score {
                let better = self
                    .hit
                    .as_ref()
                    .is_none_or(|(h, _)| (score, similarity) > (h.score, h.similarity));
                if better {
                    let hit = Hit {
                        location: v.location.to_string(),
                        class,
                        score,
                        similarity,
                    };
                    self.hit = Some((hit, fp));
                }
                return;
            }
        }
        if parameter && !typing {
            let h = self.key.hash_one(v.normalised);
            if !self.counted.contains(&h) {
                self.counted.push(h);
                self.counted_at
                    .get_or_insert_with(|| v.location.to_string());
            }
        }
    }

    /// Whether `value` is a typing edit of the client's previous value at `location`; and
    /// remembers `value` as that parameter's last one.
    fn typing(&mut self, location: &str, value: &str) -> bool {
        let loc = self.key.hash_one(location);
        // without whitespace: the WAF collapses it, so typing a word after a space
        // would look like two characters inserted
        let mut value: String = value.chars().filter(|c| !c.is_whitespace()).collect();
        value.truncate(floor_char(&value, PREFIX));
        let typing = (self.typed_before.iter())
            .chain(&self.typed)
            .rev()
            .find(|(l, _)| *l == loc)
            .is_some_and(|(_, prev)| typing_edit(prev, &value));
        self.typed.retain(|(l, _)| *l != loc);
        self.typed.push((loc, value.into()));
        if self.typed.len() > TYPED {
            self.typed.remove(0);
        }
        typing
    }

    /// Whether the client had a WAF block within the window.
    pub fn had_blocks(&self) -> bool {
        !self.remembered.is_empty()
    }

    /// The near-duplicate to block the request for, if any.
    pub fn hit(&self) -> Option<&Hit> {
        self.hit.as_ref().map(|(h, _)| h)
    }
}

/// Whether `cur` is what typing makes of `prev` (both without whitespace, cut to their
/// first `PREFIX` bytes): text added or removed at the end, or one character inserted or
/// deleted anywhere. A replaced character, or two inserted in the middle, is not.
pub(super) fn typing_edit(prev: &str, cur: &str) -> bool {
    if cur.starts_with(prev) || prev.starts_with(cur) {
        return true;
    }
    let (long, short) = if prev.len() > cur.len() {
        (prev, cur)
    } else {
        (cur, prev)
    };
    let common = long
        .char_indices()
        .zip(short.chars())
        .find(|((_, a), b)| a != b)
        .map_or(short.len(), |((i, _), _)| i);
    let mut rest = long[common..].chars();
    rest.next(); // the one inserted (or deleted) character
    rest.as_str() == &short[common..]
}

pub(super) fn floor_char(s: &str, i: usize) -> usize {
    let mut i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The path and headers repeat from request to request (a Referer on the same site, the
/// User-Agent), so they never count towards a ban; parameters, bodies and cookies do.
fn counts_towards_ban(location: &str) -> bool {
    location != "path" && !location.starts_with("header:")
}
