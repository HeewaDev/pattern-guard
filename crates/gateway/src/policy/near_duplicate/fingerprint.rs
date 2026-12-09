//! A value's fingerprint: a bottom-k MinHash sketch of its character 3-grams, and the
//! similarity of two of them.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

use super::PREFIX;
use super::matcher::floor_char;

/// Hashes in a sketch.
const K: usize = 32;
/// Shorter values are not compared: `1` and `2` say nothing about each other.
const MIN_LEN: usize = 8;

/// A bottom-k MinHash sketch: the `K` smallest hashes of a value's character 3-grams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    hashes: [u32; K],
    len: u8,
}

impl Fingerprint {
    /// `None` for values shorter than `MIN_LEN` bytes.
    pub(super) fn of(key: &RandomState, value: &str) -> Option<Self> {
        let v = &value.as_bytes()[..floor_char(value, PREFIX)];
        if v.len() < MIN_LEN {
            return None;
        }
        // start and end markers, so the first and last characters weigh like the rest
        let padded: Vec<u8> = std::iter::once(2)
            .chain(v.iter().copied())
            .chain(std::iter::once(3))
            .collect();
        let mut all: Vec<u32> = padded
            .windows(3)
            .map(|w| key.hash_one([w[0], w[1], w[2]]) as u32)
            .collect();
        all.sort_unstable();
        all.dedup();
        let mut hashes = [0; K];
        let len = all.len().min(K);
        hashes[..len].copy_from_slice(&all[..len]);
        Some(Self {
            hashes,
            len: len as u8,
        })
    }

    fn hashes(&self) -> &[u32] {
        &self.hashes[..usize::from(self.len)]
    }

    /// Estimated Jaccard similarity: of the `k` smallest hashes of both sketches
    /// together, the share found in both (exact when both values have at most `K`
    /// distinct 3-grams).
    pub(super) fn similarity(&self, other: &Self) -> f64 {
        let (a, b) = (self.hashes(), other.hashes());
        let k = K.min(union_len(a, b));
        if k == 0 {
            return 0.0;
        }
        let (mut i, mut j, mut taken, mut both) = (0, 0, 0, 0);
        while taken < k {
            match (a.get(i), b.get(j)) {
                (Some(x), Some(y)) if x == y => {
                    both += 1;
                    i += 1;
                    j += 1;
                }
                (Some(x), Some(y)) if x < y => i += 1,
                (Some(_), Some(_)) => j += 1,
                (Some(_), None) => i += 1,
                (None, Some(_)) => j += 1,
                (None, None) => break,
            }
            taken += 1;
        }
        both as f64 / k as f64
    }
}

fn union_len(a: &[u32], b: &[u32]) -> usize {
    let (mut i, mut j, mut n) = (0, 0, 0);
    while i < a.len() || j < b.len() {
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x == y => {
                i += 1;
                j += 1;
            }
            (Some(x), Some(y)) if x < y => i += 1,
            (Some(_), Some(_)) | (None, Some(_)) => j += 1,
            (Some(_), None) => i += 1,
            (None, None) => break,
        }
        n += 1;
    }
    n
}
