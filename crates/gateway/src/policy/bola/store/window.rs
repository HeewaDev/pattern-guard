//! One user's activity on one endpoint in the current window.

use std::collections::VecDeque;

use super::bloom::bloom_add;
use super::{RECENT_IDS, WINDOW_BITS};

/// One user's activity on one endpoint in the current window.
#[derive(Debug, Clone)]
pub struct Window {
    /// Unix second the window started.
    pub start: u64,
    /// The objects touched that weren't the user's own: a Bloom filter of
    /// [`WINDOW_BITS`] bits.
    pub(super) seen: Vec<u64>,
    /// Distinct objects touched that weren't the user's own (shared ones too).
    pub distinct: u32,
    /// Distinct objects neither owned nor shared.
    pub unowned: u32,
    /// The block hashes of the last [`RECENT_IDS`] unowned numeric ids, oldest first.
    pub(super) recent: VecDeque<[u64; 2]>,
    pub responses: u32,
    /// 403 and 404 answers.
    pub errors: u32,
    /// A signal fired, or a request was refused (blocked or challenged, enforced or not):
    /// this window stays out of the baseline.
    pub flagged: bool,
}

impl Window {
    pub(super) fn new(start: u64) -> Self {
        Self {
            start,
            seen: vec![0; WINDOW_BITS / 64],
            distinct: 0,
            unowned: 0,
            recent: VecDeque::new(),
            responses: 0,
            errors: 0,
            flagged: false,
        }
    }

    /// Records an access to an object that isn't the user's own; returns whether it is
    /// new in this window.
    pub fn touch(&mut self, object: u64) -> bool {
        if bloom_add(&mut self.seen, object) {
            return false;
        }
        self.distinct = self.distinct.saturating_add(1);
        true
    }

    /// Counts an unowned numeric id with its `blocks` (one per grid): returns how many of
    /// the last [`RECENT_IDS`] unowned numeric ids, this one included, share a block with
    /// it (the larger of the two grids).
    pub fn add_blocks(&mut self, blocks: [u64; 2]) -> u32 {
        let n = self.block_count(blocks) + 1;
        if self.recent.len() >= RECENT_IDS {
            self.recent.pop_front();
        }
        self.recent.push_back(blocks);
        n
    }

    /// Takes back the latest id counted with `blocks`.
    pub fn unblock(&mut self, blocks: [u64; 2]) {
        if let Some(i) = self.recent.iter().rposition(|b| *b == blocks) {
            self.recent.remove(i);
        }
    }

    /// How many of the remembered ids share a block with `blocks` (the larger of the two
    /// grids), without counting.
    pub fn block_count(&self, blocks: [u64; 2]) -> u32 {
        let on = |g: usize| self.recent.iter().filter(|b| b[g] == blocks[g]).count();
        on(0).max(on(1)) as u32
    }
}
