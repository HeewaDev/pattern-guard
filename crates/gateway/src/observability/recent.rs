//! The latest decisions that weren't a plain allow (blocks, challenges, delays, and in
//! detect mode what would have been), for the admin port's `/events` and its UI: their
//! decision-log lines, in memory, at most [`KEPT`] (each line is bounded, see
//! `proxy/decision_log.rs`). Pushing takes a short lock and never waits on I/O.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

/// Lines kept.
pub const KEPT: usize = 500;

#[derive(Default)]
pub struct Recent(Mutex<VecDeque<Box<str>>>);

impl Recent {
    pub fn push(&self, line: &str) {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() >= KEPT {
            g.pop_front();
        }
        g.push_back(line.into());
    }

    /// `{"events": [...]}`, newest first, at most `limit`.
    pub fn json(&self, limit: usize) -> String {
        let g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let lines: Vec<&str> = g.iter().rev().take(limit).map(|l| &**l).collect();
        format!("{{\"events\":[{}]}}", lines.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newest_first_and_bounded() {
        let r = Recent::default();
        for n in 0..KEPT + 10 {
            r.push(&format!("{{\"n\":{n}}}"));
        }
        let v: serde_json::Value = serde_json::from_str(&r.json(3)).unwrap();
        let n: Vec<u64> = (v["events"].as_array().unwrap().iter())
            .map(|e| e["n"].as_u64().unwrap())
            .collect();
        assert_eq!(n, [509, 508, 507]);
        let all: serde_json::Value = serde_json::from_str(&r.json(usize::MAX)).unwrap();
        assert_eq!(all["events"].as_array().unwrap().len(), KEPT);
        assert_eq!(Recent::default().json(10), r#"{"events":[]}"#);
    }
}
