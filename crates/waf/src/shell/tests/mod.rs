//! The shell analyser's unit tests.

use super::*;

mod commands;
mod obfuscation;
mod wildcards;
mod windows;

fn score(s: &Shell, v: &str) -> f64 {
    s.scan(v).iter().map(|(_, w)| w).sum()
}
