//! Random letter case, for SQL keywords and HTML names.

use crate::rng::Rng;

pub(super) fn random_case(w: &str, rng: &mut Rng) -> String {
    let s: String = w
        .chars()
        .map(|c| {
            if rng.chance(0.5) {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    if s == w { w.to_ascii_uppercase() } else { s }
}
