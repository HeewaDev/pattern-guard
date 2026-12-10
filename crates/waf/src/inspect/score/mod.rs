//! One window of a value scored: the decodings tried (`variants.rs`), the indicators run on
//! them (`matches.rs`), the word lists and analysers (`analysers.rs`), and what a value's
//! location changes (`context.rs`). Each class sums the weights of its indicators, capped
//! at 10.

use std::collections::BTreeMap;

use super::limits::{MAX_VALUES, SAMPLE_BYTES};
use super::scan::Scan;
use super::text::truncate;
use super::{Finding, Inspector, ValueView};
use crate::decode::decode;
use crate::indicators::AttackClass;
use crate::java_serial::Streams;
use variants::Variants;

mod analysers;
mod context;
mod matches;
mod noise;
mod variants;

impl Inspector {
    /// Scores one value of at most about `WINDOW` bytes (of the whole value `java` reads);
    /// each counts against the request's value budget.
    pub(super) fn score_window(
        &self,
        scan: &Scan,
        location: &str,
        raw: &str,
        form: bool,
        jndi_only: bool,
        java: &Streams,
    ) -> Option<Finding> {
        if raw.is_empty() {
            return None;
        }
        let n = scan.values.get();
        if n >= MAX_VALUES {
            scan.limited.set(true);
            return None;
        }
        scan.values.set(n + 1);
        // User-Agent locale tokens: `; id;` is Indonesian in UC Browser and BlackBerry
        // agents, not a chained `id` command
        let ua_cleaned;
        let raw = if location == "header:user-agent" {
            ua_cleaned = self.ua_locale.replace_all(raw, "$1$2$3");
            ua_cleaned.as_ref()
        } else {
            raw
        };
        let decoded = decode(raw, form);
        let mut scores: BTreeMap<AttackClass, (f64, Vec<&'static str>)> = BTreeMap::new();
        let excluding = !scan.exclusions.is_empty();
        let mut add = |class, name, w| {
            if excluding && scan.excluded(location, name, class) {
                return;
            }
            let e = scores.entry(class).or_insert((0.0, Vec::new()));
            if !e.1.contains(&name) {
                e.0 += w;
                e.1.push(name);
            }
        };

        // the decodings tried, then the indicators, word lists and analysers run on them
        let found = self.variants(raw, form, decoded, &mut add);
        self.match_indicators(scan, location, &found, jndi_only, java, &mut add);
        self.match_word_lists(location, &found, jndi_only, &mut add);
        if !jndi_only {
            self.analyse(scan, location, raw, &found, &mut add);
        }
        let Variants { decoded, .. } = found;

        let top = scores.into_iter().max_by(|a, b| a.1.0.total_cmp(&b.1.0));
        if let Some(observe) = &scan.observer {
            (observe.borrow_mut())(&ValueView {
                location,
                normalised: &decoded,
                top: top.as_ref().map(|(c, (s, _))| (*c, s.min(10.0))),
            });
        }
        let (class, (score, inds)) = top?;
        let score = score.min(10.0);
        if score < self.min_score {
            return None;
        }
        Some(Finding {
            class,
            score,
            location: location.to_string(),
            indicators: inds,
            sample: truncate(&decoded, SAMPLE_BYTES).to_string(),
        })
    }
}
