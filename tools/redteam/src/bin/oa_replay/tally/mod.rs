//! The counts of a replay, in the notions of `tools/eval/openappsec/causes.py` and
//! `summarise.py`, and their report, JSON form and difference to an earlier run.

mod diff;
mod location;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use pattern_guard::waf::Finding;
use serde_json::{Map, Value, json};

pub use diff::diff;
pub use location::{digits_as_n, location, location_key};

/// Counts by name.
pub type Counts = BTreeMap<String, u64>;

/// One example request for `--show`.
#[derive(Debug, Clone)]
pub struct Example {
    pub file: String,
    pub index: u64,
    pub method: String,
    pub target: String,
    /// What the strongest finding (or the refusal) says.
    pub what: String,
    /// The value the WAF read there (decoded and lower-cased), or the refused target.
    pub value: String,
}

/// Everything counted in a replay (or in one file of it; [`Tally::merge`] adds them up).
#[derive(Debug, Default)]
pub struct Tally {
    pub files: u64,
    pub files_with_block: u64,
    pub requests: u64,
    /// Requests that got no answer (status 0), by why: left out of the rates.
    pub no_answer: Counts,
    /// Requests whose fate the replay doesn't model, by what: left out too.
    pub not_modelled: Counts,
    pub answered: u64,
    /// Answered with a status other than 403 before the WAF, by status and why.
    pub refused: Counts,
    /// WAF blocks (status 403): the project's "blocked".
    pub blocked: u64,
    /// Per method: answered, blocked.
    pub methods: BTreeMap<String, [u64; 2]>,
    // the strongest finding of each WAF block
    pub class: Counts,
    pub indicator_sets: Counts,
    pub indicators: Counts,
    pub location_kind: Counts,
    pub locations: Counts,
    pub causes: Counts,
    /// Per file, the blocked requests' indexes and causes (`class | indicators | location`).
    pub blocked_requests: BTreeMap<String, Vec<(u64, String)>>,
    /// Per file, `--show`'s examples.
    pub examples: BTreeMap<String, Vec<Example>>,
}

fn add(c: &mut Counts, k: &str, n: u64) {
    *c.entry(k.to_string()).or_default() += n;
}

impl Tally {
    pub fn no_answer(&mut self, why: &str) {
        self.requests += 1;
        add(&mut self.no_answer, why, 1);
    }

    pub fn not_modelled(&mut self, what: &str) {
        self.requests += 1;
        add(&mut self.not_modelled, what, 1);
    }

    fn answered(&mut self, method: &str, blocked: bool) {
        self.requests += 1;
        self.answered += 1;
        let m = self.methods.entry(method.to_string()).or_default();
        m[0] += 1;
        if blocked {
            m[1] += 1;
            self.blocked += 1;
        }
    }

    pub fn refused(&mut self, method: &str, status: u16, why: &str) {
        self.answered(method, false);
        add(&mut self.refused, &format!("{status} {why}"), 1);
    }

    pub fn passed(&mut self, method: &str) {
        self.answered(method, false);
    }

    /// A WAF block of request `index` of `file`, attributed to `top`.
    pub fn block(&mut self, file: &str, index: u64, method: &str, top: &Finding) {
        self.answered(method, true);
        let (kind, _) = location(&top.location);
        let mut inds: Vec<&str> = top.indicators.clone();
        inds.sort_unstable();
        let set = if inds.is_empty() {
            "-".to_string()
        } else {
            inds.join("+")
        };
        let class = top.class.as_str();
        add(&mut self.class, class, 1);
        add(&mut self.indicator_sets, &set, 1);
        for i in &top.indicators {
            add(&mut self.indicators, i, 1);
        }
        add(&mut self.location_kind, &kind, 1);
        add(&mut self.locations, &location_key(&top.location), 1);
        add(&mut self.causes, &format!("{class} | {set} | {kind}"), 1);
        let cause = format!("{class} | {set} | {}", location_key(&top.location));
        (self.blocked_requests.entry(file.to_string()).or_default()).push((index, cause));
    }

    pub fn merge(&mut self, o: Tally) {
        self.files += o.files;
        self.files_with_block += o.files_with_block;
        self.requests += o.requests;
        self.answered += o.answered;
        self.blocked += o.blocked;
        for (mine, theirs) in [
            (&mut self.no_answer, o.no_answer),
            (&mut self.not_modelled, o.not_modelled),
            (&mut self.refused, o.refused),
            (&mut self.class, o.class),
            (&mut self.indicator_sets, o.indicator_sets),
            (&mut self.indicators, o.indicators),
            (&mut self.location_kind, o.location_kind),
            (&mut self.locations, o.locations),
            (&mut self.causes, o.causes),
        ] {
            for (k, v) in theirs {
                *mine.entry(k).or_default() += v;
            }
        }
        for (k, v) in o.methods {
            let m = self.methods.entry(k).or_default();
            m[0] += v[0];
            m[1] += v[1];
        }
        self.blocked_requests.extend(o.blocked_requests);
        self.examples.extend(o.examples);
    }

    pub fn blocked_pct(&self) -> f64 {
        if self.answered == 0 {
            0.0
        } else {
            100.0 * self.blocked as f64 / self.answered as f64
        }
    }

    /// The counts as JSON (`--json`), with the run's identity in `run`.
    pub fn to_json(&self, run: Value) -> Value {
        let counts =
            |c: &Counts| Value::Object(c.iter().map(|(k, v)| (k.clone(), json!(v))).collect());
        let methods: Map<String, Value> = (self.methods.iter())
            .map(|(k, v)| (k.clone(), json!({"answered": v[0], "blocked": v[1]})))
            .collect();
        let blocked: Map<String, Value> = (self.blocked_requests.iter())
            .map(|(f, v)| (f.clone(), v.iter().map(|(i, c)| json!([i, c])).collect()))
            .collect();
        json!({
            "run": run,
            "files": self.files,
            "files_with_block": self.files_with_block,
            "requests": self.requests,
            "no_answer": counts(&self.no_answer),
            "not_modelled": counts(&self.not_modelled),
            "answered": self.answered,
            "refused": counts(&self.refused),
            "blocked": self.blocked,
            "blocked_pct": (self.blocked_pct() * 1000.0).round() / 1000.0,
            "method": methods,
            "class": counts(&self.class),
            "indicator_sets": counts(&self.indicator_sets),
            "indicators": counts(&self.indicators),
            "location_kind": counts(&self.location_kind),
            "locations": counts(&self.locations),
            "causes": counts(&self.causes),
            "blocked_requests": blocked,
        })
    }

    /// The summary, `causes.py`-style.
    pub fn report(&self, top: usize) -> String {
        let mut out = String::new();
        let mut line = |s: String| {
            out.push_str(&s);
            out.push('\n');
        };
        let inline = |c: &Counts, n: usize| {
            (sorted(c).into_iter().take(n))
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let gone: u64 =
            self.no_answer.values().sum::<u64>() + self.not_modelled.values().sum::<u64>();
        line(format!(
            "requests {} in {} files; not answered {gone}; answered {}",
            self.requests, self.files, self.answered
        ));
        if !self.no_answer.is_empty() {
            line(format!(
                "  no answer (status 0, left out): {}",
                inline(&self.no_answer, 20)
            ));
        }
        if !self.not_modelled.is_empty() {
            line(format!(
                "  not modelled (left out): {}",
                inline(&self.not_modelled, 20)
            ));
        }
        let refused: u64 = self.refused.values().sum();
        line(format!(
            "refused before the WAF with another status (counted as passed): {refused}{}",
            if refused > 0 {
                format!(" ({})", inline(&self.refused, 20))
            } else {
                String::new()
            }
        ));
        line(format!(
            "WAF blocks (403): {} of {} answered = {:.3} %; files with a block: {} of {}",
            self.blocked,
            self.answered,
            self.blocked_pct(),
            self.files_with_block,
            self.files
        ));
        let methods: Vec<String> = (self.methods.iter())
            .map(|(m, v)| format!("{m} {}/{}", v[1], v[0]))
            .collect();
        line(format!(
            "  by method (blocked/answered): {}",
            methods.join(", ")
        ));
        line(format!(
            "  by class (strongest finding): {}",
            inline(&self.class, 30)
        ));
        line(format!(
            "  by location kind: {}",
            inline(&self.location_kind, 20)
        ));
        for (title, c) in [
            ("indicator sets", &self.indicator_sets),
            ("indicators", &self.indicators),
            ("locations", &self.locations),
            ("causes (class | indicators | location kind)", &self.causes),
        ] {
            line(format!("  top {title}:"));
            for (k, v) in sorted(c).into_iter().take(top) {
                line(format!("    {v:>7}  {k}"));
            }
        }
        out
    }
}

/// Counts from the largest, then by name.
fn sorted(c: &Counts) -> Vec<(&String, u64)> {
    let mut v: Vec<(&String, u64)> = c.iter().map(|(k, v)| (k, *v)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v
}
