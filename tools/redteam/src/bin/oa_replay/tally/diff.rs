//! The difference between two runs' `--json`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{Counts, add, sorted};

/// What changed between an earlier `--json` (`old`) and this run's (`new`): totals, the
/// requests blocked now and not before (new false positives) and the reverse, by cause,
/// and every count that moved.
pub fn diff(old: &Value, new: &Value, top: usize) -> String {
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let n = |v: &Value, k: &str| v[k].as_u64().unwrap_or(0);
    let pct = |v: &Value| v["blocked_pct"].as_f64().unwrap_or(0.0);
    if old["run"]["dataset"] != new["run"]["dataset"] || n(old, "requests") != n(new, "requests") {
        line("note: the earlier run read other data; per-request changes are unreliable".into());
    }
    line(format!(
        "blocked {} -> {} ({:+}); {:.3} % -> {:.3} %; answered {} -> {}",
        n(old, "blocked"),
        n(new, "blocked"),
        n(new, "blocked") as i64 - n(old, "blocked") as i64,
        pct(old),
        pct(new),
        n(old, "answered"),
        n(new, "answered"),
    ));
    let requests = |v: &Value| -> BTreeMap<(String, u64), String> {
        let mut m = BTreeMap::new();
        if let Some(files) = v["blocked_requests"].as_object() {
            for (f, list) in files {
                for e in list.as_array().into_iter().flatten() {
                    let (Some(i), Some(c)) = (e[0].as_u64(), e[1].as_str()) else {
                        continue;
                    };
                    m.insert((f.clone(), i), c.to_string());
                }
            }
        }
        m
    };
    let (before, after) = (requests(old), requests(new));
    let keys = |m: &BTreeMap<(String, u64), String>| m.keys().cloned().collect::<BTreeSet<_>>();
    let (kb, ka) = (keys(&before), keys(&after));
    for (title, set, causes) in [
        (
            "blocked now, not before (new false positives)",
            ka.difference(&kb),
            &after,
        ),
        ("blocked before, not now", kb.difference(&ka), &before),
    ] {
        let set: Vec<&(String, u64)> = set.collect();
        line(format!("{title}: {}", set.len()));
        let mut by_cause = Counts::new();
        for k in &set {
            add(&mut by_cause, &causes[*k], 1);
        }
        for (c, v) in sorted(&by_cause).into_iter().take(top) {
            line(format!("    {v:>7}  {c}"));
        }
        for (f, i) in set.iter().take(5) {
            line(format!("      e.g. {f}#{i}"));
        }
    }
    for (title, key) in [
        ("class", "class"),
        ("location kind", "location_kind"),
        ("indicator sets", "indicator_sets"),
        ("locations", "locations"),
        ("causes", "causes"),
        ("refused before the WAF", "refused"),
        ("no answer", "no_answer"),
    ] {
        let empty = Map::new();
        let (o, w) = (
            old[key].as_object().unwrap_or(&empty),
            new[key].as_object().unwrap_or(&empty),
        );
        let mut rows: Vec<(String, u64, u64)> = (o.keys().chain(w.keys()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|k| {
                (
                    k.clone(),
                    o.get(k).and_then(Value::as_u64).unwrap_or(0),
                    w.get(k).and_then(Value::as_u64).unwrap_or(0),
                )
            })
            .filter(|(_, b, a)| a != b)
            .collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort_by(|x, y| {
            (y.2.abs_diff(y.1))
                .cmp(&x.2.abs_diff(x.1))
                .then(x.0.cmp(&y.0))
        });
        line(format!("{title} (before -> after):"));
        for (k, b, a) in rows.into_iter().take(top) {
            let tag = if b == 0 {
                "  NEW"
            } else if a == 0 {
                "  gone"
            } else {
                ""
            };
            line(format!(
                "    {b:>7} -> {a:>7} ({:+}){tag}  {k}",
                a as i64 - b as i64
            ));
        }
    }
    out
}
