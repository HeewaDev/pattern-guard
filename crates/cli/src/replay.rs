//! `pattern-guard replay`: run an access log through the guard and the WAF and report,
//! per layer, what they would stop: the false positives to fix before a site enforces.
//!
//! An access log holds the method, the target (path and query) and the User-Agent, not
//! the headers or the body: the WAF sees what it can of a request, so it reports fewer
//! findings than the gateway would (bodies, cookies) and none of the gateway's other
//! layers (rate limits, bans, protocol). `--no-waf` replays the behavioural engine only.
//!
//! `--export FILE` writes every stopped request not labelled abusive (on an unlabelled
//! log: every stopped request) as a JSON line to review before enforcing: when, who,
//! the request, which layer stopped it and why, and for a WAF finding the
//! `[[waf.exclusions]]` entry that would leave it out.

use std::collections::HashMap;
use std::io::Write;

use pattern_guard::waf::{Finding, HttpRequest, Inspector};
use pattern_guard::{Decision, Guard, Model};

use crate::BoxErr;
use crate::args::{for_each_record, format_flag, load_config, parse_flags, pct};

/// The gateway's default scores (`[waf] block_score`, `log_score`).
const WAF_BLOCK: f64 = 7.0;
const WAF_LOG: f64 = 4.0;

#[derive(Default)]
struct Bucket {
    label: Option<bool>,
    total: usize,
    stopped: usize,
    blocked: usize,
    /// Blocked by the WAF.
    waf: usize,
    actors: HashMap<String, bool>,
}

/// One layer's count, overall and on labelled records.
#[derive(Default)]
struct Layer {
    stopped: usize,
    legit: usize,
    attack: usize,
}

impl Layer {
    fn add(&mut self, stopped: bool, label: Option<bool>) {
        if stopped {
            self.stopped += 1;
            match label {
                Some(false) => self.legit += 1,
                Some(true) => self.attack += 1,
                None => {}
            }
        }
    }
}

#[derive(Default)]
struct ActorAgg {
    total: usize,
    stopped: usize,
    reasons: HashMap<String, usize>,
}

pub(crate) fn replay(args: &[String]) -> Result<(), BoxErr> {
    let f = parse_flags(
        args,
        &["--config", "--model", "--format", "--top", "--export"],
        &["--no-waf"],
    )?;
    let waf = (!f.switches.iter().any(|s| s == "--no-waf")).then(Inspector::new);
    let [log] = f.positional.as_slice() else {
        return Err("replay: expected exactly one LOG argument (use '-' for stdin)".into());
    };
    let mut guard = Guard::new(load_config(f.values.get("--config"))?)?;
    if let Some(m) = f.values.get("--model") {
        guard = guard.with_model(Model::load(m)?);
    }
    let top: usize = f
        .values
        .get("--top")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(10);

    let mut export = match f.values.get("--export") {
        Some(p) => Some((
            p.clone(),
            std::io::BufWriter::new(
                std::fs::File::create(p).map_err(|e| format!("--export {p}: {e}"))?,
            ),
        )),
        None => None,
    };
    let (mut exported, mut export_err) = (0usize, None::<std::io::Error>);

    let mut decisions: HashMap<&'static str, usize> = HashMap::new();
    let mut buckets: HashMap<String, Bucket> = HashMap::new();
    let mut actors: HashMap<String, ActorAgg> = HashMap::new();
    let (mut total, mut first, mut last) = (0usize, f64::INFINITY, f64::NEG_INFINITY);
    let mut labelled = false;
    let (mut ml_layer, mut waf_layer, mut either) =
        (Layer::default(), Layer::default(), Layer::default());
    let (mut legit_total, mut attack_total) = (0usize, 0usize);
    // WAF findings that would block, by class and location (legitimate records first,
    // when labelled: those are the false positives to fix)
    let mut waf_hits: HashMap<(bool, String), usize> = HashMap::new();

    for_each_record(log, format_flag(&f)?, |r| {
        let a = guard.assess(&r.event);
        if let Some(s) = r.status {
            guard.observe_response(&r.event, s);
        }
        total += 1;
        let ts = r.event.unix_secs();
        first = first.min(ts);
        last = last.max(ts);
        *decisions.entry(a.decision.label()).or_default() += 1;
        let ml_stopped = a.decision.is_mitigation();
        // the WAF on what a log line holds: method, path and query, User-Agent
        let waf_block = waf.as_ref().and_then(|w| {
            let headers: Vec<(String, String)> = (r.event.user_agent.iter())
                .map(|ua| ("user-agent".to_string(), ua.clone()))
                .collect();
            let req = HttpRequest {
                path_and_query: &r.event.target,
                headers: &headers,
                content_type: None,
                body: b"",
            };
            let found = w.inspect(&req).findings;
            found
                .into_iter()
                .filter(|f| f.score >= WAF_LOG)
                .max_by(|a, b| a.score.total_cmp(&b.score))
                .filter(|top| top.score >= WAF_BLOCK)
        });
        let waf_top: Option<Finding> = waf_block;
        let waf_block =
            (waf_top.as_ref()).map(|t| format!("{} at {}", t.class.as_str(), t.location));
        if let Some(hit) = &waf_block {
            *waf_hits
                .entry((r.label != Some(false), hit.clone()))
                .or_default() += 1;
        }
        let stopped = ml_stopped || waf_block.is_some();
        if let (Some((_, out)), true, true) = (export.as_mut(), stopped, r.label != Some(true)) {
            let line = export_line(&r, &a, ml_stopped, waf_top.as_ref());
            if let Err(e) = writeln!(out, "{line}") {
                export_err.get_or_insert(e);
            }
            exported += 1;
        }
        let blocked = matches!(a.decision, Decision::Block) || waf_block.is_some();
        ml_layer.add(ml_stopped, r.label);
        waf_layer.add(waf_block.is_some(), r.label);
        either.add(stopped, r.label);
        match r.label {
            Some(false) => legit_total += 1,
            Some(true) => attack_total += 1,
            None => {}
        }

        let agg = actors.entry(r.event.actor.clone()).or_default();
        agg.total += 1;
        if stopped {
            agg.stopped += 1;
            for reason in a.reasons.iter().take(2) {
                *agg.reasons.entry(reason.to_string()).or_default() += 1;
            }
            if let Some(hit) = &waf_block {
                *agg.reasons.entry(format!("waf:{hit}")).or_default() += 1;
            }
        }

        if r.label.is_some() || r.scenario.is_some() {
            labelled |= r.label.is_some();
            let key = r.scenario.clone().unwrap_or_else(|| match r.label {
                Some(true) => "labelled abusive".into(),
                Some(false) => "labelled legitimate".into(),
                None => "unlabelled".into(),
            });
            let b = buckets.entry(key).or_default();
            b.label = r.label.or(b.label);
            b.total += 1;
            b.stopped += stopped as usize;
            b.blocked += blocked as usize;
            b.waf += waf_block.is_some() as usize;
            let e = b.actors.entry(r.event.actor.clone()).or_default();
            *e |= stopped;
        }
    })?;

    if let Some((path, mut out)) = export {
        if let Some(e) = export_err {
            return Err(format!("--export {path}: {e}").into());
        }
        out.flush().map_err(|e| format!("--export {path}: {e}"))?;
        eprintln!("exported {exported} stopped requests (not labelled abusive) to {path}");
    }
    if total == 0 {
        return Err("no records".into());
    }
    println!(
        "Replayed {} requests from {} actors over {:.1} min  (model: {})",
        total,
        actors.len(),
        (last - first) / 60.0,
        guard.model().description
    );
    print!("Decisions:");
    for d in ["allow", "warn", "delay", "challenge", "block"] {
        let n = decisions.get(d).copied().unwrap_or(0);
        if n > 0 || d != "challenge" {
            print!("  {d} {:.1}%", pct(n, total));
        }
    }
    println!("\n");

    // per layer: what each would stop on its own (a request may be stopped by both)
    println!(
        "{:<12} {:>9} {:>9}{}",
        "layer",
        "stopped",
        "of all",
        if labelled {
            "   legitimate stopped (false positives)   attacks stopped"
        } else {
            ""
        }
    );
    let rows = [
        ("behaviour", &ml_layer),
        ("waf", &waf_layer),
        ("either", &either),
    ];
    for (name, l) in rows {
        if name == "waf" && waf.is_none() {
            continue;
        }
        print!(
            "{:<12} {:>9} {:>8.2}%",
            name,
            l.stopped,
            pct(l.stopped, total)
        );
        if labelled {
            print!(
                "   {:>7} of {:<7} ({:>6.3}%)          {:>7} of {:<7} ({:.1}%)",
                l.legit,
                legit_total,
                pct(l.legit, legit_total),
                l.attack,
                attack_total,
                pct(l.attack, attack_total)
            );
        }
        println!();
    }
    if waf.is_some() {
        println!(
            "(the WAF sees what a log line holds: method, path and query, User-Agent; block score {WAF_BLOCK})"
        );
    }
    if !waf_hits.is_empty() && top > 0 {
        let mut hits: Vec<_> = waf_hits.iter().collect();
        // legitimate records first (false positives), then by count
        hits.sort_by(|a, b| a.0.0.cmp(&b.0.0).then(b.1.cmp(a.1)));
        println!(
            "\nWAF blocks by class and location{}:",
            if labelled {
                " (legitimate records first: the false positives to fix)"
            } else {
                " (review them: real users here are false positives)"
            }
        );
        for ((attack, hit), n) in hits.into_iter().take(top) {
            let tag = if !labelled {
                ""
            } else if *attack {
                "attack"
            } else {
                "LEGIT "
            };
            println!("  {tag:<6} {n:>7}  {hit}");
        }
    }
    println!();

    if !buckets.is_empty() {
        let mut rows: Vec<_> = buckets.iter().collect();
        rows.sort_by(|a, b| a.1.label.cmp(&b.1.label).then(a.0.cmp(b.0)));
        println!(
            "{:<44} {:>6} {:>9} {:>9} {:>9} {:>7} {:>16}",
            "scenario", "label", "requests", "stopped%", "blocked%", "waf%", "actors stopped"
        );
        println!("{}", "-".repeat(106));
        let (mut lt, mut ls, mut at, mut ast) = (0, 0, 0, 0);
        for (name, b) in &rows {
            let label = match b.label {
                Some(true) => "attack",
                Some(false) => "legit",
                None => "?",
            };
            println!(
                "{:<44} {:>6} {:>9} {:>9.1} {:>9.1} {:>7.1} {:>9}/{:<6}",
                truncate(name, 44),
                label,
                b.total,
                pct(b.stopped, b.total),
                pct(b.blocked, b.total),
                pct(b.waf, b.total),
                b.actors.values().filter(|s| **s).count(),
                b.actors.len()
            );
            match b.label {
                Some(true) => {
                    at += b.total;
                    ast += b.stopped;
                }
                Some(false) => {
                    lt += b.total;
                    ls += b.stopped;
                }
                None => {}
            }
        }
        if labelled {
            println!();
            println!(
                "False positives: {:.2}% of legitimate requests stopped ({ls} of {lt})",
                pct(ls, lt)
            );
            println!(
                "Detection:       {:.1}% of abusive requests stopped ({ast} of {at})",
                pct(ast, at)
            );
            if ls + ast > 0 {
                println!(
                    "Precision:       {:.2}% of stopped requests were abusive",
                    pct(ast, ls + ast)
                );
            }
        }
        println!();
    }

    let mut flagged: Vec<_> = actors.iter().filter(|(_, a)| a.stopped > 0).collect();
    flagged.sort_by_key(|(_, a)| std::cmp::Reverse(a.stopped));
    if !flagged.is_empty() && top > 0 {
        println!("Top flagged actors ({} flagged in total):", flagged.len());
        for (actor, a) in flagged.into_iter().take(top) {
            let mut rs: Vec<_> = a.reasons.iter().collect();
            rs.sort_by(|x, y| y.1.cmp(x.1));
            let rs: Vec<&str> = rs.into_iter().take(3).map(|(k, _)| k.as_str()).collect();
            println!(
                "  {:<28} {:>7} reqs  {:>5.1}% stopped   {}",
                truncate(actor, 28),
                a.total,
                pct(a.stopped, a.total),
                rs.join(", ")
            );
        }
    }
    Ok(())
}

/// One stopped request for `--export`.
fn export_line(
    r: &pattern_guard::logs::LogRecord,
    a: &pattern_guard::Assessment,
    ml_stopped: bool,
    waf: Option<&Finding>,
) -> serde_json::Value {
    let e = &r.event;
    let layer = match (ml_stopped, waf.is_some()) {
        (true, true) => "both",
        (true, false) => "behaviour",
        _ => "waf",
    };
    let path = e.target.split('?').next().unwrap_or("");
    let mut line = serde_json::json!({
        "ts": e.unix_secs(),
        "actor": e.actor,
        "method": e.action,
        "target": e.target,
        "user_agent": e.user_agent,
        "status": r.status,
        "label": r.label.map(|l| if l { "abusive" } else { "legitimate" }),
        "layer": layer,
        "decision": a.decision.label(),
        "bot_score": a.bot_score,
        "reasons": a.reasons.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
    });
    if let Some(f) = waf {
        let q = |s: &str| serde_json::Value::from(s).to_string();
        line["waf"] = serde_json::json!({
            "class": f.class.as_str(),
            "score": f.score,
            "location": f.location,
            "indicators": f.indicators,
            "sample": f.sample,
            // what leaves this finding out on this path, if the request was legitimate
            "exclusion": format!(
                "[[waf.exclusions]]\nname = {}\npaths = [{}]\nlocations = [{}]\nindicators = [{}]",
                q(&format!("{} at {} on {}", f.class.as_str(), f.location, path)),
                q(path),
                q(&f.location),
                f.indicators.iter().map(|i| q(i)).collect::<Vec<_>>().join(", ")
            ),
        });
    }
    line
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}
