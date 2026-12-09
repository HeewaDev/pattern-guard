//! Command injection built from the grammar of a shell command line that a request value
//! is spliced into (`ping $host`, `ping '$host'`), not from payload lists: what the value
//! holds before the injected command, every separator that starts one (`;`, `|`, `||`,
//! `&`, `&&`, a line break, backticks, `$(…)`), command lines of every argument shape
//! (probes alone, flags, paths, URLs, numbers, variables, redirections, quoted code,
//! pipelines, shells, Windows tools), the spellings that hide a command's name, what
//! follows it, and how a client encodes it, in a query parameter, a form field, a JSON
//! string, a cookie and a text body.
//!
//! Variants are sampled from the product of the dimensions with a fixed seed, so every run
//! scores the same values. Every variant must block, except a probe alone in backticks
//! with nothing around it (Markdown's inline code). Values in the shapes of legitimate
//! traffic that read like a command line (bot-manager sensor strings, binary bodies sent
//! as text, analytics records, category names) must not block as command injection.
//!
//! `cargo test --release -p pattern-guard-waf --test shell_grammar -- --nocapture` prints
//! the catch rate per dimension (`SHELL_SAMPLES=30000` for a larger sample) and what the
//! look-alikes that still block are blocked for.
//!
//! `dims.rs` holds the dimensions (prefixes, separators, evasions, suffixes, encodings),
//! `lines.rs` the command lines by argument shape, `inject.rs` a variant and the fixed
//! sample of them, `benign.rs` the legitimate look-alikes, and `harness.rs` the request
//! scoring and the catch-rate tables.

use std::collections::BTreeMap;

use pattern_guard_waf::Inspector;

mod benign;
mod dims;
mod harness;
mod inject;
mod lines;

use benign::{BENIGN, look_alikes};
use harness::{BLOCK, LOCS, command_block, par_map, pct, score, table};
use inject::{Injection, injections};

/// Floors of the sample's catch rates: injections that must block, and the weakest value
/// of any dimension (one separator, evasion, argument shape...).
const MUST_BLOCK_PCT: f64 = 93.5;
const WEAKEST_PCT: f64 = 51.0;

/// How many look-alikes are generated (sensor strings of both kinds and binary bodies),
/// and how many of them may still block as command injection.
const GENERATED: usize = 3000;
const GENERATED_BLOCKED_MAX: usize = 140;

fn scored(w: &Inspector, sample: &[Injection]) -> Vec<(Injection, String, f64)> {
    par_map(sample, |v| (*v, v.value(), score(w, v.loc, &v.wire())))
}

#[test]
fn shell_grammar() {
    let w = Inspector::new();
    let n: usize = std::env::var("SHELL_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6000);
    let all = scored(&w, &injections(n));
    let must: Vec<&(Injection, String, f64)> =
        all.iter().filter(|(v, _, _)| v.must_block()).collect();
    let caught = must.iter().filter(|x| x.2 >= BLOCK).count();
    let spans = all.iter().filter(|(v, _, _)| !v.must_block());
    println!(
        "injections that must block: {caught}/{} ({:.1}%); code spans alone (not required): \
         {}/{}",
        must.len(),
        pct(caught, must.len()),
        spans.clone().filter(|x| x.2 >= BLOCK).count(),
        spans.count(),
    );
    type Key = fn(&Injection) -> String;
    let dims: [(&str, Key); 8] = [
        ("prefix", |v| format!("{:?}", v.prefix)),
        ("separator", |v| format!("{:?}", v.sep)),
        ("argument shape", |v| format!("{:?}", v.line.shape)),
        ("evasion", |v| format!("{:?}", v.evasion)),
        ("suffix", |v| format!("{:?}", v.suffix)),
        ("encoding", |v| format!("{:?}", v.enc)),
        ("location", |v| format!("{:?}", v.loc)),
        ("command line", |v| v.line.text.to_string()),
    ];
    let mut worst: Vec<(String, f64)> = Vec::new();
    for (name, key) in dims {
        let by = table(name, must.iter().map(|(v, _, s)| (key(v), *s >= BLOCK)));
        if name != "command line" {
            worst.extend(
                by.into_iter()
                    .map(|(k, (c, t))| (format!("{name}={k}"), pct(c, t))),
            );
        }
    }
    let misses: Vec<String> = must
        .iter()
        .filter(|x| x.2 < BLOCK)
        .map(|(v, val, s)| format!("{s:4.1} {:?} {val:?}", v.loc))
        .collect();
    println!("\nmisses (first 40 of {}):", misses.len());
    for m in misses.iter().take(40) {
        println!("  {m}");
    }
    let weakest = worst
        .iter()
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .expect("dimensions");
    println!("weakest dimension value: {} {:.1}%", weakest.0, weakest.1);
    assert!(
        pct(caught, must.len()) >= MUST_BLOCK_PCT,
        "{caught}/{} injections blocked",
        must.len()
    );
    assert!(weakest.1 >= WEAKEST_PCT, "{weakest:?}");
}

/// Legitimate values in the shapes of recorded traffic: none may block as command
/// injection, in any location; of the generated ones, no more than today.
#[test]
fn shell_lookalikes() {
    let w = Inspector::new();
    let mut false_blocks = Vec::new();
    for v in BENIGN {
        for loc in LOCS {
            if let Some(inds) = command_block(&w, loc, v) {
                false_blocks.push(format!("{loc:?} {inds} {v:?}"));
            }
        }
    }
    println!("benign blocked: {false_blocks:#?}");
    let generated = look_alikes(GENERATED);
    let blocked = par_map(&generated, |(shape, loc, v)| {
        command_block(&w, *loc, v).map(|inds| format!("{shape} {inds}"))
    });
    let mut by: BTreeMap<&String, usize> = BTreeMap::new();
    for b in blocked.iter().flatten() {
        *by.entry(b).or_default() += 1;
    }
    let n = by.values().sum::<usize>();
    println!(
        "generated look-alikes blocked as command injection: {n} of {}",
        generated.len()
    );
    for (k, c) in &by {
        println!("  {c:5} {k}");
    }
    assert!(false_blocks.is_empty(), "{false_blocks:#?}");
    assert!(
        n <= GENERATED_BLOCKED_MAX,
        "{n} generated look-alikes blocked"
    );
}

/// The injections that must block and don't, counted by separator, shape, evasion and
/// prefix, a larger sample than the test's; with `MISS_FILTER=<part of a key>` the
/// values too. `cargo test --release -p pattern-guard-waf --test shell_grammar --
/// --ignored --nocapture`
#[test]
#[ignore]
fn shell_grammar_misses() {
    let w = Inspector::new();
    let filt = std::env::var("MISS_FILTER").unwrap_or_default();
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for (v, val, s) in scored(&w, &injections(30000)) {
        if !v.must_block() || s >= BLOCK {
            continue;
        }
        let key = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            v.sep, v.line.shape, v.evasion, v.prefix, v.suffix
        );
        if !filt.is_empty() && key.contains(&filt) {
            println!("{s:4.1} {:?} {val:?}", v.loc);
        }
        *by.entry(key).or_default() += 1;
    }
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (k, n) in v.iter().take(60) {
        println!("{n:5} {k}");
    }
}
