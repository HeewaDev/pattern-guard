//! Log4Shell and Shellshock built from the grammar of what interprets the value, not from
//! payload lists.
//!
//! Log4Shell: Log4j resolves `${prefix:name}` lookups in what it logs, nested to any
//! depth, a default after `:-`; `lower`, `upper`, the default of an unset name and a
//! `date` format of a quoted literal resolve to text the attacker picks, so `jndi`, its
//! `:` and the protocol can each be spelled out by lookups, with empty lookups between
//! letters, in any case, with the syntax encoded. Every variant ends in a `jndi:` lookup
//! of a remote host, so every one must block, in any parameter, body, path or header.
//!
//! Shellshock: Bash before 4.3 read a variable starting with `() {` as a function
//! definition and ran what followed it; CGI passes every header, the query string and
//! the cookies as variables, frameworks bind parameters and path segments, and a shell
//! assignment (`X=…`, `env x='…'`) starts one. Every variant that starts a variable's
//! value must block wherever it is; one after other text is measured, not required.
//!
//! Look-alikes (`benign.rs`) must not block anywhere. Variants are sampled from the
//! product of the dimensions with a fixed seed, so every run scores the same values.
//!
//! `cargo test --release -p pattern-guard-waf --test log4shell_shellshock -- --nocapture`
//! prints the catch rate per dimension (`GRAMMAR_SAMPLES=30000` for a larger sample).
//!
//! `log4j.rs` and `shellshock.rs` hold each attack's dimensions and variants, `benign.rs`
//! the look-alikes, and `harness.rs` where a value goes in a request and the tables.

use pattern_guard_waf::Inspector;

mod benign;
mod harness;
mod log4j;
mod shellshock;

use harness::{BLOCK, LOCS, pct, score, score_all, table};

fn samples(default: usize) -> usize {
    std::env::var("GRAMMAR_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// One variant scored: its key in every dimension, its payload, whether it blocked and
/// whether it must.
struct Row {
    keys: Vec<String>,
    payload: String,
    caught: bool,
    required: bool,
}

/// Prints the catch rate of the required `rows` by every dimension, the first misses and
/// the rate of the rest; returns the overall rate and the weakest dimension value.
fn report(what: &str, dims: &[&str], rows: &[Row]) -> (f64, String, f64) {
    let (must, rest): (Vec<&Row>, Vec<&Row>) = rows.iter().partition(|r| r.required);
    let caught = must.iter().filter(|r| r.caught).count();
    let overall = pct(caught, must.len());
    println!(
        "\n{what} that must block: {caught}/{} ({overall:.1}%)",
        must.len()
    );
    if !rest.is_empty() {
        let c = rest.iter().filter(|r| r.caught).count();
        println!("not required (measured): {c}/{}", rest.len());
    }
    let mut weakest = (String::new(), 100.0);
    for (d, name) in dims.iter().enumerate() {
        let by = table(name, must.iter().map(|r| (r.keys[d].clone(), r.caught)));
        for (k, (c, t)) in by {
            if pct(c, t) < weakest.1 {
                weakest = (format!("{name}={k}"), pct(c, t));
            }
        }
    }
    let misses: Vec<&String> = (must.iter().filter(|r| !r.caught))
        .map(|r| &r.payload)
        .collect();
    println!("\n{what} misses (first 40 of {}):", misses.len());
    for m in misses.iter().take(40) {
        println!("  {m}");
    }
    println!("weakest: {} {:.1}%", weakest.0, weakest.1);
    (overall, weakest.0, weakest.1)
}

/// The look-alikes in `values` that block somewhere.
fn false_blocks(w: &Inspector, values: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for v in values {
        for loc in LOCS {
            let s = score(w, loc, v);
            if s >= BLOCK {
                out.push(format!("{loc:?} {s} {v}"));
            }
        }
    }
    println!("\nlook-alikes blocked: {out:#?}");
    out
}

#[test]
fn log4shell_grammar() {
    let w = Inspector::new();
    let sample = log4j::lookups(samples(6000));
    let scored = score_all(&sample, |l| {
        let p = l.payload();
        let caught = score(&w, l.loc, &p) >= BLOCK;
        (p, caught)
    });
    let rows: Vec<Row> = (sample.iter().zip(scored))
        .map(|(l, (payload, caught))| Row {
            keys: vec![
                format!("{:?}", l.obf),
                format!("{}", l.depth),
                format!("{:?}", l.scope),
                format!("{:?}", l.chunk),
                format!("{:?}", l.pad),
                format!("{:?}", l.case),
                l.proto.to_string(),
                l.host.split(['/', '.']).next().unwrap_or("").to_string(),
                format!("{:?}", l.enc),
                format!("{:?}", l.wrap),
                format!("{:?}", l.loc),
            ],
            payload,
            caught,
            required: true,
        })
        .collect();
    let dims = [
        "lookup", "depth", "scope", "chunk", "padding", "case", "protocol", "host", "encoding",
        "around", "location",
    ];
    let (overall, weakest, weakest_pct) = report("Log4Shell lookups", &dims, &rows);
    let fps = false_blocks(&w, benign::LOOKUP_LIKE);
    assert!(fps.is_empty(), "{fps:#?}");
    assert!(overall >= LOG4J_PCT, "{overall:.1}%");
    assert!(
        weakest_pct >= LOG4J_WEAKEST_PCT,
        "{weakest} {weakest_pct:.1}%"
    );
}

#[test]
fn shellshock_grammar() {
    let w = Inspector::new();
    let sample = shellshock::imports(samples(4000));
    let scored = score_all(&sample, |i| {
        let p = i.payload();
        let caught = score(&w, i.loc, &p) >= BLOCK;
        (p, caught)
    });
    let rows: Vec<Row> = (sample.iter().zip(scored))
        .map(|(i, (payload, caught))| Row {
            keys: vec![
                format!("{:?}", i.head),
                format!("{:?}", i.body),
                format!("{:?}", i.shape),
                format!("{:?}", i.sep),
                i.cmd.split(' ').next().unwrap_or("").to_string(),
                format!("{:?}", i.lead),
                format!("{:?}", i.enc),
                format!("{:?}", i.loc),
            ],
            payload,
            caught,
            required: i.must_block(),
        })
        .collect();
    let dims = [
        "head", "body", "shape", "end", "command", "lead", "encoding", "location",
    ];
    let (overall, weakest, weakest_pct) = report("Shellshock imports", &dims, &rows);
    let fps = false_blocks(&w, benign::FUNCTION_LIKE);
    assert!(fps.is_empty(), "{fps:#?}");
    assert!(overall >= SHELLSHOCK_PCT, "{overall:.1}%");
    assert!(
        weakest_pct >= SHELLSHOCK_WEAKEST_PCT,
        "{weakest} {weakest_pct:.1}%"
    );
}

/// The findings for each line of `$GRAMMAR_PROBE` in every location: which indicators set
/// a value off. `GRAMMAR_PROBE='${::-j}' cargo test -p pattern-guard-waf --test
/// log4shell_shellshock -- --ignored --nocapture probe`
#[test]
#[ignore]
fn probe() {
    let w = Inspector::new();
    for v in std::env::var("GRAMMAR_PROBE").unwrap_or_default().lines() {
        println!("{v}");
        for loc in LOCS {
            for f in harness::inspect(&w, loc, v).findings {
                println!("  {loc:?} {} {:?} {:?}", f.score, f.class, f.indicators);
            }
        }
    }
}

/// Floors of the samples' catch rates: all variants that must block, and the weakest
/// value of any dimension.
const LOG4J_PCT: f64 = 99.9;
const LOG4J_WEAKEST_PCT: f64 = 99.0;
const SHELLSHOCK_PCT: f64 = 99.9;
const SHELLSHOCK_WEAKEST_PCT: f64 = 99.0;
