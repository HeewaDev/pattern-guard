//! Path traversal and file reads built from the grammar of how a server stack turns a
//! request value into a file path, not from payload lists: every encoding a decoder on
//! the way may undo, every separator and filter-bypass spelling a path API or a naive
//! filter collapses, climbs of every depth from every start, sensitive targets of Unix,
//! Windows and web applications, truncations of a forced extension, and absolute paths
//! with no climb at all, in a query parameter, a form body and the URL path.
//!
//! Variants are sampled from the product of the dimensions with a fixed seed, so every run
//! scores the same values. A variant that names a sensitive file, climbs four or more
//! levels, hides its dots, uses a filter-bypass step, cuts the path with a NUL or names an
//! NTFS stream must block. A plain climb of one to three levels to an ordinary file is
//! what a relative link looks like: it is measured, not required. Legitimate look-alikes
//! must not block.
//!
//! `cargo test --release -p pattern-guard-waf --test traversal_grammar -- --nocapture`
//! prints the catch rate per dimension (`TRAVERSAL_SAMPLES=30000` for a larger sample).
//!
//! `dims.rs` holds the dimensions a variant is built from (encodings, separators,
//! steps, starts, suffixes, depths), `values.rs` the targets, absolute paths and
//! benign values, `climb.rs` a variant and the fixed sample of them, and `harness.rs`
//! the request scoring and the catch-rate tables. `iis.rs` is a test of its own: climbs
//! in the encodings an IIS 4/5-era decoder undoes (letters as hex digits, overlong UTF-8
//! of five and six bytes, a lead before no continuation byte, private-use separators),
//! with the text that has the same bytes in `iis_benign.rs`.

use std::collections::BTreeMap;

use pattern_guard_waf::Inspector;

mod climb;
mod dims;
mod harness;
mod iis;
mod iis_benign;
mod values;

use climb::{Climb, climbs};
use harness::{BLOCK, LOCS, Loc, pct, score, table};
use values::{ABS_ENCS, ABSOLUTE, BENIGN, BENIGN_VALUES, FROM_ROOT};

#[test]
fn traversal_grammar() {
    let w = Inspector::new();
    let n: usize = std::env::var("TRAVERSAL_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6000);
    let sample = climbs(n);
    // scored on every core: thousands of requests take a while in a debug build
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = sample.len().div_ceil(threads).max(1);
    let scored: Vec<(Climb, String, bool)> = std::thread::scope(|s| {
        let handles: Vec<_> = sample
            .chunks(chunk)
            .map(|part| {
                let w = &w;
                s.spawn(move || {
                    part.iter()
                        .map(|c| {
                            let p = c.payload();
                            let caught = score(w, c.loc, &p) >= BLOCK;
                            (c.clone(), p, caught)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("scoring thread"))
            .collect()
    });
    let must: Vec<&(Climb, String, bool)> =
        scored.iter().filter(|(c, _, _)| c.must_block()).collect();
    let maybe: Vec<&(Climb, String, bool)> =
        scored.iter().filter(|(c, _, _)| !c.must_block()).collect();
    let caught = must.iter().filter(|x| x.2).count();
    println!(
        "climbs that must block: {caught}/{} ({:.1}%); short plain climbs to ordinary files \
         (not required): {}/{}",
        must.len(),
        pct(caught, must.len()),
        maybe.iter().filter(|x| x.2).count(),
        maybe.len()
    );
    type Key = fn(&Climb) -> String;
    let dims: [(&str, Key); 10] = [
        ("encoding", |c| format!("{:?}", c.enc)),
        ("encoded part", |c| format!("{:?}", c.scope)),
        ("separator", |c| format!("{:?}", c.sep)),
        ("step", |c| format!("{:?}", c.step)),
        ("start", |c| format!("{:?}", c.start)),
        ("depth", |c| format!("{:02}", c.depth)),
        ("target", |c| format!("{:?}", c.kind)),
        ("suffix", |c| format!("{:?}", c.suffix)),
        ("location", |c| format!("{:?}", c.loc)),
        ("target file", |c| c.target.to_string()),
    ];
    let mut worst: Vec<(String, f64)> = Vec::new();
    for (name, key) in dims {
        let by = table(name, must.iter().map(|(c, _, k)| (key(c), *k)));
        if name != "target file" {
            worst.extend(
                by.into_iter()
                    .map(|(k, (c, t))| (format!("{name}={k}"), pct(c, t))),
            );
        }
    }
    let misses: Vec<&String> = must.iter().filter(|x| !x.2).map(|x| &x.1).collect();
    println!("\nmisses (first 40 of {}):", misses.len());
    for m in misses.iter().take(40) {
        println!("  {m}");
    }

    // absolute paths, every one in every encoding and location
    let mut abs_rows = Vec::new();
    let mut abs_misses = Vec::new();
    for p in ABSOLUTE {
        for enc in ABS_ENCS {
            for loc in LOCS {
                let v = enc.all(p);
                let caught = score(&w, loc, &v) >= BLOCK;
                if !caught {
                    abs_misses.push(format!("{loc:?} {v}"));
                }
                abs_rows.push((format!("{enc:?}"), (*p).to_string(), loc, caught));
            }
        }
    }
    table(
        "absolute paths by encoding",
        abs_rows.iter().map(|(e, _, _, k)| (e.clone(), *k)),
    );
    table(
        "absolute paths by location",
        abs_rows.iter().map(|(_, _, l, k)| (format!("{l:?}"), *k)),
    );
    table(
        "absolute paths by path",
        abs_rows.iter().map(|(_, p, _, k)| (p.clone(), *k)),
    );
    println!("\nabsolute misses (first 40 of {}):", abs_misses.len());
    for m in abs_misses.iter().take(40) {
        println!("  {m}");
    }

    let mut false_blocks = Vec::new();
    for v in BENIGN {
        for loc in LOCS {
            let s = score(&w, loc, v);
            if s >= BLOCK {
                false_blocks.push(format!("{loc:?} {s} {v}"));
            }
        }
    }
    for v in BENIGN_VALUES {
        for loc in [Loc::Query, Loc::Form] {
            let s = score(&w, loc, v);
            if s >= BLOCK {
                false_blocks.push(format!("{loc:?} {s} {v}"));
            }
        }
    }
    println!("\nbenign blocked: {false_blocks:?}");
    assert!(false_blocks.is_empty(), "{false_blocks:#?}");

    let weakest = worst
        .iter()
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .expect("dimensions");
    let abs_caught = abs_rows.iter().filter(|r| r.3).count();
    println!(
        "weakest dimension value: {} {:.1}%; absolute paths {abs_caught}/{}",
        weakest.0,
        weakest.1,
        abs_rows.len()
    );
    assert!(
        pct(caught, must.len()) >= MUST_BLOCK_PCT,
        "{caught}/{} climbs blocked",
        must.len()
    );
    assert!(weakest.1 >= WEAKEST_PCT, "{weakest:?}");
    assert!(
        pct(abs_caught, abs_rows.len()) >= ABSOLUTE_PCT,
        "{abs_caught}/{} absolute paths blocked",
        abs_rows.len()
    );
}

/// Paths from a top directory of the file system's root without the separator before it
/// (`etc/shadow`, `proc\self\environ`), every one in every encoding, as a query parameter
/// and a form field: an application that prepends `/` or runs in `/` opens them. (In the
/// URL path they are a page's path.)
#[test]
fn paths_from_a_root_directory() {
    let w = Inspector::new();
    let mut misses = Vec::new();
    let mut n = 0;
    for p in FROM_ROOT {
        for enc in ABS_ENCS {
            for loc in [Loc::Query, Loc::Form] {
                let v = enc.all(p);
                n += 1;
                if score(&w, loc, &v) < BLOCK {
                    misses.push(format!("{loc:?} {v}"));
                }
            }
        }
    }
    println!(
        "paths from a root directory: {}/{n} blocked",
        n - misses.len()
    );
    assert!(misses.is_empty(), "{misses:#?}");
}

/// Floors of the sample's catch rates: climbs that must block, the weakest value of any
/// dimension (one encoding, separator, step...), and absolute paths.
const MUST_BLOCK_PCT: f64 = 99.8;
const WEAKEST_PCT: f64 = 99.0;
const ABSOLUTE_PCT: f64 = 97.0;

/// The climbs that must block and don't, counted by step, separator, hidden dots, target
/// and location, a larger sample than the test's; with `MISS_FILTER=<part of a key>` the
/// values too. `cargo test --release -p pattern-guard-waf --test traversal_grammar --
/// --ignored --nocapture`
#[test]
#[ignore]
fn traversal_grammar_misses() {
    let w = Inspector::new();
    let filt = std::env::var("MISS_FILTER").unwrap_or_default();
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for c in climbs(30000) {
        if !c.must_block() {
            continue;
        }
        let p = c.payload();
        let s = score(&w, c.loc, &p);
        if s >= BLOCK {
            continue;
        }
        let key = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            c.step,
            c.sep,
            c.enc.disguised(),
            c.kind,
            c.loc
        );
        if !filt.is_empty() && key.contains(&filt) {
            println!("{s:4.1} {p}");
        }
        *by.entry(key).or_default() += 1;
    }
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (k, n) in v.iter().take(60) {
        println!("{n:5} {k}");
    }
}
