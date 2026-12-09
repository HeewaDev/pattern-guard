//! File reads and inclusions whose target no list names, built from the grammar of what
//! such an attack reaches for, not from payload lists. A list of files (`/etc/passwd`,
//! `wp-config.php`) knows the famous targets; an attack on an application it has never
//! seen reads that application's files: a configuration under a root directory, a hidden
//! file, a key, a log, a database. Every name here is made up (`etc/vexqor/lunmip.conf`)
//! and drawn again when a list happens to know it, so only the shape can tell.
//!
//! - `climbs.rs`: a climb (`../`) to what it reaches (a root directory of the file
//!   system, a hidden file, the application's own files), the file's kind, the depth,
//!   start, separator, encoding, what follows the file and where it is sent;
//! - `remote.rs`: absolute paths to the same files, PHP's stream wrappers, and URLs in
//!   the parameters applications include files from;
//! - `benign.rs`: relative links, routes, a user's own paths, data URIs and URLs that
//!   look like them;
//! - `harness.rs`: the requests, the tables, the fixed sample.
//!
//! What can only be an attack must block; what a relative link or an ordinary URL looks
//! like must not; the rest is measured. `cargo test --release -p pattern-guard-waf --test
//! file_targets -- --nocapture` prints the catch rate per dimension (`FILE_SAMPLES=20000`
//! for a larger sample).

use pattern_guard_waf::Inspector;

mod benign;
mod climbs;
mod harness;
mod remote;

use benign::BENIGN;
use climbs::{Climb, climbs, links};
use harness::{BLOCK, Loc, PARAMS, Rng, listed, pct, score, table};
use remote::{WRAPPERS, WrapEnc, absolutes, remotes, wrapper};

fn samples() -> usize {
    std::env::var("FILE_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000)
}

/// Scores `items` on every core: thousands of requests take a while in a debug build.
fn scored<T: Sync + Clone + Send>(
    w: &Inspector,
    items: &[T],
    f: impl Fn(&Inspector, &T) -> f64 + Sync,
) -> Vec<(T, f64)> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = items.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk)
            .map(|part| {
                let f = &f;
                s.spawn(move || {
                    part.iter()
                        .map(|x| (x.clone(), f(w, x)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("scoring thread"))
            .collect()
    })
}

type Key<T> = (&'static str, fn(&T) -> String);

/// Prints the catch rate of `rows` by each of `dims` and returns the weakest value of any.
fn by_dims<T>(title: &str, rows: &[&(T, f64)], dims: &[Key<T>]) -> (String, f64) {
    let caught = rows.iter().filter(|(_, s)| *s >= BLOCK).count();
    println!(
        "\n=== {title}: {caught}/{} blocked ({:.1}%)",
        rows.len(),
        pct(caught, rows.len())
    );
    let mut weakest = (String::from("-"), 100.0);
    for (name, key) in dims {
        let by = table(name, rows.iter().map(|(x, s)| (key(x), *s >= BLOCK)));
        for (k, (c, t)) in by {
            if pct(c, t) < weakest.1 {
                weakest = (format!("{name}={k}"), pct(c, t));
            }
        }
    }
    weakest
}

fn show<T>(title: &str, rows: &[&(T, f64)], payload: impl Fn(&T) -> String) {
    println!("\n{title} (first 30 of {}):", rows.len());
    for (x, s) in rows.iter().take(30) {
        println!("  {s:4.1} {}", payload(x));
    }
}

#[test]
fn climbs_to_unlisted_files() {
    let w = Inspector::new();
    let sample = climbs(samples(), |t| listed(&w, t));
    let rows = scored(&w, &sample, |w, c: &Climb| {
        score(w, c.loc, "file", &c.payload())
    });
    let must: Vec<_> = rows.iter().filter(|(c, _)| c.must_block()).collect();
    let rest: Vec<_> = rows.iter().filter(|(c, _)| !c.must_block()).collect();
    let link_rows = scored(&w, &links(), |w, c: &Climb| {
        score(w, c.loc, "file", &c.payload())
    });
    let links: Vec<_> = link_rows.iter().collect();
    let dims: [Key<Climb>; 11] = [
        ("reach", |c| format!("{:?}", c.reach)),
        ("root", |c| c.root.to_string()),
        ("ext", |c| format!("{:?}", c.ext)),
        ("depth", |c| format!("{:02}", c.depth)),
        ("start", |c| format!("{:?}", c.start)),
        ("sep", |c| format!("{:?}", c.sep)),
        ("enc", |c| format!("{:?}", c.enc)),
        ("suffix", |c| format!("{:?}", c.suffix)),
        ("location", |c| format!("{:?}", c.loc)),
        ("reason", |c| c.reason().unwrap_or("-").to_string()),
        ("target only: reach", |c| match c.reason() {
            Some("target only") => format!("{:?} {}", c.reach, c.depth),
            _ => "(other reason)".to_string(),
        }),
    ];
    let weakest = by_dims("climbs that must block", &must, &dims);
    by_dims("climbs measured, not required", &rest, &dims[..4]);
    let misses: Vec<_> = must.iter().filter(|(_, s)| *s < BLOCK).copied().collect();
    show("misses", &misses, Climb::payload);
    let false_blocks: Vec<_> = links.iter().filter(|(_, s)| *s >= BLOCK).copied().collect();
    show("relative links blocked", &false_blocks, |c: &Climb| {
        format!("{:?} {}", c.loc, c.payload())
    });
    let caught = must.len() - misses.len();
    println!(
        "\nclimbs: {caught}/{} must-block blocked ({:.1}%), weakest {} {:.1}%; {}/{} links blocked",
        must.len(),
        pct(caught, must.len()),
        weakest.0,
        weakest.1,
        false_blocks.len(),
        links.len()
    );
    assert!(false_blocks.is_empty());
    assert!(pct(caught, must.len()) >= CLIMB_PCT);
    assert!(weakest.1 >= CLIMB_WEAKEST_PCT, "{weakest:?}");
}

#[test]
fn absolute_paths_to_unlisted_files() {
    let w = Inspector::new();
    let sample = absolutes(samples() / 2, |t| listed(&w, t));
    let rows = scored(&w, &sample, |w, a| score(w, a.loc, "file", &a.payload()));
    let dims: [Key<remote::Absolute>; 5] = [
        ("prefix", |a| format!("{:?}", a.prefix)),
        ("root", |a| a.root.to_string()),
        ("ext", |a| format!("{:?}", a.ext)),
        ("nul", |a| a.nul.to_string()),
        ("location", |a| format!("{:?}", a.loc)),
    ];
    let must: Vec<_> = rows.iter().filter(|(a, _)| a.must_block()).collect();
    let rest: Vec<_> = rows.iter().filter(|(a, _)| !a.must_block()).collect();
    let weakest = by_dims("absolute paths that must block", &must, &dims);
    by_dims("absolute paths measured", &rest, &dims);
    let misses: Vec<_> = must.iter().filter(|(_, s)| *s < BLOCK).copied().collect();
    show("misses", &misses, |a| a.payload());
    let caught = must.len() - misses.len();
    println!(
        "\nabsolute: {caught}/{} ({:.1}%), weakest {} {:.1}%",
        must.len(),
        pct(caught, must.len()),
        weakest.0,
        weakest.1
    );
    assert!(pct(caught, must.len()) >= ABSOLUTE_PCT);
}

#[test]
fn stream_wrappers_and_remote_inclusion() {
    let w = Inspector::new();
    // every wrapper in every encoding and location, as a file parameter
    let mut r = Rng(0xBF58_476D_1CE4_E5B9);
    let mut wraps = Vec::new();
    for (name, template) in WRAPPERS {
        for enc in [WrapEnc::Plain, WrapEnc::Pct, WrapEnc::Double] {
            for loc in PARAMS {
                wraps.push((*name, enc, loc, wrapper(&mut r, template, enc)));
            }
        }
    }
    let rows = scored(&w, &wraps, |w, (_, _, loc, v)| score(w, *loc, "file", v));
    let all: Vec<_> = rows.iter().collect();
    type W = (&'static str, WrapEnc, Loc, String);
    let dims: [Key<W>; 3] = [
        ("wrapper", |x| x.0.to_string()),
        ("encoding", |x| format!("{:?}", x.1)),
        ("location", |x| format!("{:?}", x.2)),
    ];
    let wrap_weakest = by_dims("stream wrappers", &all, &dims);
    let wrap_misses: Vec<_> = all.iter().filter(|(_, s)| *s < BLOCK).copied().collect();
    show("wrapper misses", &wrap_misses, |x| {
        format!("{:?} {}", x.2, x.3)
    });

    let sample = remotes(samples() / 2);
    let rows = scored(&w, &sample, |w, x| score(w, x.loc, x.param, &x.payload));
    let dims: [Key<remote::Remote>; 7] = [
        ("scheme", |x| x.scheme.to_string()),
        ("host", |x| format!("{:?}", x.host)),
        ("file", |x| format!("{:?}", x.file)),
        ("cut", |x| format!("{:?}", x.cut)),
        ("file parameter", |x| x.file_param.to_string()),
        ("parameter", |x| x.param.to_string()),
        ("location", |x| format!("{:?}", x.loc)),
    ];
    let must: Vec<_> = rows.iter().filter(|(x, _)| x.must_block()).collect();
    let links: Vec<_> = rows.iter().filter(|(x, _)| x.link()).collect();
    let rest: Vec<_> = rows
        .iter()
        .filter(|(x, _)| !x.must_block() && !x.link())
        .collect();
    let weakest = by_dims("remote inclusion that must block", &must, &dims);
    by_dims("remote inclusion measured", &rest, &dims[..6]);
    let misses: Vec<_> = must.iter().filter(|(_, s)| *s < BLOCK).copied().collect();
    show("remote misses", &misses, |x| {
        format!("{:?} {}={}", x.loc, x.param, x.payload)
    });
    let link_blocks: Vec<_> = links.iter().filter(|(_, s)| *s >= BLOCK).copied().collect();
    show("links blocked", &link_blocks, |x| {
        format!("{:?} {}={}", x.loc, x.param, x.payload)
    });
    let caught = must.len() - misses.len();
    println!(
        "\nwrappers: {}/{} weakest {} {:.1}%; remote: {caught}/{} ({:.1}%), weakest {} {:.1}%; \
         {}/{} links blocked",
        all.len() - wrap_misses.len(),
        all.len(),
        wrap_weakest.0,
        wrap_weakest.1,
        must.len(),
        pct(caught, must.len()),
        weakest.0,
        weakest.1,
        link_blocks.len(),
        links.len()
    );
    assert!(link_blocks.is_empty());
    assert!(pct(all.len() - wrap_misses.len(), all.len()) >= WRAPPER_PCT);
    assert!(pct(caught, must.len()) >= REMOTE_PCT);
}

#[test]
fn benign_look_alikes() {
    let w = Inspector::new();
    let mut blocked = Vec::new();
    for (param, v) in BENIGN {
        for loc in PARAMS {
            let s = score(&w, loc, param, v);
            if s >= BLOCK {
                blocked.push(format!("{loc:?} {s} {param}={v}"));
            }
        }
    }
    println!("benign blocked: {blocked:#?}");
    assert!(blocked.is_empty());
}

/// The findings for each value of `EXPLAIN` (`|`-separated) as a `file` query parameter,
/// form field, JSON field and URL path end. `EXPLAIN='../x|/etc/y' cargo test --release
/// -p pattern-guard-waf --test file_targets explain -- --ignored --nocapture`
#[test]
#[ignore]
fn explain() {
    let w = Inspector::new();
    let values = std::env::var("EXPLAIN").unwrap_or_default();
    let param = std::env::var("PARAM").unwrap_or_else(|_| "file".to_string());
    for v in values.split('|').filter(|v| !v.is_empty()) {
        for loc in [Loc::Query, Loc::Form, Loc::Json, Loc::Path] {
            println!("{loc:?} {:4.1} {v}", score(&w, loc, &param, v));
        }
        let f = w.inspect_value(&format!("query:{param}"), v, true);
        println!("  {f:?}");
    }
}

/// Floors of the catch rates: climbs that must block and the weakest value of any of
/// their dimensions, absolute paths that must block, wrappers, remote inclusion.
const CLIMB_PCT: f64 = 99.5;
const CLIMB_WEAKEST_PCT: f64 = 95.0;
const ABSOLUTE_PCT: f64 = 99.5;
const WRAPPER_PCT: f64 = 100.0;
const REMOTE_PCT: f64 = 99.5;
