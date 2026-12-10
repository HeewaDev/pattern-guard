//! `oa_replay`: the open-appsec WAF Comparison Project's recorded requests through the
//! gateway's WAF, offline, in seconds instead of a half-hour run through the real gateway
//! (`scripts/bench_openappsec.sh`). A measuring tool: tested by us only, against that
//! run's decision log; the benchmark itself stays the reference.
//!
//! ```text
//! cargo run --release -p pattern-guard-redteam --bin oa_replay -- \
//!     tools/eval/data/openappsec/datasets-dev/Legitimate [--paranoia 1] [--json run.json] \
//!     [--diff earlier.json] [--show <class|indicator|location> [--limit 10]]
//! ```
//!
//! Tune on the development halves only. The hold-out halves are run through it too, but only
//! for their totals, once per change and never to look at what they block; the figures that
//! count as outside evidence also come through the running gateway (`scripts/bench_openappsec.sh`).

mod client;
mod gateway;
mod tally;

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use pattern_guard::waf::{Finding, Inspector, ValueView};
use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::state::Compiled;
use serde_json::json;

use gateway::Outcome;
use tally::{Example, Tally, location_key};

const USAGE: &str = "\
oa_replay DIR [options]

Replays the open-appsec WAF Comparison Project's recorded requests (DIR: a directory of
its JSON files, e.g. tools/eval/data/openappsec/datasets-dev/Legitimate) through the
gateway's WAF, offline, and counts what it blocks as the benchmark does: blocked = a WAF
block (403), out of the requests that got an answer.

Options:
  --paranoia N      [waf] paranoia (default 1)
  --config FILE     gateway config (default: tools/eval/openappsec/gateway.toml, the
                    benchmark's); its [protocol] and [waf] sections are used
  --json FILE       write the counts, and every blocked request, as JSON
  --diff OLD.json   what changed against an earlier --json: totals, requests blocked now
                    and not before (new false positives) and the reverse, by cause, and
                    every count by class, indicators and location that moved
  --show WHAT       example requests blocked for WHAT: a class, an indicator, an indicator
                    set (a+b), a location (json:sensor_data) or location kind, or
                    `protocol` for [protocol] refusals
  --limit K         --show: at most K distinct examples, one site at a time (default 10)
  --width N         --show: value shown up to N characters (default 300)
  --top N           rows per list (default 20)
  --threads N       worker threads (default: all cores)

Reproduced, as the benchmark's client (requests 2.32.5 and urllib3 2.6.3, pinned image)
sends a request and the gateway receives it:
  - Host is the gateway's, 127.0.0.1:28080 (the recorded Host is dropped), so a Referer
    is always another site's;
  - requests' default headers merged with the recorded ones in its order; values as
    Latin-1 bytes (the gateway reads non-UTF-8 bytes as U+FFFD); Content-Length set from
    the UTF-8 body, or 0 for a bodiless POST, PUT, DELETE...;
  - the request target as urllib3 and requests rewrite it: `.` and `..` segments
    removed, characters RFC 3986 doesn't allow escaped (one stray `%` escapes every `%`),
    escaped letters, digits and -._~ decoded, the fragment and an empty query dropped,
    leading slashes made one;
  - requests the client never sends (header values not Latin-1, with CR or LF or leading
    white space; bodies with lone surrogates) and recorded Content-Lengths without a
    body, which the gateway waits for: no answer (status 0), left out of the rates;
  - hyper's parser (head over 408 KiB, over 100 headers, target over 65 534 bytes,
    invalid names or bytes), max_body_bytes (413) and [protocol]: refusals with their
    own status, which the project counts as passed;
  - the WAF through the gateway's own code (proxy::payload, as proxy::handle calls it):
    inspect_body_bytes, inspect_file_bytes, flag_oversize, paranoia, log_score, block_score,
    exclude_paths, exclude_params, [[waf.exclusions]] and exclusion_packages.
Not reproduced:
  - timing: the client gives up after 0.5 s (three tries), so a slow answer (a large
    upload) counts as no answer in a real run, and its retries can log a block twice;
  - every other layer of the config (rules, access lists, rate limits, the behavioural
    engine, bans, sessions...): the benchmark's config turns them off, and a warning names
    any that is on;
  - the client's functional check, one XSS request sent before the data: the gateway's
    decision log has one WAF block more than the replay;
  - Transfer-Encoding (counted as not modelled; none in the recorded data);
  - the decision log's masking: locations are counted unmasked.
Counted as causes.py does: the strongest finding of a block is the first of equal scores
(the gateway's own reason names the last), parameter names with digits as N.
";

struct Args {
    dir: PathBuf,
    config: PathBuf,
    paranoia: u8,
    json: Option<PathBuf>,
    diff: Option<PathBuf>,
    show: Option<String>,
    limit: usize,
    width: usize,
    top: usize,
    threads: usize,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        dir: PathBuf::new(),
        config: concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../eval/openappsec/gateway.toml"
        )
        .into(),
        paranoia: 1,
        json: None,
        diff: None,
        show: None,
        limit: 10,
        width: 300,
        top: 20,
        threads: std::thread::available_parallelism().map_or(4, |n| n.get()),
    };
    let mut dir = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or(format!("{name} needs a value"));
        let number = |v: String, name: &str| -> Result<usize, String> {
            v.parse().map_err(|_| format!("{name}: not a number: {v}"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--paranoia" => {
                a.paranoia =
                    (value("--paranoia")?.parse()).map_err(|_| "--paranoia: 1 to 4".to_string())?
            }
            "--config" => a.config = value("--config")?.into(),
            "--json" => a.json = Some(value("--json")?.into()),
            "--diff" => a.diff = Some(value("--diff")?.into()),
            "--show" => a.show = Some(value("--show")?),
            "--limit" => a.limit = number(value("--limit")?, "--limit")?,
            "--width" => a.width = number(value("--width")?, "--width")?,
            "--top" => a.top = number(value("--top")?, "--top")?,
            "--threads" => a.threads = number(value("--threads")?, "--threads")?.max(1),
            s if s.starts_with('-') => return Err(format!("unknown option {s} (see --help)")),
            s if dir.is_none() => dir = Some(PathBuf::from(s)),
            s => return Err(format!("one directory only: {s}")),
        }
    }
    a.dir = dir.ok_or("the directory of recorded requests is missing (see --help)")?;
    Ok(a)
}

/// The WCP files under `dir` (its client reads `*.json` recursively), largest first so
/// the big ones start early.
fn files(dir: &Path) -> Result<Vec<(PathBuf, String, u64)>, String> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        let entries = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in entries {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            let (path, meta) = (e.path(), e.metadata().map_err(|e| e.to_string())?);
            if meta.is_dir() {
                todo.push(path);
            } else if path.extension().is_some_and(|x| x == "json") {
                let name = path
                    .strip_prefix(dir)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                out.push((path, name, meta.len()));
            }
        }
    }
    out.sort_by(|a, b| b.2.cmp(&a.2).then(a.1.cmp(&b.1)));
    Ok(out)
}

/// The config sections this replay ignores but the gateway would apply.
fn unreplayed(cfg: &GatewayConfig) -> Vec<&'static str> {
    let mut v = Vec::new();
    if !cfg.rules.is_empty() {
        v.push("[[rules]]");
    }
    if !(cfg.access.allow.is_empty()
        && cfg.access.deny.is_empty()
        && cfg.access.challenge.is_empty())
    {
        v.push("[access]");
    }
    if !cfg.rate_limits.is_empty() {
        v.push("[[rate_limits]]");
    }
    if !(cfg.operations.is_empty() && cfg.logins.is_empty()) {
        v.push("[[operations]] / [[logins]]");
    }
    if cfg.bans.enabled || !cfg.traps.paths.is_empty() {
        v.push("[bans] / [traps]");
    }
    if cfg.waf.near_duplicate.enabled {
        v.push("[waf.near_duplicate]");
    }
    if cfg.sessions.enabled {
        v.push("[sessions]");
    }
    if cfg.deception.enabled {
        v.push("[deception]");
    }
    if !cfg.detect_layers.is_empty() {
        v.push("detect_layers");
    }
    v
}

/// What a `--show` filter matches in a blocked request's strongest finding.
fn shows(what: &str, top: &Finding) -> bool {
    let mut inds = top.indicators.clone();
    inds.sort_unstable();
    what == top.class.as_str()
        || top.indicators.contains(&what)
        || what == inds.join("+")
        || what == top.location
        || what == location_key(&top.location)
        || what == tally::location(&top.location).0
}

/// `s` on one line (control characters escaped), at most `width` characters.
fn one_line(s: &str, width: usize) -> String {
    let n = s.chars().count();
    let mut out: String = s.chars().take(width).flat_map(char::escape_debug).collect();
    if n > width {
        out.push_str(&format!("… ({n} characters)"));
    }
    out
}

/// Replays one file into `t`.
fn replay_file(
    c: &Compiled,
    waf: &Inspector,
    a: &Args,
    path: &Path,
    name: &str,
    t: &mut Tally,
) -> Result<(), String> {
    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut examples: Vec<Example> = Vec::new();
    let mut seen_examples = std::collections::HashSet::new();
    let blocked_before = t.blocked;
    client::each_record(BufReader::with_capacity(1 << 20, f), &mut |i, r| {
        let i = i as u64;
        let w = match client::send(&r) {
            Ok(w) => w,
            Err(why) => return t.no_answer(why),
        };
        if w.header("transfer-encoding").is_some() {
            return t.not_modelled("Transfer-Encoding");
        }
        let want =
            |key: String, ex: &[Example]| ex.len() < a.limit && !seen_examples.contains(&key);
        match gateway::judge(c, waf, &w, None) {
            Outcome::NoAnswer(why) => t.no_answer(why),
            Outcome::Refused(status, why) => {
                t.refused(&w.method, status, &why);
                let key = format!("{status} {why} {}", w.target);
                if a.show.as_deref() == Some("protocol")
                    && why.starts_with("[protocol]")
                    && want(key.clone(), &examples)
                {
                    seen_examples.insert(key);
                    examples.push(Example {
                        file: name.to_string(),
                        index: i,
                        method: w.method.clone(),
                        target: w.target.clone(),
                        what: format!("{status} {why}"),
                        value: w.target.clone(),
                    });
                }
            }
            Outcome::Inspected {
                findings,
                blocked: false,
            } => {
                let _ = findings;
                t.passed(&w.method);
            }
            Outcome::Inspected {
                findings,
                blocked: true,
            } => {
                let Some(top) = gateway::strongest(&findings) else {
                    return;
                };
                t.block(name, i, &w.method, top);
                let Some(what) = a.show.as_deref().filter(|s| shows(s, top)) else {
                    return;
                };
                // the value the WAF read at that location (its strongest window), through
                // the same inspection; a finding that isn't a value's keeps its sample
                let mut value: Option<String> = None;
                let mut observe = |v: &ValueView<'_>| {
                    let strongest = v.top.is_some_and(|(_, s)| s == top.score);
                    if value.is_none() && v.location == top.location && strongest {
                        value = Some(v.normalised.to_string());
                    }
                };
                gateway::judge(c, waf, &w, Some(&mut observe));
                let value = value.unwrap_or_else(|| top.sample.clone());
                let key = format!(
                    "{} {}",
                    location_key(&top.location),
                    one_line(&value, a.width)
                );
                if want(key.clone(), &examples) {
                    seen_examples.insert(key);
                    let mut inds = top.indicators.clone();
                    inds.sort_unstable();
                    examples.push(Example {
                        file: name.to_string(),
                        index: i,
                        method: w.method.clone(),
                        target: w.target.clone(),
                        what: format!(
                            "{} {} at {} (score {:.1}; {})",
                            what,
                            top.class.as_str(),
                            top.location,
                            top.score,
                            inds.join("+")
                        ),
                        value,
                    });
                }
            }
        }
    })
    .map_err(|e| format!("{name}: {e}"))?;
    t.files += 1;
    if t.blocked > blocked_before {
        t.files_with_block += 1;
    }
    if !examples.is_empty() {
        t.examples.insert(name.to_string(), examples);
    }
    Ok(())
}

fn run(a: &Args) -> Result<(), String> {
    let started = Instant::now();
    let mut cfg = GatewayConfig::load(&a.config)?;
    cfg.waf.paranoia = a.paranoia;
    cfg.log.decisions = None;
    let skipped = unreplayed(&cfg);
    let c = Compiled::compile(cfg)?;
    let files = files(&a.dir)?;
    if files.is_empty() {
        return Err(format!("no *.json files under {}", a.dir.display()));
    }
    let next = AtomicUsize::new(0);
    let threads = a.threads.min(files.len());
    let results: Vec<Result<Tally, String>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    // One inspector per worker, built once (about 0.3 s and 17 MB each). A
                    // shared one is ~1.75x slower past 8 threads: the regex crate keeps its
                    // lazy-DFA caches in 8 stacks, and a thread that finds its stack locked
                    // gets a fresh, cold cache.
                    let waf = Inspector::new();
                    let mut t = Tally::default();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some((path, name, _)) = files.get(i) else {
                            break;
                        };
                        replay_file(&c, &waf, a, path, name, &mut t)?;
                    }
                    Ok(t)
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap_or_else(|_| Err("a worker panicked".into())))
            .collect()
    });
    let mut t = Tally::default();
    for r in results {
        t.merge(r?);
    }
    let secs = started.elapsed().as_secs_f64();

    println!(
        "oa_replay: {} ({} files), config {}, [waf] paranoia = {}",
        a.dir.display(),
        t.files,
        a.config.display(),
        a.paranoia
    );
    if !skipped.is_empty() {
        println!(
            "warning: the config sets {}, which this replay doesn't apply (it replays [protocol] and [waf] only)",
            skipped.join(", ")
        );
    }
    print!("{}", t.report(a.top));
    println!("replayed in {secs:.1} s on {threads} threads");

    let run = json!({
        "dataset": a.dir.display().to_string(),
        "config": a.config.display().to_string(),
        "paranoia": a.paranoia,
    });
    let doc = t.to_json(run);
    if let Some(p) = &a.json {
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        std::fs::write(p, text + "\n").map_err(|e| format!("{}: {e}", p.display()))?;
        println!("counts written to {}", p.display());
    }
    if let Some(p) = &a.diff {
        let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
        let old: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        println!("\nchanges against {}:", p.display());
        print!("{}", tally::diff(&old, &doc, a.top));
    }
    if let Some(what) = &a.show {
        // one example per site in turn, sites by name, so a few busy sites don't fill it
        let mut by_file: Vec<(&String, &Vec<Example>)> = t.examples.iter().collect();
        by_file.sort_by_key(|(f, _)| *f);
        let (mut shown, mut round) = (Vec::new(), 0);
        let mut keys = std::collections::HashSet::new();
        while shown.len() < a.limit && by_file.iter().any(|(_, v)| v.len() > round) {
            for (_, v) in &by_file {
                if let Some(e) = v.get(round) {
                    if shown.len() < a.limit && keys.insert((e.what.clone(), e.value.clone())) {
                        shown.push(e);
                    }
                }
            }
            round += 1;
        }
        println!(
            "\nexamples for {what} ({} shown; values as the WAF read them: decoded, lower-cased):",
            shown.len()
        );
        for e in shown {
            let target = one_line(&e.target, 160);
            println!("  {}#{}  {} {}", e.file, e.index, e.method, target);
            println!("    {}", e.what);
            println!("    {}", one_line(&e.value, a.width));
        }
    }
    Ok(())
}

fn main() {
    let a = match args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("oa_replay: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(&a) {
        eprintln!("oa_replay: {e}");
        std::process::exit(1);
    }
}
