//! `discovery`: how much of the observed API the gateway's draft OpenAPI covers.
//!
//! ```text
//! cargo run --release -p pattern-guard-redteam --bin discovery -- [--seed N] [--hours H]
//!     [--workers N] [--draft FILE]
//! ```
//!
//! Two runs, each through its own gateway (in process, detect mode, API discovery on):
//!
//! 1. **Simulated site**: the `tools/eval` traffic simulator's requests (shoppers, office
//!    NAT, dashboards, API clients, scrapers, scanners, credential stuffing, …) replayed in
//!    time order against an application that answers each one with the status the
//!    simulator recorded. POSTs carry a plausible form or JSON body.
//! 2. **Demo shop**: benign browsing of the red-team demo shop (`src/app`), which answers
//!    for itself.
//!
//! Each run then exports `/inventory/openapi.json` from the admin port, loads it the way
//! `[api] spec` would, and counts the observed routes it documents. It also exports a
//! draft halfway through and counts how many of the routes first seen in the second half
//! that earlier draft already documents (out of sample: do the templates generalise to
//! ids and pages the gateway hadn't seen?). An observed route is a
//! distinct `METHOD path` (query dropped) that the application answered with evidence that
//! it exists: a 2xx or 304, or a 3xx for methods other than `GET` and `HEAD`, the rule the
//! inventory uses (`discovery::evidence`). The inventory also needs the request to be clean
//! and, for a route the spec doesn't document, evidence from `[api] confirm_clients`
//! distinct clients, so routes only attackers or one client used are not in the draft. The
//! share is also given per route template and per request.

mod coverage;
mod servers;
mod traffic;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use pattern_guard_gateway::observability::apispec::ApiSpec;

use coverage::{Coverage, coverage, pct, report};
use servers::{get, replay, start_gateway, start_status_app};
use traffic::{Req, shop_browsing, simulated};

const USAGE: &str =
    "usage: discovery [--seed N] [--hours H] [--workers N] [--draft FILE (prefix for the drafts)]";

async fn run(
    name: &str,
    upstream: SocketAddr,
    reqs: Vec<Req>,
    workers: usize,
    draft_file: Option<String>,
) -> Coverage {
    let (addr, admin) = start_gateway(upstream).await;
    // the first half, a draft, then the second half and the final draft
    let half = reqs.len() / 2;
    let started = Instant::now();
    let mut statuses = replay(addr, Arc::new(reqs[..half].to_vec()), workers).await;
    let early = get(admin, "/inventory/openapi.json").await;
    statuses.extend(replay(addr, Arc::new(reqs[half..].to_vec()), workers).await);
    let took = started.elapsed().as_secs_f64();
    let draft = get(admin, "/inventory/openapi.json").await;
    if let Some(f) = draft_file {
        std::fs::write(&f, &draft).expect("write the draft");
    }
    let spec = ApiSpec::from_json_str(&draft).expect("the draft loads as a spec");
    let c = coverage(&reqs, &statuses, &spec);
    let inv: serde_json::Value =
        serde_json::from_str(&get(admin, "/inventory").await).expect("inventory");
    let params: usize = (inv["routes"].as_array().into_iter().flatten())
        .map(|r| r["params"].as_array().map_or(0, Vec::len))
        .sum();
    report(name, &c, took);
    println!(
        "  (inventory: {} routes, {params} parameters learned)",
        inv["count"]
    );
    // Out of sample: the draft exported after the first half, against the routes first
    // seen in the second half (new ids, new pages): do the templates generalise?
    let early = ApiSpec::from_json_str(&early).expect("the early draft loads as a spec");
    let seen: BTreeSet<(String, String)> = coverage(&reqs[..half], &statuses[..half], &early)
        .routes
        .into_iter()
        .collect();
    let later = coverage(&reqs[half..], &statuses[half..], &early);
    let new: Vec<&(String, String)> = later.routes.difference(&seen).collect();
    let new_covered = new.iter().filter(|r| later.covered.contains(*r)).count();
    println!(
        "  (out of sample: the draft after the first half covers {}/{} = {:.1} % of the routes first seen in the second half, {:.2} % of its requests)\n",
        new_covered,
        new.len(),
        pct(new_covered, new.len()),
        pct(later.covered_requests, later.served_requests)
    );
    c
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts: BTreeMap<&str, String> = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--seed" | "--hours" | "--workers" | "--draft", Some(v)) => {
                opts.insert(
                    match args[i].as_str() {
                        "--seed" => "seed",
                        "--hours" => "hours",
                        "--workers" => "workers",
                        _ => "draft",
                    },
                    v.clone(),
                );
                i += 2;
            }
            _ => {
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
    }
    let num = |k: &str, d: u64| -> u64 {
        opts.get(k).map_or(d, |v| {
            v.parse().unwrap_or_else(|_| {
                eprintln!("{USAGE}");
                std::process::exit(2)
            })
        })
    };
    let (seed, hours, workers) = (
        num("seed", 1),
        num("hours", 1) as u32,
        num("workers", 16) as usize,
    );
    let draft = opts.get("draft").cloned();
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    rt.block_on(async {
        println!("# API discovery coverage (seed {seed}, {hours} h of simulated traffic)\n");
        let app = start_status_app().await;
        let sim = run(
            "Simulated site (tools/eval traffic)",
            app,
            simulated(seed, hours),
            workers,
            draft.as_ref().map(|d| format!("{d}.sim.json")),
        )
        .await;
        let shop_app = pattern_guard_redteam::app::start()
            .await
            .expect("demo shop");
        let shop = run(
            "Demo shop (red-team app, benign browsing)",
            shop_app,
            shop_browsing(seed),
            workers,
            draft.as_ref().map(|d| format!("{d}.shop.json")),
        )
        .await;
        let routes = sim.routes.len() + shop.routes.len();
        let covered = sim.covered.len() + shop.covered.len();
        println!(
            "**Both: {covered}/{routes} observed routes covered = {:.1} %**",
            pct(covered, routes)
        );
    });
}
