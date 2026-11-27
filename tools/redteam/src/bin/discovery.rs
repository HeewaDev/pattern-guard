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

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::observability::apispec::ApiSpec;
use pattern_guard_gateway::observability::discovery;
use tokio::net::TcpListener;

type HttpClient = Client<HttpConnector, Full<Bytes>>;

const USAGE: &str =
    "usage: discovery [--seed N] [--hours H] [--workers N] [--draft FILE (prefix for the drafts)]";

/// One request to replay.
#[derive(Clone)]
struct Req {
    method: String,
    target: String,
    ip: String,
    ua: String,
    headers: Vec<(&'static str, String)>,
    body: String,
}

/// An application that answers with the status in `x-sim-status` (the simulator's).
async fn start_status_app() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let status = req
                        .headers()
                        .get("x-sim-status")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse().ok())
                        .and_then(|s| StatusCode::from_u16(s).ok())
                        .unwrap_or(StatusCode::OK);
                    let _ = req.into_body().collect().await;
                    let mut r = Response::new(Full::new(Bytes::from_static(b"{\"ok\":true}")));
                    *r.status_mut() = status;
                    r.headers_mut()
                        .insert("content-type", "application/json".parse().expect("ct"));
                    if status.is_redirection() {
                        r.headers_mut()
                            .insert("location", "/".parse().expect("loc"));
                    }
                    Ok::<_, Infallible>(r)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// A gateway in detect mode with API discovery, in front of `upstream`.
async fn start_gateway(upstream: SocketAddr) -> (SocketAddr, SocketAddr) {
    let toml = format!(
        "upstream = \"http://{upstream}\"\nmode = \"detect\"\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n"
    );
    let cfg = GatewayConfig::from_toml_str(&toml).expect("gateway config");
    let state = pattern_guard_gateway::build_state(cfg).expect("gateway state");
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let al = TcpListener::bind("127.0.0.1:0").await.expect("bind admin");
    let (addr, admin) = (
        l.local_addr().expect("addr"),
        al.local_addr().expect("addr"),
    );
    pattern_guard_gateway::start_background(&state, Some(al)).expect("background");
    tokio::spawn(pattern_guard_gateway::serve(state, l));
    (addr, admin)
}

/// Sends `reqs` through `addr` with `workers` concurrent clients, in order; returns the
/// status each one got.
async fn replay(addr: SocketAddr, reqs: Arc<Vec<Req>>, workers: usize) -> Vec<u16> {
    let next = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..workers {
        let (reqs, next) = (reqs.clone(), next.clone());
        tasks.push(tokio::spawn(async move {
            let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();
            let mut got = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(r) = reqs.get(i) else {
                    return got;
                };
                let mut b = Request::builder()
                    .method(r.method.as_str())
                    .uri(format!("http://{addr}{}", r.target))
                    .header("x-forwarded-for", r.ip.as_str())
                    .header("user-agent", r.ua.as_str());
                for (k, v) in &r.headers {
                    b = b.header(*k, v.as_str());
                }
                let req = b
                    .body(Full::new(Bytes::from(r.body.clone())))
                    .expect("request");
                let status = match client.request(req).await {
                    Ok(resp) => {
                        let s = resp.status().as_u16();
                        let _ = resp.into_body().collect().await;
                        s
                    }
                    Err(_) => 0,
                };
                got.push((i, status));
            }
        }));
    }
    let mut statuses = vec![0u16; reqs.len()];
    for t in tasks {
        for (i, s) in t.await.expect("worker") {
            statuses[i] = s;
        }
    }
    statuses
}

async fn get(addr: SocketAddr, path: &str) -> String {
    let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();
    let resp = client
        .request(
            Request::get(format!("http://{addr}{path}"))
                .body(Full::new(Bytes::new()))
                .expect("request"),
        )
        .await
        .expect("admin endpoint");
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    String::from_utf8_lossy(&body).into_owned()
}

/// The simulator's traffic as requests, in time order.
fn simulated(seed: u64, hours: u32) -> Vec<Req> {
    let mut recs = pattern_guard_eval::sim::generate(seed, hours, false);
    recs.sort_by(|a, b| a.t.total_cmp(&b.t));
    recs.into_iter()
        .enumerate()
        .map(|(i, r)| {
            let path = r.path.split('?').next().unwrap_or("").to_string();
            let mut headers = vec![("x-sim-status", r.status.to_string())];
            let body = match (r.method, path.as_str()) {
                ("POST", "/login") => {
                    headers.push(("content-type", "application/x-www-form-urlencoded".into()));
                    format!("username=user{}&password=secret{}", i % 97, i % 13)
                }
                ("POST", "/api/cart") => {
                    headers.push(("content-type", "application/json".into()));
                    format!(r#"{{"product_id": {}, "qty": {}}}"#, i % 5000, 1 + i % 3)
                }
                ("POST", _) => {
                    headers.push(("content-type", "application/json".into()));
                    format!(r#"{{"id": {}}}"#, i % 1000)
                }
                _ => String::new(),
            };
            Req {
                method: r.method.to_string(),
                target: r.path,
                ip: r.ip,
                ua: r.ua.to_string(),
                headers,
                body,
            }
        })
        .collect()
}

/// Benign browsing of the demo shop: the pages and API a customer uses.
fn shop_browsing(seed: u64) -> Vec<Req> {
    use pattern_guard_redteam::app::data;
    let mut rng = pattern_guard_redteam::rng::Rng::new(seed);
    let ua = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0";
    let words = ["cup", "grinder", "kettle", "milk jug", "beans", "filter"];
    let mut out = Vec::new();
    for visitor in 0..200u64 {
        let ip = format!("198.51.100.{}", 1 + visitor % 250);
        let req = |method: &str,
                   target: String,
                   headers: Vec<(&'static str, String)>,
                   body: String| Req {
            method: method.into(),
            target,
            ip: ip.clone(),
            ua: ua.into(),
            headers,
            body,
        };
        out.push(req("GET", "/".into(), vec![], String::new()));
        for _ in 0..1 + rng.below(4) {
            let id = 1 + rng.below(5);
            out.push(req(
                "GET",
                format!("/products?id={id}"),
                vec![],
                String::new(),
            ));
        }
        let q = words[rng.below(words.len())].replace(' ', "+");
        out.push(req("GET", format!("/search?q={q}"), vec![], String::new()));
        if rng.below(3) == 0 {
            out.push(req(
                "GET",
                "/download?file=report.pdf".into(),
                vec![],
                String::new(),
            ));
        }
        if rng.below(4) == 0 {
            out.push(req("GET", "/robots.txt".into(), vec![], String::new()));
        }
        if rng.below(5) == 0 {
            let form = vec![(
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            )];
            out.push(req(
                "POST",
                "/tools/ping".into(),
                form,
                "host=127.0.0.1".into(),
            ));
        }
        if rng.below(2) == 0 {
            let form = vec![(
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            )];
            let body = format!(
                "username={}&password=guess{}",
                data::ATTACKER_USER,
                rng.below(9)
            );
            out.push(req("POST", "/login".into(), form, body));
            let auth = vec![(
                "authorization",
                format!("Bearer {}", data::attacker_token()),
            )];
            for id in [1002, 1077] {
                out.push(req(
                    "GET",
                    format!("/api/orders/{id}"),
                    auth.clone(),
                    String::new(),
                ));
            }
        }
    }
    out
}

struct Coverage {
    requests: usize,
    served_requests: usize,
    covered_requests: usize,
    routes: BTreeSet<(String, String)>,
    covered: BTreeSet<(String, String)>,
    templates: BTreeSet<(String, String)>,
    covered_templates: BTreeSet<(String, String)>,
    operations: usize,
}

fn coverage(reqs: &[Req], statuses: &[u16], draft: &ApiSpec) -> Coverage {
    let mut c = Coverage {
        requests: reqs.len(),
        served_requests: 0,
        covered_requests: 0,
        routes: BTreeSet::new(),
        covered: BTreeSet::new(),
        templates: BTreeSet::new(),
        covered_templates: BTreeSet::new(),
        operations: draft.operations().len(),
    };
    for (r, &status) in reqs.iter().zip(statuses) {
        if status == 0 || !discovery::evidence(status) {
            continue;
        }
        c.served_requests += 1;
        let path = r.target.split('?').next().unwrap_or("/").to_string();
        let route = (r.method.clone(), path.clone());
        let template = (r.method.clone(), discovery::template(&path));
        let hit = draft.find(&r.method, &path).is_some();
        if hit {
            c.covered_requests += 1;
            c.covered.insert(route.clone());
            c.covered_templates.insert(template.clone());
        }
        c.routes.insert(route);
        c.templates.insert(template);
    }
    c
}

fn pct(a: usize, b: usize) -> f64 {
    if b == 0 {
        100.0
    } else {
        100.0 * a as f64 / b as f64
    }
}

fn report(name: &str, c: &Coverage, took: f64) {
    println!("## {name}");
    println!(
        "- {} requests replayed in {took:.1} s, {} answered with evidence of a route",
        c.requests, c.served_requests
    );
    println!("- draft OpenAPI: {} operations", c.operations);
    println!(
        "- coverage by route (distinct METHOD path): {}/{} = {:.1} %",
        c.covered.len(),
        c.routes.len(),
        pct(c.covered.len(), c.routes.len())
    );
    println!(
        "- coverage by route template: {}/{} = {:.1} %",
        c.covered_templates.len(),
        c.templates.len(),
        pct(c.covered_templates.len(), c.templates.len())
    );
    println!(
        "- coverage by request: {}/{} = {:.2} %",
        c.covered_requests,
        c.served_requests,
        pct(c.covered_requests, c.served_requests)
    );
    let missing: Vec<String> = c
        .templates
        .difference(&c.covered_templates)
        .take(10)
        .map(|(m, t)| format!("{m} {t}"))
        .collect();
    if !missing.is_empty() {
        println!("- not covered (first 10 templates): {}", missing.join(", "));
    }
    println!();
}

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
