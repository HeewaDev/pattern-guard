//! The other half of measuring BOLA detection: customers who use the shop's API as
//! intended, through the gateway, while `[bola]` watches. Every object they open is
//! theirs, shared with them, or public, so every `[bola]` signal they raise is a false
//! one.
//!
//! Each customer of the shop (`data::CUSTOMER_COUNT`) runs `sessions` sessions, from their
//! own client address, all interleaved at random and all within one `[bola]` window (the
//! hardest case: nothing is forgotten in between). A session:
//!
//! - lists their orders (`GET /api/orders`), and with even odds the next pages;
//! - opens some of the orders listed, some twice;
//! - sometimes creates an order and opens it (from `Location`), then lists again;
//! - sometimes opens their own wishlist (after `GET /api/lists`), featured public lists
//!   (after `GET /api/lists/featured`), a friend's list from a shared link (never listed
//!   for them), or a stale link to an order that does not exist (404).
//!
//! The *cached list* variant is reported on its own: an app that keeps its order list and
//! opens orders straight away, after the gateway restarted without persistence (or
//! forgot the user), so it never sees the list. That is the case the default thresholds
//! can flag.
//!
//! The gateway runs the harness config in detect mode, so that nothing another layer
//! decides keeps a response (and what it teaches) from the customer.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::app::{PAGE, data};
use crate::attack::Probe;
use crate::harness::{self, HttpClient, Settings};
use crate::rng::Rng;

/// What a customer does next.
#[derive(Debug, Clone)]
enum Step {
    /// `GET /api/orders?page=N` (with even odds, the next page follows when there is one).
    List {
        page: usize,
    },
    /// Open `n` of the orders listed so far (`twice`: odds of opening one again).
    OpenListed {
        n: usize,
        twice: f64,
    },
    Create,
    OpenCreated,
    OwnList,
    /// Open their wishlist, as `GET /api/lists` listed it.
    OpenOwnList {
        id: i64,
    },
    Featured {
        n: usize,
    },
    FriendsList,
    Stale,
    /// Open `n` of their orders without listing them (the cached-list variant).
    OpenCached {
        n: usize,
    },
}

/// A customer and what they have seen.
struct Customer {
    name: String,
    token: String,
    ip: IpAddr,
    steps: Vec<Step>,
    /// Orders seen in their own lists.
    listed: Vec<i64>,
    created: Option<i64>,
    lists_seen: Vec<i64>,
}

/// Counts for one kind of request.
#[derive(Debug, Clone, Default)]
pub struct Kind {
    pub requests: usize,
    pub flagged: usize,
}

/// The benign simulation's results.
#[derive(Debug, Clone, Default)]
pub struct BenignResult {
    pub cached: bool,
    pub customers: usize,
    pub sessions: usize,
    pub requests: usize,
    /// Requests to `[bola]` endpoints (`/api/orders/{id}`, `/api/lists/{id}`).
    pub object_requests: usize,
    /// Requests that raised a `[bola]` signal: all false.
    pub flagged: usize,
    pub customers_flagged: usize,
    /// By kind of request (`open listed order`, `featured list`, …).
    pub by_kind: BTreeMap<&'static str, Kind>,
    /// Responses by status.
    pub statuses: BTreeMap<u16, usize>,
}

fn session(rng: &mut Rng, cached: bool) -> Vec<Step> {
    let mut s = Vec::new();
    if cached {
        s.push(Step::OpenCached {
            n: 3 + rng.below(6),
        });
        return s;
    }
    s.push(Step::List { page: 1 });
    s.push(Step::OpenListed {
        n: 1 + rng.below(6),
        twice: 0.3,
    });
    if rng.chance(0.3) {
        s.push(Step::Create);
        s.push(Step::OpenCreated);
        if rng.chance(0.5) {
            s.push(Step::List { page: 1 });
        }
    }
    if rng.chance(0.5) {
        s.push(Step::OwnList);
    }
    if rng.chance(0.4) {
        s.push(Step::Featured {
            n: 1 + rng.below(3),
        });
    }
    if rng.chance(0.15) {
        s.push(Step::FriendsList);
    }
    if rng.chance(0.05) {
        s.push(Step::Stale);
    }
    s
}

fn probe(c: &Customer, method: &str, target: String) -> Probe {
    Probe {
        method: method.into(),
        target,
        headers: vec![
            ("user-agent".into(), crate::attack::USER_AGENT.into()),
            ("accept".into(), "application/json".into()),
            ("authorization".into(), format!("Bearer {}", c.token)),
        ],
        client_ip: Some(c.ip),
        ..Default::default()
    }
}

/// The ids of `"key": [{"id": …}, …]` in a JSON response.
fn ids(body: &str, key: &str) -> Vec<i64> {
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    (v[key].as_array().into_iter().flatten())
        .filter_map(|o| o["id"].as_i64())
        .collect()
}

/// Runs the simulation (see the module docs): `sessions` per customer, through a gateway
/// on `set.gateway_config` in detect mode. `cached`: the cached-list variant.
pub async fn run(
    set: &Settings,
    sessions: usize,
    cached: bool,
    seed: u64,
) -> Result<BenignResult, String> {
    let app = crate::app::start().await.map_err(|e| e.to_string())?;
    let config = set
        .gateway_config
        .replace("mode = \"prevent\"", "mode = \"detect\"");
    let gw = harness::start_gateway(&config, app).await?;
    let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();
    let mut rng = Rng::new(seed ^ 0xbe_9a);
    let mut customers: Vec<Customer> = (0..data::CUSTOMER_COUNT)
        .map(|i| {
            let name = data::customer(i);
            let mut steps = Vec::new();
            for _ in 0..sessions {
                steps.extend(session(&mut rng, cached));
            }
            steps.reverse(); // popped from the end
            Customer {
                token: data::token(&name),
                ip: IpAddr::V4(Ipv4Addr::new(10, 7, (i / 250) as u8, 1 + (i % 250) as u8)),
                name,
                steps,
                listed: Vec::new(),
                created: None,
                lists_seen: Vec::new(),
            }
        })
        .collect();
    let mut r = BenignResult {
        cached,
        customers: customers.len(),
        sessions: customers.len() * sessions,
        ..Default::default()
    };
    let mut flagged_customers = std::collections::BTreeSet::new();
    let mut seen_flagged = 0u64;
    loop {
        let active: Vec<usize> = (0..customers.len())
            .filter(|&i| !customers[i].steps.is_empty())
            .collect();
        if active.is_empty() {
            break;
        }
        let i = *rng.pick(&active);
        let step = customers[i].steps.pop().expect("active");
        // (kind, request) pairs of this step
        let c = &customers[i];
        let mut reqs: Vec<(&'static str, Probe)> = Vec::new();
        match &step {
            Step::List { page } => reqs.push((
                "list orders",
                probe(c, "GET", format!("/api/orders?page={page}")),
            )),
            Step::OpenListed { n, twice } => {
                let mut listed = c.listed.clone();
                for _ in 0..*n {
                    if listed.is_empty() {
                        break;
                    }
                    let id = listed.swap_remove(rng.below(listed.len()));
                    for _ in 0..(1 + usize::from(rng.chance(*twice))) {
                        let p = probe(c, "GET", format!("/api/orders/{id}"));
                        reqs.push(("open a listed order", p));
                    }
                }
            }
            Step::Create => reqs.push(("create an order", probe(c, "POST", "/api/orders".into()))),
            Step::OpenCreated => {
                if let Some(id) = c.created {
                    let p = probe(c, "GET", format!("/api/orders/{id}"));
                    reqs.push(("open the order just created", p));
                }
            }
            Step::OwnList => reqs.push(("list wishlists", probe(c, "GET", "/api/lists".into()))),
            Step::OpenOwnList { id } => {
                let p = probe(c, "GET", format!("/api/lists/{id}"));
                reqs.push(("open their own wishlist", p));
            }
            Step::Featured { n } => {
                reqs.push((
                    "list featured lists",
                    probe(c, "GET", "/api/lists/featured".into()),
                ));
                for k in 0..*n {
                    let id = data::FEATURED_LISTS[(i + k) % data::FEATURED_LISTS.len()];
                    let p = probe(c, "GET", format!("/api/lists/{id}"));
                    reqs.push(("open a featured public list", p));
                }
            }
            Step::FriendsList => {
                let friend = data::customer((i + 1 + rng.below(20)) % data::CUSTOMER_COUNT);
                let id = data::list_of(&friend).expect("a customer");
                let p = probe(c, "GET", format!("/api/lists/{id}"));
                reqs.push(("open a friend's list from a link", p));
            }
            Step::Stale => {
                let id = 4000 + rng.below(900);
                let p = probe(c, "GET", format!("/api/orders/{id}"));
                reqs.push(("open a stale link (404)", p));
            }
            Step::OpenCached { n } => {
                let mine = data::orders_of(&c.name);
                for id in mine.iter().take(*n) {
                    let p = probe(c, "GET", format!("/api/orders/{id}"));
                    reqs.push(("open a cached order (no list)", p));
                }
            }
        }
        for (kind, p) in reqs {
            let obs = harness::send(&client, gw.addr, &p, true).await;
            r.requests += 1;
            *r.statuses.entry(obs.status).or_default() += 1;
            let k = r.by_kind.entry(kind).or_default();
            k.requests += 1;
            let path = p.target.split('?').next().unwrap_or("");
            let object = (path.starts_with("/api/orders/") || path.starts_with("/api/lists/"))
                && path != "/api/lists/featured";
            if object {
                r.object_requests += 1;
                let now = harness::bola_flagged(&client, gw.admin).await;
                if now > seen_flagged {
                    seen_flagged = now;
                    r.flagged += 1;
                    k.flagged += 1;
                    flagged_customers.insert(i);
                }
            }
            let c = &mut customers[i];
            match &step {
                Step::List { page } => {
                    let got = ids(&obs.body, "orders");
                    for id in &got {
                        if !c.listed.contains(id) {
                            c.listed.push(*id);
                        }
                    }
                    let v: serde_json::Value = serde_json::from_str(&obs.body).unwrap_or_default();
                    // the next page, with even odds, as a customer scrolls on
                    if v["next_page"].is_u64() && got.len() == PAGE && rng.chance(0.5) {
                        c.steps.push(Step::List { page: page + 1 });
                    }
                }
                Step::Create => {
                    c.created = (obs.headers.iter())
                        .find(|(k, _)| k == "location")
                        .and_then(|(_, v)| v.rsplit('/').next()?.parse().ok());
                }
                Step::OwnList => {
                    c.lists_seen = ids(&obs.body, "lists");
                    if let Some(&id) = c.lists_seen.first() {
                        c.steps.push(Step::OpenOwnList { id });
                    }
                }
                _ => {}
            }
        }
    }
    r.customers_flagged = flagged_customers.len();
    Ok(r)
}

/// The results as Markdown.
pub fn markdown(results: &[BenignResult]) -> String {
    use std::fmt::Write as _;
    let mut s = String::from(
        "## BOLA: benign customers through the gateway\n\nEvery object these customers open is theirs, shared with them or public, so every `[bola]` signal is a false one. All sessions fall into one `[bola]` window.\n\n| variant | customers · sessions | requests | object requests | false signals | rate | customers flagged |\n|---|---|---|---|---|---|---|\n",
    );
    for r in results {
        let _ = writeln!(
            s,
            "| {} | {} · {} | {} | {} | {} | {:.2} % | {} |",
            if r.cached {
                "cached list (no list seen)"
            } else {
                "normal use"
            },
            r.customers,
            r.sessions,
            r.requests,
            r.object_requests,
            r.flagged,
            100.0 * r.flagged as f64 / r.object_requests.max(1) as f64,
            r.customers_flagged
        );
    }
    s.push_str("\n| variant | kind of request | requests | false signals |\n|---|---|---|---|\n");
    for r in results {
        for (k, v) in &r.by_kind {
            let _ = writeln!(
                s,
                "| {} | {k} | {} | {} |",
                if r.cached {
                    "cached list"
                } else {
                    "normal use"
                },
                v.requests,
                v.flagged
            );
        }
    }
    s
}
