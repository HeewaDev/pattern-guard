//! The behavioural engine on a quiet API ([`quiet_api`]): a mobile app whose installs
//! share one user agent, supplier webhooks, staff browsers and a health probe, about one
//! request every 6–7 seconds with quiet nights; first the legitimate traffic alone, then
//! with a little attack traffic. Built from deployment A's first day
//! (`docs/LIVE-FINDINGS.md`), to show the class of fault seen there, which `realworld_eval`
//! (one busy site, mostly browsers) can't.
//!
//! `cargo run --release -p pattern-guard-eval --bin quiet_api_eval [-- --seed N] [--hours H] [--model M] [--evidence-half X] [--undeclared]`
//!
//! The webhook routes are declared as called by other servers (`Event::server_to_server`,
//! the gateway's `[clients]` with `kind = "server"`), as an operator would declare them;
//! `--undeclared` leaves them unmarked. `--evidence-half X` sets `adaptive.evidence_half`
//! (0: every pooled ratio at full weight). `--evidence-half 0 --undeclared` is the engine
//! deployment A ran on its first day.
//!
//! By default seeds 1–5, 24 simulated hours each, the default engine config (deployment A's)
//! with the built-in (or given) model. Each request is assessed when it arrives and its status
//! reported when it is answered, so parallel requests are in flight together, as behind the
//! gateway. Per seed, and as the mean of the seeds' percentages, it prints the share of
//! requests delayed, challenged and blocked per client class. Then, for the wrongly stopped
//! legitimate requests: where they fall in their address's history, the time of day, the
//! routes and the reasons. `DUMP=1` also lists each of them (time, address, its place in the
//! address's history, request, decision, risk, reasons).
//!
//! `chall+block%` is what a gateway with the challenge disabled blocks (it turns a challenge
//! into a block), and what an app or a server meets either way: neither can solve the
//! proof-of-work challenge.
//!
//! Not gated: the current engine fails this scenario (LIVE-FINDINGS A-1 to A-3).

use pattern_guard::{Decision, Guard, Model};
use pattern_guard_eval::gates::pct;
use pattern_guard_eval::sim::quiet_api::{self, Client, Req};

use std::collections::{BTreeMap, HashMap, HashSet};

const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

#[derive(Default, Clone)]
struct Row {
    total: usize,
    delay: usize,
    challenge: usize,
    block: usize,
    addresses: HashSet<String>,
    addresses_stopped: HashSet<String>,
}

impl Row {
    fn stopped(&self) -> usize {
        self.delay + self.challenge + self.block
    }

    /// stopped, delay, challenge, block, challenge + block, in % of the requests
    fn pcts(&self) -> [f64; 5] {
        let p = |n: usize| pct(n, self.total);
        [
            p(self.stopped()),
            p(self.delay),
            p(self.challenge),
            p(self.block),
            p(self.challenge + self.block),
        ]
    }

    fn add(&mut self, o: &Row) {
        self.total += o.total;
        self.delay += o.delay;
        self.challenge += o.challenge;
        self.block += o.block;
        self.addresses.extend(o.addresses.iter().cloned());
        self.addresses_stopped
            .extend(o.addresses_stopped.iter().cloned());
    }
}

/// The legitimate requests of one client class: when they came, and what the wrongly
/// stopped ones were.
#[derive(Default)]
struct Why {
    /// Requests and stopped requests at 00–06, 06–12, 12–18 and 18–24 h.
    by_time: [(usize, usize); 4],
    /// By the request's place among its address's requests: 1st, 2nd–5th, later.
    position: [usize; 3],
    /// `METHOD /path/{id}` of the stopped requests.
    routes: HashMap<String, usize>,
    reasons: HashMap<String, usize>,
}

/// The path without its query, ids replaced: `/v2/orders/{id}`.
fn template(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let id = |s: &str| {
        !s.is_empty()
            && (s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit())))
    };
    let segments: Vec<&str> = path
        .split('/')
        .map(|s| if id(s) { "{id}" } else { s })
        .collect();
    segments.join("/")
}

#[derive(Default)]
struct Outcome {
    rows: BTreeMap<Client, Row>,
    why: BTreeMap<Client, Why>,
}

impl Outcome {
    fn total(&self, attacks: bool) -> Row {
        let mut all = Row::default();
        for (_, r) in self.rows.iter().filter(|(c, _)| c.is_attack() == attacks) {
            all.add(r);
        }
        all
    }
}

/// `dump`: print every wrongly stopped legitimate request.
fn run(guard: &Guard, reqs: &[&Req], dump: bool, declared: bool) -> Outcome {
    let events: Vec<_> = reqs
        .iter()
        .map(|r| {
            let e = quiet_api::to_event(&r.rec);
            if declared && r.client == Client::Webhook {
                e.server_to_server()
            } else {
                e
            }
        })
        .collect();
    // arrivals and answers in time order (an answer first at the same instant)
    let mut steps: Vec<(f64, bool, usize)> = Vec::with_capacity(2 * reqs.len());
    for (i, r) in reqs.iter().enumerate() {
        steps.push((r.rec.t, true, i));
        steps.push((r.answered, false, i));
    }
    steps.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut out = Outcome::default();
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for (_, arrival, i) in steps {
        let r = reqs[i];
        if !arrival {
            guard.observe_response(&events[i], r.rec.status);
            continue;
        }
        let a = guard.assess(&events[i]);
        let n = seen.entry(r.rec.actor.as_str()).or_insert(0);
        *n += 1;
        let quarter = (r.rec.t % 86_400.0 / 21_600.0) as usize;
        let legit = !r.client.is_attack();
        if legit {
            out.why.entry(r.client).or_default().by_time[quarter].0 += 1;
        }
        let row = out.rows.entry(r.client).or_default();
        row.total += 1;
        row.addresses.insert(r.rec.actor.clone());
        match a.decision {
            Decision::Delay(_) => row.delay += 1,
            Decision::Challenge => row.challenge += 1,
            Decision::Block => row.block += 1,
            Decision::Allow | Decision::Warn => continue,
        }
        row.addresses_stopped.insert(r.rec.actor.clone());
        if legit {
            if dump {
                let why: Vec<String> = a.reasons.iter().map(|r| r.to_string()).collect();
                println!(
                    "  {:02}:{:02}:{:06.3} {:<8} {:<20} request {n:<3} {} {} {} → {} {:.3} [{}]",
                    (r.rec.t / 3600.0) as u64 % 24,
                    (r.rec.t / 60.0) as u64 % 60,
                    r.rec.t % 60.0,
                    r.client.name(),
                    r.rec.actor,
                    r.rec.method,
                    r.rec.path,
                    r.rec.status,
                    a.decision.label(),
                    a.risk,
                    why.join(", ")
                );
            }
            let why = out.why.entry(r.client).or_default();
            why.by_time[quarter].1 += 1;
            why.position[match *n {
                1 => 0,
                2..=5 => 1,
                _ => 2,
            }] += 1;
            let route = format!("{} {}", r.rec.method, template(&r.rec.path));
            *why.routes.entry(route).or_insert(0) += 1;
            for reason in &a.reasons {
                *why.reasons.entry(reason.to_string()).or_insert(0) += 1;
            }
        }
    }
    out
}

fn header() {
    println!(
        "{:<5} {:<20} {:>8} {:>9} {:>7} {:>10} {:>7} {:>12} {:>18}",
        "seed",
        "client",
        "requests",
        "stopped%",
        "delay%",
        "challenge%",
        "block%",
        "chall+block%",
        "addresses stopped"
    );
    println!("{}", "-".repeat(104));
}

fn line(seed: &str, name: &str, total: usize, p: [f64; 5], stopped: usize, addresses: usize) {
    println!(
        "{seed:<5} {name:<20} {total:>8} {:>9.2} {:>7.2} {:>10.2} {:>7.2} {:>12.2} {:>18}",
        p[0],
        p[1],
        p[2],
        p[3],
        p[4],
        format!("{stopped}/{addresses}")
    );
}

fn row_line(seed: &str, name: &str, r: &Row) {
    line(
        seed,
        name,
        r.total,
        r.pcts(),
        r.addresses_stopped.len(),
        r.addresses.len(),
    );
}

/// The per-seed rows, then the mean of the seeds' percentages (requests and addresses
/// summed over the seeds).
fn table(title: &str, runs: &[(u64, Outcome)], attacks: bool) {
    println!("\n== {title} ==");
    header();
    // a client class, or (`None`) all legitimate or all attack requests
    let mut kinds: Vec<(&str, Option<Client>, bool)> = Vec::new();
    for c in Client::ALL
        .into_iter()
        .filter(|c| attacks || !c.is_attack())
    {
        kinds.push((c.name(), Some(c), c.is_attack()));
        if c == Client::Probe {
            kinds.push(("all legitimate", None, false));
        }
    }
    if attacks {
        kinds.push(("all attacks", None, true));
    }
    let row = |o: &Outcome, c: Option<Client>, attack: bool| match c {
        Some(c) => o.rows.get(&c).cloned().unwrap_or_default(),
        None => o.total(attack),
    };
    for (seed, o) in runs {
        for &(name, c, attack) in &kinds {
            row_line(&seed.to_string(), name, &row(o, c, attack));
        }
        println!();
    }
    for &(name, c, attack) in &kinds {
        let rows: Vec<Row> = runs.iter().map(|(_, o)| row(o, c, attack)).collect();
        let mut mean = [0.0; 5];
        for r in &rows {
            for (m, p) in mean.iter_mut().zip(r.pcts()) {
                *m += p / rows.len() as f64;
            }
        }
        line(
            "mean",
            name,
            rows.iter().map(|r| r.total).sum(),
            mean,
            rows.iter().map(|r| r.addresses_stopped.len()).sum(),
            rows.iter().map(|r| r.addresses.len()).sum(),
        );
    }
}

/// The `n` largest counts, largest first.
fn top(counts: &HashMap<&str, usize>, n: usize) -> String {
    let mut v: Vec<(&str, usize)> = counts.iter().map(|(k, c)| (*k, *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let v: Vec<String> = v.iter().take(n).map(|(k, c)| format!("{k} {c}")).collect();
    v.join(", ")
}

fn reasons(title: &str, runs: &[(u64, Outcome)]) {
    println!("\n== Wrongly stopped legitimate requests, all seeds: {title} ==");
    for c in Client::ALL.into_iter().filter(|c| !c.is_attack()) {
        let mut by_time = [(0, 0); 4];
        let mut position = [0; 3];
        let mut routes: HashMap<&str, usize> = HashMap::new();
        let mut why: HashMap<&str, usize> = HashMap::new();
        let (mut stopped, mut total) = (0, 0);
        for (_, o) in runs {
            if let Some(r) = o.rows.get(&c) {
                stopped += r.stopped();
                total += r.total;
            }
            if let Some(w) = o.why.get(&c) {
                for (b, n) in by_time.iter_mut().zip(w.by_time) {
                    b.0 += n.0;
                    b.1 += n.1;
                }
                for (p, n) in position.iter_mut().zip(w.position) {
                    *p += n;
                }
                for (k, n) in &w.routes {
                    *routes.entry(k).or_insert(0) += n;
                }
                for (k, n) in &w.reasons {
                    *why.entry(k).or_insert(0) += n;
                }
            }
        }
        if stopped == 0 {
            println!("{:<8} none of {total}", c.name());
            continue;
        }
        println!(
            "{:<8} {stopped} of {total}: the address's 1st request {}, its 2nd–5th {}, later {}",
            c.name(),
            position[0],
            position[1],
            position[2]
        );
        let times: Vec<String> = ["00–06", "06–12", "12–18", "18–24"]
            .iter()
            .zip(by_time)
            .map(|(h, (n, s))| format!("{h} h {:.2} % ({s} of {n})", pct(s, n)))
            .collect();
        println!("         stopped by time of day: {}", times.join(", "));
        println!("         routes: {}", top(&routes, 5));
        println!(
            "         reasons (requests carrying each): {}",
            top(&why, 6)
        );
    }
}

/// One line on the traffic of one seed.
fn traffic(seed: u64, hours: u32, reqs: &[Req]) {
    let mut per: BTreeMap<Client, usize> = BTreeMap::new();
    for r in reqs {
        *per.entry(r.client).or_insert(0) += 1;
    }
    let dur = hours as f64 * 3600.0;
    let in_night = |t: f64| (7200.0..18_000.0).contains(&(t % 86_400.0));
    let night = reqs.iter().filter(|r| in_night(r.rec.t)).count();
    let night_secs = (0..hours).filter(|h| (2..5).contains(&(h % 24))).count() as f64 * 3600.0;
    let mut pause = 0.0f64;
    let mut last = 0.0;
    for r in reqs.iter().filter(|r| r.client != Client::Probe) {
        pause = pause.max(r.rec.t - last);
        last = r.rec.t;
    }
    let per: Vec<String> = per
        .iter()
        .map(|(c, n)| format!("{} {n}", c.name()))
        .collect();
    println!(
        "seed {seed}: {} requests in {hours} h, one every {:.1} s (02:00–05:00: one every {:.0} s); longest pause between requests other than the probe's {:.1} min; {}",
        reqs.len(),
        dur / reqs.len().max(1) as f64,
        night_secs / night.max(1) as f64,
        pause / 60.0,
        per.join(", ")
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |f: &str| {
        args.iter()
            .position(|a| a == f)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let seeds: Vec<u64> = match flag("--seed") {
        Some(s) => vec![s.parse().expect("--seed N")],
        None => SEEDS.to_vec(),
    };
    let hours: u32 = flag("--hours").map_or(24, |h| h.parse().expect("--hours H"));
    let model = flag("--model").map(|p| Model::load(p).unwrap());
    let dump = std::env::var_os("DUMP").is_some_and(|v| v == "1");
    let declared = !args.iter().any(|a| a == "--undeclared");
    let half = flag("--evidence-half").map(|h| h.parse::<f64>().expect("--evidence-half X"));
    let config = half.map_or(String::new(), |h| {
        format!("[guard.adaptive]\nevidence_half = {h}\n")
    });
    let guard = || {
        let g = Guard::from_toml_str(&config).unwrap();
        match &model {
            Some(m) => g.with_model(m.clone()),
            None => g,
        }
    };
    println!(
        "Quiet API (deployment A of docs/LIVE-FINDINGS.md, simulated; tested by us only): {hours} h from midnight per seed, model: {}",
        guard().model().description
    );
    let (mut alone, mut attacked) = (Vec::new(), Vec::new());
    for &seed in &seeds {
        let reqs = quiet_api::generate(seed, hours);
        traffic(seed, hours, &reqs);
        let legit: Vec<&Req> = reqs.iter().filter(|r| !r.client.is_attack()).collect();
        let all: Vec<&Req> = reqs.iter().collect();
        if dump {
            println!("seed {seed}, legitimate traffic only: wrongly stopped requests");
        }
        alone.push((seed, run(&guard(), &legit, dump, declared)));
        if dump {
            println!("seed {seed}, with the attacks: wrongly stopped requests");
        }
        attacked.push((seed, run(&guard(), &all, dump, declared)));
    }
    table("Legitimate traffic only", &alone, false);
    table("With the attacks", &attacked, true);
    reasons("legitimate traffic only", &alone);
    reasons("with the attacks", &attacked);
    println!(
        "\nchall+block%: what a gateway with the challenge disabled blocks, and what an app or a server meets either way (neither can solve the challenge)."
    );
}
