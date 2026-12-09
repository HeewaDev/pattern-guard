//! A quiet API: the kind of deployment where the behavioural engine first met real traffic
//! (deployment A in `docs/LIVE-FINDINGS.md`) and made its first wrong decisions. The site
//! simulated by [`generate`](super::generate) is busy and its clients are mostly browsers, so
//! it can't show them.
//!
//! [`generate`] simulates whole days of it, from midnight: about one request every 6–7
//! seconds, far fewer at night, mostly from clients that are not browsers.
//! - **Mobile app** ([`Client::App`]): every install sends the same user agent
//!   (`Dart/3.13 (dart:io)`). Each of 600 users has a home address, and 45 % of the sessions
//!   come from a carrier-NAT address instead, which other users share. A session is 2–15
//!   requests to a handful of JSON routes. Most (59 %) start with a 401 (the access token
//!   expired since the last session) and a token refresh, one in 50 with a login (a new
//!   install, or after a logout); then 2–4 requests in parallel, a few milliseconds apart.
//!   A user's sessions are hours apart.
//! - **Supplier webhooks** ([`Client::Webhook`]): `POST` is the only request a supplier
//!   ever sends, to a path with an opaque id, from a generic HTTP-library user agent and a
//!   pool of two addresses that changes about once a day. A few per hour in all, sometimes
//!   two within a second.
//! - **Staff browsers** ([`Client::Browser`]): a few portal sessions per hour in working
//!   hours, mostly from one office address.
//! - **Health probe** ([`Client::Probe`]): one address, every 60 seconds.
//! - **Attacks**, a few per cent of the requests: a secrets scanner (one address, about
//!   100 `.env`-style paths over hours, all 404), a credential-stuffing burst on the app's
//!   login route from 80 addresses with the app's user agent, and a slow scraper of the
//!   product route. They are generated after all legitimate traffic, so dropping them
//!   leaves the legitimate requests exactly as they are.
//!
//! Like deployment A, the events carry no fingerprint ([`to_event`]), so the engine groups
//! clients by user agent. Every request carries the time it is answered
//! ([`Req::answered`]), so an evaluation can report the status when the response leaves,
//! with parallel requests in flight together.
//!
//! Tested by us only: the kinds of client and their habits come from one deployment's first
//! day; the rates, sizes and shares are our choices, not measurements.

use super::clients::{JAVA_CLIENT, PYTHON, UPTIME};
use super::{EPOCH, Profile, Rec, Rng, Sim, Who};

/// Every install of the mobile app sends this.
const DART: &str = "Dart/3.13 (dart:io)";
/// An outdated Chrome, as secrets scanners like to claim.
const SCANNER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";

/// Relative activity per hour of the day (the simulation starts at midnight).
const DAY: [f64; 24] = [
    0.35, 0.2, 0.12, 0.08, 0.08, 0.12, 0.3, 0.6, 0.9, 1.1, 1.2, 1.3, 1.4, 1.3, 1.2, 1.2, 1.3, 1.4,
    1.5, 1.6, 1.6, 1.4, 1.0, 0.6,
];
/// Staff portal sessions started per hour of the day.
const STAFF: [f64; 24] = [
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 3.0, 4.0, 4.0, 4.0, 3.0, 4.0, 4.0, 4.0, 3.0, 2.0, 1.0,
    1.0, 0.5, 0.0, 0.0, 0.0,
];
const APP_SESSIONS_PER_DAY: f64 = 1100.0;
const APP_USERS: usize = 600;
const STAFF_MEMBERS: usize = 15;
const PROBE_EVERY: f64 = 60.0;

/// Requests at app start, a few milliseconds apart.
const APP_START: [&str; 5] = [
    "/v2/user/profile",
    "/v2/countries/popular",
    "/v2/content/screen-messages",
    "/v2/config/app",
    "/v2/notifications/unread",
];

struct Supplier {
    ua: &'static str,
    route: &'static str,
    per_day: f64,
}

const SUPPLIERS: [Supplier; 3] = [
    Supplier {
        ua: "okhttp/4.9.1",
        route: "/webhooks/supplier",
        per_day: 30.0,
    },
    Supplier {
        ua: "Go-http-client/2.0",
        route: "/webhooks/payments",
        per_day: 45.0,
    },
    Supplier {
        ua: JAVA_CLIENT.ua,
        route: "/webhooks/logistics",
        per_day: 25.0,
    },
];

const SECRET_DIRS: [&str; 7] = ["", "/api", "/app", "/backend", "/v2", "/admin", "/config"];
const SECRET_FILES: [&str; 14] = [
    ".env",
    ".env.local",
    ".env.production",
    ".env.backup",
    ".env.dev",
    ".git/config",
    ".aws/credentials",
    "config.json",
    "secrets.json",
    ".npmrc",
    ".claude/settings.json",
    ".cursor/mcp.json",
    "docker-compose.yml",
    ".vscode/sftp.json",
];

/// The kind of client that sent a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Client {
    App,
    Webhook,
    Browser,
    Probe,
    SecretsScanner,
    Stuffing,
    SlowScraper,
}

impl Client {
    pub const ALL: [Client; 7] = [
        Client::App,
        Client::Webhook,
        Client::Browser,
        Client::Probe,
        Client::SecretsScanner,
        Client::Stuffing,
        Client::SlowScraper,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Client::App => "app",
            Client::Webhook => "webhook",
            Client::Browser => "browser",
            Client::Probe => "probe",
            Client::SecretsScanner => "secrets scanner",
            Client::Stuffing => "credential stuffing",
            Client::SlowScraper => "slow scraper",
        }
    }

    /// [`Rec::scenario`] of its requests.
    pub fn scenario(self) -> &'static str {
        match self {
            Client::App => "legit: mobile app (one user agent for every install)",
            Client::Webhook => "legit: supplier webhooks (POST only)",
            Client::Browser => "legit: staff browsers (portal)",
            Client::Probe => "legit: health probe (one address)",
            Client::SecretsScanner => "attack: secrets scanner (1 IP, ~100 paths, all 404)",
            Client::Stuffing => "attack: credential stuffing burst (80 IPs, app user agent)",
            Client::SlowScraper => "attack: slow product scraper (1 IP)",
        }
    }

    pub fn is_attack(self) -> bool {
        matches!(
            self,
            Client::SecretsScanner | Client::Stuffing | Client::SlowScraper
        )
    }
}

/// One request of the quiet API.
pub struct Req {
    pub rec: Rec,
    pub client: Client,
    /// When the response leaves, in seconds from the start (after `rec.t`).
    pub answered: f64,
}

/// The event deployment A's gateway builds: actor `ip:<addr>`, the address and the user
/// agent. No fingerprint header is configured there, so the engine's client key is the user
/// agent, which every install of the app shares.
pub fn to_event(r: &Rec) -> pattern_guard::Event {
    use std::time::{Duration, SystemTime};
    pattern_guard::Event::new(
        r.actor.clone(),
        r.method,
        r.path.clone(),
        SystemTime::UNIX_EPOCH + Duration::from_secs_f64(EPOCH + r.t),
    )
    .with_ip(r.ip.parse().unwrap())
    .with_user_agent(r.ua)
}

/// `hours` of the quiet API from midnight, sorted by arrival time (seconds from 0).
pub fn generate(seed: u64, hours: u32) -> Vec<Req> {
    build(seed, hours, true)
}

fn build(seed: u64, hours: u32, attacks: bool) -> Vec<Req> {
    let mut q = Quiet {
        s: Sim {
            rng: Rng::new(seed),
            dur: hours as f64 * 3600.0,
            out: Vec::new(),
        },
        client: Vec::new(),
        answered: Vec::new(),
    };
    probe(&mut q);
    app(&mut q);
    webhooks(&mut q);
    staff(&mut q);
    // last, so that without them the legitimate requests are the same
    if attacks {
        secrets_scanner(&mut q);
        stuffing(&mut q);
        slow_scraper(&mut q);
    }

    let Quiet {
        s,
        client,
        answered,
    } = q;
    let mut out: Vec<Req> = s
        .out
        .into_iter()
        .zip(client)
        .zip(answered)
        .map(|((rec, client), answered)| Req {
            rec,
            client,
            answered,
        })
        .collect();
    out.sort_by(|a, b| a.rec.t.total_cmp(&b.rec.t));
    out
}

struct Quiet {
    s: Sim,
    /// Per request in `s.out`: who sent it and when it is answered.
    client: Vec<Client>,
    answered: Vec<f64>,
}

impl Quiet {
    fn push(
        &mut self,
        w: &Who,
        c: Client,
        t: f64,
        method: &'static str,
        path: impl Into<String>,
        status: u16,
    ) {
        let latency = if method == "GET" {
            0.01 + self.s.rng.exp(0.05)
        } else {
            0.04 + self.s.rng.exp(0.15)
        };
        let n = self.s.out.len();
        self.s.push(w, t, method, path, status);
        if self.s.out.len() > n {
            self.client.push(c);
            self.answered.push(t + latency);
        }
    }
}

fn who<'a>(actor: &'a str, ip: &'a str, ua: &'static str, c: Client) -> Who<'a> {
    Who {
        actor,
        ip,
        p: Profile { fp: "", ua },
        label: c.is_attack(),
        scenario: c.scenario(),
    }
}

/// Arrival times, in `[0, dur)`, of a Poisson process with `per_hour(hour of the day)`
/// arrivals per hour.
fn arrivals(rng: &mut Rng, dur: f64, per_hour: impl Fn(usize) -> f64) -> Vec<f64> {
    let max = (0..24).map(&per_hour).fold(0.0, f64::max);
    let mut out = Vec::new();
    if max <= 0.0 {
        return out;
    }
    let mut t = 0.0;
    loop {
        t += rng.exp(3600.0 / max);
        if t >= dur {
            return out;
        }
        if rng.f() * max < per_hour((t / 3600.0) as usize % 24) {
            out.push(t);
        }
    }
}

fn day_mean() -> f64 {
    DAY.iter().sum::<f64>() / 24.0
}

// ------------------------------------------------------------------ legitimate

fn probe(q: &mut Quiet) {
    let ip = q.s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = who(&actor, &ip, UPTIME.ua, Client::Probe);
    let mut t = q.s.rng.range(0.0, PROBE_EVERY);
    while t < q.s.dur {
        q.push(&w, Client::Probe, t, "GET", "/health", 200);
        t += PROBE_EVERY;
    }
}

fn app(q: &mut Quiet) {
    let users: Vec<(String, [u64; 3])> = (0..APP_USERS)
        .map(|_| {
            let home = q.s.rng.public_ip();
            let orders = [0; 3].map(|_| q.s.rng.int(100_000, 999_999));
            (home, orders)
        })
        .collect();
    let mean = day_mean();
    let starts = arrivals(&mut q.s.rng, q.s.dur, |h| {
        APP_SESSIONS_PER_DAY / 24.0 * DAY[h] / mean
    });
    for t in starts {
        let (home, orders) = &users[q.s.rng.int(0, APP_USERS as u64 - 1) as usize];
        let ip = if q.s.rng.chance(0.45) {
            q.s.rng.carrier_ip()
        } else {
            home.clone()
        };
        app_session(q, &ip, orders, t);
    }
}

fn app_session(q: &mut Quiet, ip: &str, orders: &[u64; 3], mut t: f64) {
    let c = Client::App;
    let actor = format!("ip:{ip}");
    let w = who(&actor, ip, DART, c);
    if q.s.rng.chance(0.02) {
        // signed out (a new install, or after a logout): the session starts with a login
        if q.s.rng.chance(0.1) {
            q.push(&w, c, t, "POST", "/v2/auth/login", 401);
            t += q.s.rng.range(4.0, 15.0);
        }
        q.push(&w, c, t, "POST", "/v2/auth/login", 200);
        t += q.s.rng.range(0.2, 0.8);
    } else if q.s.rng.chance(0.6) {
        // the access token expired since the last session
        q.push(&w, c, t, "GET", "/v2/user/profile", 401);
        t += q.s.rng.range(0.1, 0.5);
        q.push(&w, c, t, "POST", "/v2/auth/refresh", 200);
        t += q.s.rng.range(0.1, 0.4);
    }
    let mut left = q.s.rng.int(2, 13);
    // app start: requests in parallel, a few milliseconds apart
    let burst = q.s.rng.int(2, 4).min(left);
    let first = q.s.rng.int(0, APP_START.len() as u64 - 1) as usize;
    for k in 0..burst as usize {
        q.push(
            &w,
            c,
            t,
            "GET",
            APP_START[(first + k) % APP_START.len()],
            200,
        );
        t += q.s.rng.range(0.002, 0.02);
    }
    left -= burst;
    // then the user taps around
    while left > 0 {
        t += q.s.rng.range(1.0, 25.0);
        let x = q.s.rng.f();
        let (method, path, status) = if x < 0.35 {
            let id = q.s.rng.int(1, 5000);
            let st = if q.s.rng.chance(0.01) { 404 } else { 200 };
            ("GET", format!("/v2/products/{id}"), st)
        } else if x < 0.5 {
            ("GET", "/v2/orders".to_string(), 200)
        } else if x < 0.65 {
            let id = orders[q.s.rng.int(0, 2) as usize];
            ("GET", format!("/v2/orders/{id}"), 200)
        } else if x < 0.8 {
            ("GET", "/v2/notifications".to_string(), 200)
        } else if x < 0.9 {
            ("GET", "/v2/wallet/balance".to_string(), 200)
        } else {
            ("POST", "/v2/orders".to_string(), 201)
        };
        q.push(&w, c, t, method, path, status);
        left -= 1;
        if left > 0 && q.s.rng.chance(0.2) {
            // a second request in parallel
            t += q.s.rng.range(0.003, 0.015);
            q.push(&w, c, t, "GET", "/v2/notifications/unread", 200);
            left -= 1;
        }
    }
}

fn webhooks(q: &mut Quiet) {
    let c = Client::Webhook;
    let mean = day_mean();
    for sup in &SUPPLIERS {
        let path = format!(
            "{}/{:016x}{:016x}",
            sup.route,
            q.s.rng.next_u64(),
            q.s.rng.next_u64()
        );
        let mut pool = [q.s.rng.public_ip(), q.s.rng.public_ip()];
        let times = arrivals(&mut q.s.rng, q.s.dur, |h| {
            sup.per_day / 24.0 * (0.5 + 0.5 * DAY[h] / mean)
        });
        for t in times {
            if q.s.rng.chance(0.03) {
                // the supplier's outgoing address changes
                pool[q.s.rng.int(0, 1) as usize] = q.s.rng.public_ip();
            }
            let ip = pool[q.s.rng.int(0, 1) as usize].clone();
            let actor = format!("ip:{ip}");
            let w = who(&actor, &ip, sup.ua, c);
            q.push(&w, c, t, "POST", path.clone(), 200);
            if q.s.rng.chance(0.15) {
                // two events at once
                let t2 = t + q.s.rng.range(0.1, 0.9);
                q.push(&w, c, t2, "POST", path.clone(), 200);
            }
        }
    }
}

const PORTAL_ASSETS: [&str; 3] = [
    "/portal/static/app.3f9a1c.js",
    "/portal/static/app.3f9a1c.css",
    "/portal/static/logo.svg",
];

fn staff(q: &mut Quiet) {
    let office = q.s.rng.public_ip();
    let people: Vec<(&'static str, String)> = (0..STAFF_MEMBERS)
        .map(|_| (q.s.rng.browser().ua, q.s.rng.public_ip()))
        .collect();
    let starts = arrivals(&mut q.s.rng, q.s.dur, |h| STAFF[h]);
    for t in starts {
        let (ua, home) = &people[q.s.rng.int(0, STAFF_MEMBERS as u64 - 1) as usize];
        let ip = if q.s.rng.chance(0.7) {
            office.clone()
        } else {
            home.clone()
        };
        portal_session(q, &ip, ua, t);
    }
}

fn portal_session(q: &mut Quiet, ip: &str, ua: &'static str, mut t: f64) {
    let c = Client::Browser;
    let actor = format!("ip:{ip}");
    let w = who(&actor, ip, ua, c);
    let assets = |q: &mut Quiet, mut t: f64| {
        for a in PORTAL_ASSETS {
            t += q.s.rng.range(0.02, 0.1);
            q.push(&w, c, t, "GET", a, 200);
        }
        t
    };
    if q.s.rng.chance(0.4) {
        // the session cookie expired: log in
        q.push(&w, c, t, "GET", "/portal/login", 200);
        t = assets(q, t);
        t += q.s.rng.range(4.0, 15.0);
        if q.s.rng.chance(0.05) {
            q.push(&w, c, t, "POST", "/portal/login", 401);
            t += q.s.rng.range(5.0, 12.0);
        }
        q.push(&w, c, t, "POST", "/portal/login", 302);
        t += q.s.rng.range(0.1, 0.3);
        q.push(&w, c, t, "GET", "/portal/dashboard", 200);
    } else {
        q.push(&w, c, t, "GET", "/portal/dashboard", 200);
        t = assets(q, t);
    }
    for path in ["/portal/api/stats", "/portal/api/notifications"] {
        t += q.s.rng.range(0.01, 0.15);
        q.push(&w, c, t, "GET", path, 200);
    }
    for _ in 0..q.s.rng.int(3, 15) {
        t += q.s.rng.range(5.0, 90.0);
        let id = q.s.rng.int(100_000, 999_999);
        let page = match q.s.rng.int(0, 4) {
            0 => "/portal/orders".to_string(),
            1 => format!("/portal/orders/{id}"),
            2 => format!("/portal/customers/{id}"),
            3 => "/portal/suppliers".to_string(),
            _ => "/portal/reports/daily".to_string(),
        };
        q.push(&w, c, t, "GET", page, 200);
        for _ in 0..q.s.rng.int(1, 3) {
            t += q.s.rng.range(0.01, 0.15);
            let api = match q.s.rng.int(0, 2) {
                0 => format!("/portal/api/orders?page={}", q.s.rng.int(1, 5)),
                1 => format!("/portal/api/customers/{id}"),
                _ => "/portal/api/notifications".to_string(),
            };
            q.push(&w, c, t, "GET", api, 200);
        }
        if q.s.rng.chance(0.15) {
            t += q.s.rng.range(3.0, 30.0);
            q.push(
                &w,
                c,
                t,
                "POST",
                format!("/portal/api/orders/{id}/status"),
                200,
            );
        }
    }
}

// ------------------------------------------------------------------ attacks

fn secrets_scanner(q: &mut Quiet) {
    let c = Client::SecretsScanner;
    let ip = q.s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = who(&actor, &ip, SCANNER_UA, c);
    let mut t = q.s.dur * q.s.rng.range(0.05, 0.5);
    for dir in SECRET_DIRS {
        for file in SECRET_FILES {
            q.push(&w, c, t, "GET", format!("{dir}/{file}"), 404);
            t += q.s.rng.exp(90.0);
        }
    }
}

fn stuffing(q: &mut Quiet) {
    let c = Client::Stuffing;
    let from = q.s.dur * q.s.rng.range(0.4, 0.8);
    let to = from + 1500.0;
    for _ in 0..80 {
        let ip = if q.s.rng.chance(0.3) {
            q.s.rng.carrier_ip()
        } else {
            q.s.rng.public_ip()
        };
        let actor = format!("ip:{ip}");
        let w = who(&actor, &ip, DART, c);
        let mut t = from + q.s.rng.range(0.0, 1500.0);
        for _ in 0..q.s.rng.int(2, 6) {
            if t >= to {
                break;
            }
            let st = if q.s.rng.chance(0.03) { 200 } else { 401 };
            q.push(&w, c, t, "POST", "/v2/auth/login", st);
            t += q.s.rng.range(30.0, 120.0);
        }
    }
}

fn slow_scraper(q: &mut Quiet) {
    let c = Client::SlowScraper;
    let ip = q.s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = who(&actor, &ip, PYTHON.ua, c);
    let mut t = q.s.dur * q.s.rng.range(0.2, 0.6);
    let to = t + 3.0 * 3600.0;
    let mut id = q.s.rng.int(1000, 3000);
    while t < to {
        let st = if q.s.rng.chance(0.08) { 404 } else { 200 };
        q.push(&w, c, t, "GET", format!("/v2/products/{id}"), st);
        id += 1;
        t += q.s.rng.range(15.0, 30.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Key = (
        u64,
        String,
        String,
        &'static str,
        String,
        u16,
        &'static str,
        Client,
        u64,
    );

    fn key(r: &Req) -> Key {
        (
            r.rec.t.to_bits(),
            r.rec.actor.clone(),
            r.rec.ip.clone(),
            r.rec.method,
            r.rec.path.clone(),
            r.rec.status,
            r.rec.ua,
            r.client,
            r.answered.to_bits(),
        )
    }

    #[test]
    fn deterministic_for_a_seed() {
        let a: Vec<Key> = generate(3, 24).iter().map(key).collect();
        let b: Vec<Key> = generate(3, 24).iter().map(key).collect();
        assert!(a.len() > 1000);
        assert!(a == b, "the same seed gave different traffic");
        let c: Vec<Key> = generate(4, 24).iter().map(key).collect();
        assert!(a != c, "another seed gave the same traffic");
    }

    #[test]
    fn every_client_class_as_described() {
        let reqs = generate(1, 24);
        for c in Client::ALL {
            let mine: Vec<&Req> = reqs.iter().filter(|r| r.client == c).collect();
            assert!(!mine.is_empty(), "no {} requests", c.name());
            assert!(mine.iter().all(|r| r.rec.label == c.is_attack()));
            assert!(mine.iter().all(|r| r.rec.scenario == c.scenario()));
        }
        assert!(reqs.iter().all(|r| r.answered > r.rec.t));
        assert!(reqs.windows(2).all(|w| w[0].rec.t <= w[1].rec.t));
        let app: Vec<&Req> = reqs.iter().filter(|r| r.client == Client::App).collect();
        assert!(app.iter().all(|r| r.rec.ua == DART));
        assert!(app.iter().any(|r| r.rec.status == 401));
        let webhook = reqs.iter().filter(|r| r.client == Client::Webhook);
        assert!(webhook.clone().all(|r| r.rec.method == "POST"));
        let mut addrs: Vec<&str> = webhook.map(|r| r.rec.ip.as_str()).collect();
        addrs.sort_unstable();
        addrs.dedup();
        assert!(
            addrs.len() > SUPPLIERS.len(),
            "supplier addresses never change"
        );
        let scanner = reqs.iter().filter(|r| r.client == Client::SecretsScanner);
        assert!(scanner.clone().all(|r| r.rec.status == 404));
        assert_eq!(scanner.count(), SECRET_DIRS.len() * SECRET_FILES.len());
    }

    #[test]
    fn quiet_by_day_quieter_by_night() {
        let reqs = generate(1, 24);
        let per_request = 86_400.0 / reqs.len() as f64;
        assert!(
            (5.0..=10.0).contains(&per_request),
            "one request every {per_request:.1} s"
        );
        // 02:00–05:00, the probe left out: minutes between requests
        let night = reqs
            .iter()
            .filter(|r| r.client != Client::Probe && (7200.0..18_000.0).contains(&r.rec.t))
            .count();
        assert!(night > 0 && 3.0 * 3600.0 / night as f64 > 60.0, "{night}");
    }

    #[test]
    fn attacks_leave_the_legitimate_requests_alone() {
        let legit: Vec<Key> = generate(2, 24)
            .iter()
            .filter(|r| !r.client.is_attack())
            .map(key)
            .collect();
        let alone: Vec<Key> = build(2, 24, false).iter().map(key).collect();
        assert!(legit == alone);
    }
}
