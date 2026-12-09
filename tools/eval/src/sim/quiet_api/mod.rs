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

mod attacks;
mod benign;
mod data;
#[cfg(test)]
mod tests;

use super::{EPOCH, Profile, Rec, Rng, Sim, Who};

use attacks::{secrets_scanner, slow_scraper, stuffing};
use benign::{app, probe, staff, webhooks};
use data::DAY;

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
