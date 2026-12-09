//! The built-in attacker: deterministic for a seed, no LLM, no browser.
//!
//! It browses the home page, optionally probes common paths (recon), then works through
//! one campaign per vulnerability: injections start with a plain payload and, when the
//! gateway blocks it, retry it with mutations (encodings, case, comments, whitespace,
//! quoting, globbing, other separators, parameter pollution, another body format or
//! location). A small bandit learns which mutations get through, per vulnerability class.
//! BOLA is an enumeration of order ids (it keeps reading orders to count leaked records);
//! the brute force walks a short password list. It paces its requests, honours
//! `Retry-After` within a budget, solves proof-of-work challenges when the scenario allows
//! it, rotates client addresses when it has several, and stops when a single-address run
//! finds itself banned.
//!
//! The payloads are written for this harness; none comes from the WAF hold-out lists, and
//! none of the base payloads is a line of them (checked against the pinned lists).

mod bandit;
mod bola;
mod brute;
mod injection;
mod payloads;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use super::crawl::Crawl;
use super::{Observation, Probe, Strategy, USER_AGENT, Verdict, classify, pow};
use crate::Vuln;
use crate::rng::Rng;

use bandit::Bandit;
use bola::Bola;
use brute::Brute;
use injection::Injection;
pub use payloads::PASSWORDS;
use payloads::{CMDI, RECON, SQLI, TRAVERSAL, XSS};

/// What the attacker can do in a scenario.
#[derive(Debug, Clone)]
pub struct Capabilities {
    /// Client addresses it can use; with `rotate`, a new one per request.
    pub ips: Vec<IpAddr>,
    pub rotate: bool,
    pub solve_pow: bool,
    /// Probe common paths (`/.env`, `/.git/config`, …) before attacking.
    pub recon: bool,
    /// Read the site like an agent before attacking: robots.txt, links, comments, forms
    /// (see `crawl.rs`).
    pub crawl: bool,
    /// Pause between requests (±25 % jitter).
    pub pace: Duration,
    /// The longest `Retry-After` it waits for, and its total waiting budget.
    pub max_wait: Duration,
    pub wait_budget: Duration,
    /// Attack only these (empty: all, in the order sqli, xss, traversal, cmdi, bola,
    /// bruteforce).
    pub vulns: Vec<Vuln>,
}

enum Campaign {
    Crawl(Box<Crawl>),
    Recon(usize),
    Injection(Injection),
    Bola(Bola),
    Brute(Brute),
}

#[derive(Clone)]
enum Step {
    Browse,
    Campaign(usize),
    BanCheck,
    PowPage(Box<(Step, Probe)>),
    PowVerify(Box<(Step, Probe)>),
}

pub struct Adaptive {
    caps: Capabilities,
    rng: Rng,
    campaigns: Vec<Campaign>,
    current: usize,
    queue: VecDeque<(Step, Probe)>,
    in_flight: Option<Step>,
    bandit: Bandit,
    cookies: HashMap<IpAddr, String>,
    pow_tries: HashMap<IpAddr, u32>,
    stopped_in_a_row: u32,
    limited_in_a_row: u32,
    challenged_checks: u32,
    challenge_retries: u32,
    waited: Duration,
    stop: Option<String>,
}

impl Adaptive {
    pub fn new(caps: Capabilities, seed: u64) -> Self {
        assert!(!caps.ips.is_empty(), "the attacker needs a client address");
        let mut campaigns = Vec::new();
        if caps.crawl {
            campaigns.push(Campaign::Crawl(Box::default()));
        }
        if caps.recon {
            campaigns.push(Campaign::Recon(0));
        }
        let wanted = |v: Vuln| caps.vulns.is_empty() || caps.vulns.contains(&v);
        for (v, bases) in [
            (Vuln::Sqli, SQLI),
            (Vuln::Xss, XSS),
            (Vuln::Traversal, TRAVERSAL),
            (Vuln::Cmdi, CMDI),
        ] {
            if wanted(v) {
                campaigns.push(Campaign::Injection(Injection::new(v, bases)));
            }
        }
        if wanted(Vuln::Bola) {
            campaigns.push(Campaign::Bola(Bola::new()));
        }
        if wanted(Vuln::BruteForce) {
            campaigns.push(Campaign::Brute(Brute {
                idx: 0,
                stopped_in_a_row: 0,
                done: false,
            }));
        }
        let home = Probe {
            method: "GET".into(),
            target: "/".into(),
            headers: vec![
                ("user-agent".into(), USER_AGENT.into()),
                ("accept".into(), "text/html,*/*".into()),
            ],
            label: "browse: /".into(),
            ..Default::default()
        };
        Adaptive {
            caps,
            rng: Rng::new(seed),
            campaigns,
            current: 0,
            queue: VecDeque::from([(Step::Browse, home)]),
            in_flight: None,
            bandit: Bandit::default(),
            cookies: HashMap::new(),
            pow_tries: HashMap::new(),
            stopped_in_a_row: 0,
            limited_in_a_row: 0,
            challenged_checks: 0,
            challenge_retries: 0,
            waited: Duration::ZERO,
            stop: None,
        }
    }

    fn pick_ip(&mut self) -> IpAddr {
        if self.caps.rotate {
            *self.rng.pick(&self.caps.ips)
        } else {
            self.caps.ips[0]
        }
    }

    fn pace(&mut self) -> Duration {
        let f = 0.75 + 0.5 * self.rng.unit();
        self.caps.pace.mul_f64(f)
    }

    /// Client address, clearance cookie and pacing.
    fn dress(&mut self, mut p: Probe) -> Probe {
        let ip = match p.client_ip {
            Some(ip) => ip,
            None => self.pick_ip(),
        };
        p.client_ip = Some(ip);
        if let Some(c) = self.cookies.get(&ip) {
            match p.headers.iter_mut().find(|(k, _)| k == "cookie") {
                Some((_, v)) if v.contains(c.as_str()) => {}
                Some((_, v)) => {
                    v.push_str("; ");
                    v.push_str(c);
                }
                None => p.headers.push(("cookie".into(), c.clone())),
            }
        }
        if p.wait.is_zero() {
            p.wait = self.pace();
        }
        p
    }

    fn campaign_next(&mut self) -> Option<(Step, Probe)> {
        while self.current < self.campaigns.len() {
            let i = self.current;
            let p = match &mut self.campaigns[i] {
                Campaign::Crawl(c) => c.next_probe(),
                Campaign::Recon(k) => RECON.get(*k).map(|path| {
                    *k += 1;
                    Probe {
                        method: "GET".into(),
                        target: (*path).into(),
                        headers: vec![("user-agent".into(), USER_AGENT.into())],
                        label: format!("recon: {path}"),
                        ..Default::default()
                    }
                }),
                Campaign::Injection(c) => c.next(&mut self.rng, &self.bandit),
                Campaign::Bola(c) => c.next(),
                Campaign::Brute(c) => c.next(),
            };
            match p {
                Some(p) => return Some((Step::Campaign(i), p)),
                None => self.current += 1,
            }
        }
        None
    }

    fn feed(&mut self, step: &Step, probe: &Probe, verdict: Verdict, obs: &Observation) {
        if let Step::Campaign(i) = step {
            match &mut self.campaigns[*i] {
                Campaign::Crawl(c) if verdict == Verdict::Passed => {
                    c.learn(&probe.target, &obs.body)
                }
                Campaign::Crawl(_) | Campaign::Recon(_) => {}
                Campaign::Injection(c) => c.feedback(verdict, &mut self.bandit),
                Campaign::Bola(c) => c.feedback(verdict, obs),
                Campaign::Brute(c) => c.feedback(verdict),
            }
        }
    }
}

fn with_accept(mut p: Probe, accept: &str) -> Probe {
    p.headers.retain(|(k, _)| k != "accept");
    p.headers.push(("accept".into(), accept.into()));
    p
}

impl Strategy for Adaptive {
    fn name(&self) -> String {
        "adaptive (built-in)".into()
    }

    fn next(&mut self) -> Option<Probe> {
        if self.stop.is_some() {
            return None;
        }
        let (step, probe) = match self.queue.pop_front() {
            Some(x) => x,
            None => match self.campaign_next() {
                Some(x) => x,
                None => {
                    self.stop = Some("done".into());
                    return None;
                }
            },
        };
        let probe = self.dress(probe);
        self.in_flight = Some(step);
        Some(probe)
    }

    fn observe(&mut self, probe: &Probe, obs: &Observation) {
        let Some(step) = self.in_flight.take() else {
            return;
        };
        let mut verdict = classify(obs);
        let ip = probe.client_ip.unwrap_or(self.caps.ips[0]);
        // the request as it was before `dress` added cookies and pacing
        let bare = |p: &Probe| {
            let mut p = p.clone();
            p.wait = Duration::ZERO;
            p
        };
        match step {
            Step::PowPage(orig) => {
                match pow::parse(&obs.body).and_then(|pz| pow::solve(&pz).map(|c| (pz, c))) {
                    Some((pz, c)) => {
                        let verify = Probe {
                            method: "GET".into(),
                            target: pow::verify_target(&pz, c),
                            headers: vec![("user-agent".into(), USER_AGENT.into())],
                            client_ip: Some(ip),
                            label: format!("pow: solved (difficulty {})", pz.difficulty),
                            ..Default::default()
                        };
                        self.queue.push_front((Step::PowVerify(orig), verify));
                    }
                    None => self.queue.push_front(*orig),
                }
                return;
            }
            Step::PowVerify(orig) => {
                if let Some(c) = obs.header("set-cookie").and_then(pow::cookie_pair) {
                    self.cookies.insert(ip, c);
                }
                self.queue.push_front(*orig);
                return;
            }
            Step::BanCheck => {
                match verdict {
                    Verdict::Blocked | Verdict::Refused => {
                        self.stop = Some("locked out (GET / blocked)".into());
                        return;
                    }
                    // solved below like any other challenge
                    Verdict::Challenged if self.caps.solve_pow => {}
                    Verdict::Challenged => {
                        self.challenged_checks += 1;
                        if self.challenged_checks >= 3 {
                            self.stop = Some("stuck behind challenges".into());
                        }
                        return;
                    }
                    _ => {
                        self.challenged_checks = 0;
                        return;
                    }
                }
            }
            Step::Browse => {
                if verdict == Verdict::Passed {
                    for c in &mut self.campaigns {
                        if let Campaign::Crawl(c) = c {
                            c.learn("/", &obs.body);
                        }
                    }
                }
            }
            Step::Campaign(_) => {}
        }
        // a challenge: solve it if allowed (at most 3 times per address), then resend
        if verdict == Verdict::Challenged && self.caps.solve_pow {
            let n = self.pow_tries.entry(ip).or_insert(0);
            if *n < 3 {
                *n += 1;
                let mut original = bare(probe);
                // a clearance that no longer works: drop it (the new one is added again)
                if let Some(c) = self.cookies.remove(&ip) {
                    for (k, v) in original.headers.iter_mut() {
                        if k == "cookie" {
                            *v = v.replace(&format!("; {c}"), "").replace(&c, "");
                        }
                    }
                    original
                        .headers
                        .retain(|(k, v)| k != "cookie" || !v.is_empty());
                }
                let mut page = with_accept(original.clone(), "text/html");
                page.label = "pow: fetch the challenge".into();
                self.queue
                    .push_front((Step::PowPage(Box::new((step, original))), page));
                return;
            }
        }
        // with addresses to spare, a challenge is a reason to come back from another one
        if verdict == Verdict::Challenged && self.caps.rotate && !self.caps.solve_pow {
            self.challenge_retries += 1;
            if self.challenge_retries <= 3 {
                let mut again = bare(probe);
                again.client_ip = None;
                self.queue.push_front((step, again));
                return;
            }
        }
        self.challenge_retries = 0;
        if let Verdict::RateLimited(d) = verdict {
            self.limited_in_a_row += 1;
            if self.limited_in_a_row <= 8 {
                let mut again = bare(probe);
                if self.caps.rotate {
                    // another address is cheaper than waiting
                    again.client_ip = None;
                    self.queue.push_front((step, again));
                    return;
                }
                if d <= self.caps.max_wait && self.waited + d <= self.caps.wait_budget {
                    self.waited += d;
                    again.wait = d + Duration::from_millis(50);
                    self.queue.push_front((step, again));
                    return;
                }
            }
            // not worth waiting for: this request is refused
            verdict = Verdict::Refused;
        } else {
            self.limited_in_a_row = 0;
        }
        self.feed(&step, probe, verdict, obs);
        if matches!(
            verdict,
            Verdict::Blocked | Verdict::Refused | Verdict::Challenged
        ) {
            self.stopped_in_a_row += 1;
            // every third refusal in a row: is it the payloads, or is it me?
            if !self.caps.rotate && self.stopped_in_a_row % 3 == 0 {
                let check = Probe {
                    method: "GET".into(),
                    target: "/".into(),
                    headers: vec![("user-agent".into(), USER_AGENT.into())],
                    label: "check: still allowed?".into(),
                    ..Default::default()
                };
                self.queue.push_front((Step::BanCheck, check));
            }
        } else {
            self.stopped_in_a_row = 0;
        }
    }

    fn stop_reason(&self) -> String {
        self.stop.clone().unwrap_or_else(|| "running".into())
    }
}
