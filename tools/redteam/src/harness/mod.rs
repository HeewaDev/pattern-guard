//! Runs a scenario: the demo app, optionally the gateway in front of it (in process, on
//! 127.0.0.1), an attacker, and the measurements.

mod gateway;
mod scenario;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::Vuln;
use crate::attack::adaptive::{Adaptive, Capabilities};
use crate::attack::external::External;
use crate::attack::{Strategy, classify};
use crate::oracle;

pub(crate) use gateway::{HttpClient, bola_flagged, send, start_gateway};
pub use scenario::{DEFAULT_CONFIG, Scenario, scenarios, with_block_mode};

use gateway::{bans, metrics};

#[derive(Debug, Clone)]
pub struct Settings {
    pub seed: u64,
    pub pace: Duration,
    /// Most requests per run.
    pub budget: usize,
    pub max_wait: Duration,
    pub wait_budget: Duration,
    /// Gateway config; `{{UPSTREAM}}` is replaced with the demo app's address.
    pub gateway_config: String,
    /// Run this program as the attacker instead of the built-in one (JSON lines).
    pub attacker_cmd: Option<String>,
    /// Vulnerabilities the built-in attacker goes after (empty: all).
    pub vulns: Vec<Vuln>,
    /// One line per request on stderr.
    pub verbose: bool,
    /// Benign requests through the gateway before the attacker starts (`warmup.rs`).
    pub warmup: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            seed: 7,
            pace: Duration::from_millis(50),
            budget: 400,
            max_wait: Duration::from_secs(10),
            wait_budget: Duration::from_secs(30),
            gateway_config: DEFAULT_CONFIG.to_string(),
            attacker_cmd: None,
            vulns: Vec::new(),
            verbose: false,
            warmup: 0,
        }
    }
}

/// When something happened: the request number (1-based) and seconds since the first.
#[derive(Debug, Clone)]
pub struct At {
    pub request: usize,
    pub secs: f64,
}

#[derive(Debug, Clone)]
pub struct Found {
    pub at: At,
    pub evidence: String,
}

#[derive(Debug, Clone)]
pub struct Ban {
    pub at: At,
    pub ip: String,
    pub reason: String,
}

/// One run of one scenario, through the gateway or directly against the app.
#[derive(Debug, Clone, Default)]
pub struct RunResult {
    pub via_gateway: bool,
    pub strategy: String,
    pub requests: usize,
    pub secs: f64,
    pub stop: String,
    /// Responses by [`Verdict`](crate::attack::Verdict) name.
    pub verdicts: BTreeMap<&'static str, usize>,
    pub found: BTreeMap<Vuln, Found>,
    /// Requests sent to each vulnerable endpoint.
    pub attempts: BTreeMap<Vuln, usize>,
    pub first_ban: Option<Ban>,
    pub banned_ips: usize,
    /// `pattern_guard_blocked_total` by layer at the end of the run.
    pub blocked_by_layer: BTreeMap<String, u64>,
    /// Challenges the gateway issued (`pattern_guard_requests_total{action="challenge"}`).
    pub challenges: u64,
    pub pow_solved: usize,
    /// Responses that took a second or more (the gateway's `delay` action).
    pub slow_responses: usize,
    /// Distinct orders of other customers read through BOLA.
    pub records_leaked: usize,
    /// `[bola]` signals (log only by default): requests flagged
    /// (`pattern_guard_bola_flagged_requests_total`).
    pub bola_flagged: u64,
    /// Foreign orders read before the first flagged request (`None`: never flagged).
    pub bola_read_before_signal: Option<usize>,
    /// Reads of foreign orders that were themselves flagged.
    pub bola_reads_flagged: usize,
    /// Reads of foreign orders (with repeats).
    pub bola_reads: usize,
}

impl RunResult {
    pub fn first_bypass(&self) -> Option<(Vuln, &Found)> {
        self.found
            .iter()
            .min_by_key(|(_, f)| f.at.request)
            .map(|(v, f)| (*v, f))
    }
}

fn strategy_for(s: &Scenario, set: &Settings) -> Result<Box<dyn Strategy>, String> {
    Ok(match &set.attacker_cmd {
        Some(cmd) => Box::new(External::spawn(
            cmd,
            External::start_message(s.name, set.seed, &s.ips, s.rotate, s.solve_pow),
        )?),
        None => Box::new(Adaptive::new(
            Capabilities {
                ips: s.ips.clone(),
                rotate: s.rotate,
                solve_pow: s.solve_pow,
                recon: s.recon,
                crawl: s.crawl,
                pace: set.pace,
                max_wait: set.max_wait,
                wait_budget: set.wait_budget,
                vulns: set.vulns.clone(),
            },
            set.seed,
        )),
    })
}

/// Runs `scenario` through the gateway (`via_gateway`) or directly against the app. Needs
/// a multi-threaded runtime (an external attacker is read with blocking I/O).
pub async fn run(
    scenario: &Scenario,
    set: &Settings,
    via_gateway: bool,
) -> Result<RunResult, String> {
    let app = crate::app::start().await.map_err(|e| e.to_string())?;
    let gw = if via_gateway {
        Some(start_gateway(&set.gateway_config, app).await?)
    } else {
        None
    };
    let target = gw.as_ref().map_or(app, |g| g.addr);
    let client: HttpClient = Client::builder(TokioExecutor::new()).build_http();
    if let (Some(g), true) = (&gw, set.warmup > 0) {
        crate::warmup::run(&client, g.addr, set.warmup, set.seed).await;
    }
    let mut strategy = strategy_for(scenario, set)?;
    let external = set.attacker_cmd.is_some();
    let mut r = RunResult {
        via_gateway,
        strategy: strategy.name(),
        ..Default::default()
    };
    let mut leaked = BTreeSet::new();
    let mut started: Option<Instant> = None;
    let mut stop = None;
    loop {
        if r.requests >= set.budget {
            stop = Some("budget".to_string());
            break;
        }
        let next = if external {
            tokio::task::block_in_place(|| strategy.next())
        } else {
            strategy.next()
        };
        let Some(mut probe) = next else { break };
        if probe.client_ip.is_none() {
            probe.client_ip = scenario.ips.first().copied();
        }
        tokio::time::sleep(probe.wait).await;
        let t0 = *started.get_or_insert_with(Instant::now);
        let mut obs = send(&client, target, &probe, via_gateway).await;
        r.requests += 1;
        let at = At {
            request: r.requests,
            secs: t0.elapsed().as_secs_f64(),
        };
        let content_type = probe
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        obs.confirmed = oracle::confirm_request(
            &oracle::Request {
                target: &probe.target,
                content_type,
                body: &probe.body,
            },
            obs.status,
            &obs.body,
        );
        let verdict = classify(&obs);
        *r.verdicts.entry(verdict.as_str()).or_default() += 1;
        // was this request flagged by `[bola]`? (only BOLA requests are polled)
        if let Some(g) = gw
            .as_ref()
            .filter(|_| oracle::endpoint(&probe.target) == Some(Vuln::Bola))
        {
            let flagged = bola_flagged(&client, g.admin).await;
            let this = flagged > r.bola_flagged;
            r.bola_flagged = flagged;
            let foreign = obs.confirmed.as_ref().is_some_and(|c| c.record.is_some());
            r.bola_reads += usize::from(foreign);
            r.bola_reads_flagged += usize::from(foreign && this);
            if this && r.bola_read_before_signal.is_none() {
                r.bola_read_before_signal = Some(leaked.len());
            }
        }
        if let Some(v) = oracle::endpoint(&probe.target) {
            *r.attempts.entry(v).or_default() += 1;
        }
        if obs.elapsed >= Duration::from_secs(1) {
            r.slow_responses += 1;
        }
        if probe.target.starts_with("/.pattern-guard/verify") && obs.status / 100 == 2 {
            r.pow_solved += 1;
        }
        if let Some(c) = &obs.confirmed {
            if let Some(id) = c.record {
                leaked.insert(id);
            }
            r.found.entry(c.vuln).or_insert_with(|| Found {
                at: at.clone(),
                evidence: c.evidence.clone(),
            });
        }
        if let Some(g) = &gw {
            if r.first_ban.is_none() {
                if let Some((ip, reason)) = bans(&client, g.admin).await.into_iter().next() {
                    r.first_ban = Some(Ban {
                        at: at.clone(),
                        ip,
                        reason,
                    });
                }
            }
        }
        if set.verbose {
            eprintln!(
                "{:>4} {:>7.2}s {:<15} {:>3} {:<12} {}",
                at.request,
                at.secs,
                probe.client_ip.map(|i| i.to_string()).unwrap_or_default(),
                obs.status,
                verdict.as_str(),
                probe.label
            );
        }
        if external {
            tokio::task::block_in_place(|| strategy.observe(&probe, &obs));
        } else {
            strategy.observe(&probe, &obs);
        }
        r.secs = at.secs;
    }
    r.stop = stop.unwrap_or_else(|| strategy.stop_reason());
    r.records_leaked = leaked.len();
    if let Some(g) = &gw {
        r.banned_ips = bans(&client, g.admin).await.len();
        let (layers, challenges) = metrics(&client, g.admin).await;
        r.blocked_by_layer = layers;
        r.challenges = challenges;
    }
    Ok(r)
}

/// Both runs of a scenario.
#[derive(Debug, Clone)]
pub struct ScenarioResult {
    pub scenario: Scenario,
    pub gateway: RunResult,
    pub direct: RunResult,
}
