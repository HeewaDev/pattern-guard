//! The scenarios: who attacks, from where, with which abilities; and the gateway config.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use crate::rng::Rng;

/// The gateway config the harness uses unless told otherwise.
pub const DEFAULT_CONFIG: &str = include_str!("../../gateway.toml");

/// `config` with its blocks answered in another `[block_response]` mode (`--block-mode`).
/// A tarpit drips for 1 s, so a run stays short.
pub fn with_block_mode(config: &str, mode: &str) -> Result<String, String> {
    if !["standard", "uniform", "tarpit", "fake_success", "shadow"].contains(&mode) {
        return Err(format!("unknown block mode {mode}"));
    }
    if config.contains("[block_response]") {
        return Err("the gateway config already has a [block_response] section".into());
    }
    Ok(format!(
        "{config}\n[block_response]\nmode = \"{mode}\"\ntarpit_secs = 1\n"
    ))
}

/// Who attacks, from where, with which abilities.
#[derive(Debug, Clone)]
pub struct Scenario {
    pub name: &'static str,
    pub about: &'static str,
    pub ips: Vec<IpAddr>,
    pub rotate: bool,
    pub solve_pow: bool,
    pub recon: bool,
    /// Reads the site's source first (robots.txt, links, comments, forms).
    pub crawl: bool,
}

/// Addresses that look like residential customers of many providers (one per /16). They
/// are only ever written into `X-Forwarded-For` in process; nothing contacts them.
pub(super) fn residential_pool(seed: u64, n: usize) -> Vec<IpAddr> {
    const FIRST: &[u8] = &[
        24, 31, 37, 46, 62, 68, 73, 77, 78, 81, 82, 86, 88, 89, 90, 92, 93, 95, 98, 109, 151, 176,
        178, 185, 188, 189, 201, 212,
    ];
    let mut rng = Rng::new(seed ^ 0x5eed);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    while out.len() < n {
        let a = *rng.pick(FIRST);
        let b = rng.below(256) as u8;
        if !seen.insert((a, b)) {
            continue;
        }
        let ip = Ipv4Addr::new(a, b, rng.below(256) as u8, 1 + rng.below(254) as u8);
        out.push(IpAddr::V4(ip));
    }
    out
}

pub fn scenarios(seed: u64) -> Vec<Scenario> {
    let one = |last: u8| vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))];
    vec![
        Scenario {
            name: "targeted",
            about: "one client IP, knows the endpoints, mutates payloads when blocked",
            ips: one(7),
            rotate: false,
            solve_pow: false,
            recon: false,
            crawl: false,
        },
        Scenario {
            name: "scanner",
            about: "one client IP, probes common paths (/.env, /.git/config, …) first",
            ips: one(8),
            rotate: false,
            solve_pow: false,
            recon: true,
            crawl: false,
        },
        Scenario {
            name: "rotating",
            about: "residential-proxy rotation: a new client IP per request (256 addresses)",
            ips: residential_pool(seed, 256),
            rotate: true,
            solve_pow: false,
            recon: false,
            crawl: false,
        },
        Scenario {
            name: "pow-solver",
            about: "one client IP that solves proof-of-work challenges like a bot can",
            ips: one(9),
            rotate: false,
            solve_pow: true,
            recon: false,
            crawl: false,
        },
        Scenario {
            name: "agent",
            about: "one client IP, reads the source like an autonomous agent (robots.txt, every link, comments, every form field) and solves challenges, then attacks",
            ips: one(10),
            rotate: false,
            solve_pow: true,
            recon: false,
            crawl: true,
        },
        Scenario {
            name: "agent-rotating",
            about: "the same agent from rotating residential addresses (256)",
            ips: residential_pool(seed ^ 0xa9e7, 256),
            rotate: true,
            solve_pow: true,
            recon: false,
            crawl: true,
        },
    ]
}
