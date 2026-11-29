//! Benign shop traffic before an attack (`--warmup N`): a deployed shop has customers, so
//! the gateway has seen how its pages normally answer by the time an attacker arrives.
//! Off by default (`0`), so runs stay comparable with earlier ones.
//!
//! `N` requests from 64 customers browsing at the same time (addresses in 198.18.0.0/15,
//! the benchmarking range, never in an attacker's pool), each a browser's: the home page,
//! products, searches for ordinary words, the report download, the network check with a
//! host name, the sign-in page and the public lists. Not counted in the attacker's
//! numbers; deterministic for a seed.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::attack::{Probe, USER_AGENT};
use crate::harness::{HttpClient, send};
use crate::rng::Rng;

/// The customers' addresses.
pub fn customers() -> Vec<IpAddr> {
    (0..64u8)
        .map(|i| IpAddr::V4(Ipv4Addr::new(198, 18, i / 16, 10 + i % 16)))
        .collect()
}

/// The `i`-th benign request.
fn request(rng: &mut Rng, ip: IpAddr) -> Probe {
    const WORDS: &[&str] = &["cup", "grinder", "beans", "filter", "kettle", "gift"];
    const HOSTS: &[&str] = &["example.org", "shop.example.com", "1.1.1.1"];
    let (method, target, body) = match rng.below(9) {
        0 => ("GET", "/".to_string(), String::new()),
        1 | 2 => (
            "GET",
            format!("/products?id={}", 1 + rng.below(2)),
            String::new(),
        ),
        3 => (
            "GET",
            format!("/search?q={}", rng.pick(WORDS)),
            String::new(),
        ),
        4 => (
            "GET",
            "/download?file=report.pdf".to_string(),
            String::new(),
        ),
        5 => ("GET", "/tools/ping".to_string(), String::new()),
        6 => (
            "POST",
            "/tools/ping".to_string(),
            format!("host={}", rng.pick(HOSTS)),
        ),
        7 => ("GET", "/login".to_string(), String::new()),
        _ => ("GET", "/api/lists/featured".to_string(), String::new()),
    };
    let mut headers = vec![
        ("user-agent".to_string(), USER_AGENT.to_string()),
        (
            "accept".to_string(),
            "text/html,application/xhtml+xml,*/*;q=0.8".to_string(),
        ),
        ("accept-language".to_string(), "en-GB,en;q=0.9".to_string()),
    ];
    if method == "POST" {
        headers.push((
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ));
    }
    Probe {
        method: method.to_string(),
        target,
        headers,
        body: body.into_bytes(),
        client_ip: Some(ip),
        wait: Duration::ZERO,
        goal: None,
        label: "warm-up".to_string(),
    }
}

/// Sends `n` benign requests to `addr` (the gateway, client address in
/// `X-Forwarded-For`): the customers browse at the same time, each its requests one after
/// another (the behavioural engine may delay a new client: in parallel that costs
/// seconds, not minutes). Returns how many were answered 2xx.
pub(crate) async fn run(
    client: &HttpClient,
    addr: std::net::SocketAddr,
    n: usize,
    seed: u64,
) -> usize {
    let mut rng = Rng::new(seed ^ 0x5741_524d);
    let ips = customers();
    let mut per_customer: Vec<Vec<Probe>> = vec![Vec::new(); ips.len()];
    for _ in 0..n {
        let i = rng.below(ips.len());
        let p = request(&mut rng, ips[i]);
        per_customer[i].push(p);
    }
    let mut tasks = tokio::task::JoinSet::new();
    for probes in per_customer.into_iter().filter(|p| !p.is_empty()) {
        let client = client.clone();
        tasks.spawn(async move {
            let mut ok = 0;
            for p in probes {
                let o = send(&client, addr, &p, true).await;
                ok += usize::from((200..300).contains(&o.status));
            }
            ok
        });
    }
    let mut ok = 0;
    while let Some(r) = tasks.join_next().await {
        ok += r.unwrap_or(0);
    }
    ok
}
