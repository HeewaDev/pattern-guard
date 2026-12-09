use super::data::{DART, SECRET_DIRS, SECRET_FILES, SUPPLIERS};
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
