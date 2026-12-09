use super::*;

fn cfg(extra: &str) -> SessionsConfig {
    crate::config::GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n[sessions]\nenabled = true\n{extra}"
    ))
    .unwrap()
    .sessions
}

fn ev(stages: &[(Stage, &'static str)]) -> Evidence {
    let mut e = Evidence::default();
    for (s, w) in stages {
        e.saw(*s, w);
    }
    e
}

fn headers(auth: Option<&str>) -> HeaderMap {
    let mut h = HeaderMap::new();
    if let Some(a) = auth {
        h.insert("authorization", a.parse().unwrap());
    }
    h
}

#[test]
fn recon_paths() {
    for p in [
        "/robots.txt",
        "/swagger-ui/index.html",
        "/v3/api-docs",
        "/openapi.json",
        "/.git/config",
        "/actuator/env",
    ] {
        assert!(recon_path(p), "{p}");
    }
    for p in [
        "/",
        "/products",
        "/api/orders/7",
        "/docs/getting-started",
        "/static/app.js",
    ] {
        assert!(!recon_path(p), "{p}");
    }
}

#[test]
fn three_stages_in_order_decide_a_session() {
    let s = Sessions::default();
    let c = cfg("");
    let t0 = Instant::now();
    let at = |n: u64| t0 + Duration::from_secs(n);
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    let k = s.keys(ip, None, &headers(None));
    assert!(
        s.record(&c, k, &ev(&[(Stage::Recon, "robots.txt")]), None, at(0))
            .is_none()
    );
    assert!(
        s.record(&c, k, &ev(&[(Stage::Probe, "waf")]), None, at(1))
            .is_none()
    );
    let d = s
        .record(
            &c,
            k,
            &ev(&[(Stage::Mutation, "near_duplicate")]),
            None,
            at(2),
        )
        .unwrap();
    assert_eq!(
        d.reason,
        "recon>probe>mutation (robots.txt, waf, near_duplicate)"
    );
    assert!(!d.account);
    // decided once per window
    assert!(
        s.record(&c, k, &ev(&[(Stage::Exploit, "exploit")]), None, at(3))
            .is_none()
    );
    // out of order: a mutation, then recon, then a probe is a chain of two
    let k2 = s.keys("203.0.113.6".parse().unwrap(), None, &headers(None));
    s.record(
        &c,
        k2,
        &ev(&[(Stage::Mutation, "near_duplicate")]),
        None,
        at(0),
    );
    s.record(&c, k2, &ev(&[(Stage::Recon, "robots.txt")]), None, at(1));
    assert!(
        s.record(&c, k2, &ev(&[(Stage::Probe, "waf")]), None, at(2))
            .is_none()
    );
    // stages expire with the window
    let k3 = s.keys("203.0.113.7".parse().unwrap(), None, &headers(None));
    s.record(&c, k3, &ev(&[(Stage::Recon, "robots.txt")]), None, at(0));
    s.record(&c, k3, &ev(&[(Stage::Probe, "waf")]), None, at(1));
    let late = ev(&[(Stage::Mutation, "near_duplicate")]);
    assert!(
        s.record(&c, k3, &late, None, at(700)).is_none(),
        "window 600 s"
    );
}

#[test]
fn waf_blocks_in_two_classes_or_three_blocks_are_a_mutation() {
    let s = Sessions::default();
    let c = cfg("block_after = 2");
    let t0 = Instant::now();
    let k = s.keys("203.0.113.8".parse().unwrap(), None, &headers(None));
    let block = |class: &'static str| Evidence {
        waf_block: Some(class),
        ..ev(&[(Stage::Probe, "waf")])
    };
    assert!(s.record(&c, k, &block("sql_injection"), None, t0).is_none());
    let d = s.record(&c, k, &block("xss"), None, t0).unwrap();
    assert_eq!(d.reason, "probe>mutation (waf, attack_classes)");
    let k = s.keys("203.0.113.9".parse().unwrap(), None, &headers(None));
    for _ in 0..2 {
        assert!(s.record(&c, k, &block("sql_injection"), None, t0).is_none());
    }
    assert!(s.record(&c, k, &block("sql_injection"), None, t0).is_some());
}

#[test]
fn the_third_missing_path_is_recon() {
    let s = Sessions::default();
    let c = cfg("block_after = 2");
    let t0 = Instant::now();
    let k = s.keys("203.0.113.10".parse().unwrap(), None, &headers(None));
    let nf = |p: &str| Evidence {
        not_found: Some(p.into()),
        ..Evidence::default()
    };
    let at = |n: u64| t0 + Duration::from_secs(n);
    for p in ["/a", "/a", "/b"] {
        s.record(&c, k, &nf(p), None, at(0));
    }
    let probe = ev(&[(Stage::Probe, "waf")]);
    assert!(s.record(&c, k, &probe, None, at(1)).is_none());
    let third = s.record(&c, k, &nf("/c"), None, at(2));
    assert!(third.is_none(), "the probe came first");
    let d = s.record(&c, k, &probe, None, at(3)).unwrap();
    assert!(
        d.reason.starts_with("recon>probe (not_found"),
        "{}",
        d.reason
    );
}

#[test]
fn an_account_is_one_session_across_addresses_and_gets_blocked() {
    let s = Sessions::default();
    let c = cfg("");
    let t0 = Instant::now();
    let token = headers(Some("Bearer eyJhbGciOi.token-of-the-agent"));
    let from = |n: u8| s.keys(IpAddr::from([198, 51, 100, n]), None, &token);
    let ban = Some(Duration::from_secs(600));
    s.record(&c, from(1), &ev(&[(Stage::Recon, "robots.txt")]), ban, t0);
    s.record(&c, from(2), &ev(&[(Stage::Probe, "bola")]), ban, t0);
    assert!(s.blocked(&c, from(3), t0).is_none());
    let d = s
        .record(&c, from(3), &ev(&[(Stage::Exploit, "bola_read")]), ban, t0)
        .unwrap();
    assert!(d.account, "{d:?}");
    // the account is blocked from any address, for ban_secs
    let why = s.blocked(&c, from(9), t0 + Duration::from_secs(1)).unwrap();
    assert!(why.starts_with("recon>probe>exploit"), "{why}");
    assert!(
        s.blocked(&c, from(9), t0 + Duration::from_secs(601))
            .is_none()
    );
    // another token, or none, is not
    let other = s.keys(
        IpAddr::from([198, 51, 100, 9]),
        None,
        &headers(Some("Bearer other-token-123")),
    );
    assert!(s.blocked(&c, other, t0).is_none());
    // a verified user is keyed by the user, not the token
    let u1 = s.keys(
        IpAddr::from([198, 51, 100, 1]),
        Some(42),
        &headers(Some("Bearer a-first-token")),
    );
    let u2 = s.keys(
        IpAddr::from([198, 51, 100, 2]),
        Some(42),
        &headers(Some("Bearer a-fresh-token")),
    );
    assert_eq!(u1.account, u2.account);
}

#[test]
fn bounded() {
    let s = Sessions::default();
    let c = cfg("max_sessions = 5");
    let t0 = Instant::now();
    for i in 0..50u8 {
        let k = s.keys(IpAddr::from([198, 51, 100, i]), None, &headers(None));
        s.record(&c, k, &ev(&[(Stage::Probe, "waf")]), None, t0);
    }
    assert_eq!(s.len(), 5);
}
