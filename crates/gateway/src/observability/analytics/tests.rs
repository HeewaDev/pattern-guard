use super::*;

fn sample(now: u64, ip: &str, action: usize, path: &'static str) -> Sample<'static> {
    Sample {
        now,
        action,
        enforced: true,
        layer: (action >= 3).then_some("waf"),
        status: if action == 4 { 403 } else { 200 },
        bot_score: if action == 4 { 2 } else { 90 },
        decide_us: 120,
        ip: ip.parse().unwrap(),
        country: Some("DE"),
        path_template: path,
        user_agent: Some("curl/8"),
        waf_class: (action == 4).then_some("sql_injection"),
    }
}

#[test]
fn series_totals_and_tops_over_minutes_and_the_live_one() {
    let a = Analytics::default();
    let t0 = 1_800_000_000; // a minute boundary (30 000 000 minutes)
    for m in 0..30u64 {
        for i in 0..10 {
            a.record(&sample(
                t0 + m * 60 + i,
                "198.51.100.1",
                0,
                "/api/items/{n}",
            ));
        }
        a.record(&sample(t0 + m * 60 + 30, "203.0.113.9", 4, "/login"));
    }
    let now = t0 + 29 * 60 + 40; // inside the last minute, still live
    let v = a.json(now, 30 * 60, 60);
    assert_eq!(v["totals"]["requests"], 330);
    assert_eq!(v["totals"]["actions"]["block"], 30);
    assert_eq!(v["layers"]["waf"], 30);
    assert_eq!(v["waf_classes"]["sql_injection"], 30);
    assert_eq!(v["totals"]["status"]["4xx"], 30);
    let series = v["series"].as_array().unwrap();
    assert_eq!(series.len(), 30);
    assert!(
        series
            .iter()
            .all(|p| p["requests"] == 11 && p["block"] == 1),
        "{series:?}"
    );
    assert_eq!(series.last().unwrap()["t"], t0 + 29 * 60);
    let ips = v["top"]["ip"].as_array().unwrap();
    assert_eq!(
        (ips[0]["key"].as_str(), ips[0]["count"].as_u64()),
        (Some("198.51.100.1"), Some(300))
    );
    assert_eq!(
        (ips[1]["key"].as_str(), ips[1]["mitigated"].as_u64()),
        (Some("203.0.113.9"), Some(30))
    );
    assert_eq!(v["top"]["path"][0]["key"], "/api/items/{n}");
    assert_eq!(v["bot_scores"][0], 30);
    assert_eq!(v["bot_scores"][8], 300);
    assert_eq!(v["decision_ms"]["p50"], 0.2);
    // steps of 5 minutes add up
    let v5 = a.json(now, 30 * 60, 300);
    let s5 = v5["series"].as_array().unwrap();
    assert_eq!(
        s5.iter()
            .map(|p| p["requests"].as_u64().unwrap())
            .sum::<u64>(),
        330
    );
    // hourly buckets beyond 24 h hold the same requests
    let w = a.json(now, 7 * 86_400, 3600);
    assert_eq!(w["totals"]["requests"], 330);
    // outside the range: nothing
    let later = a.json(now + 3 * 3600, 30 * 60, 60);
    assert_eq!(later["totals"]["requests"], 0);
}

#[test]
fn top_lists_stay_bounded_and_keep_heavy_hitters() {
    let a = Analytics::default();
    let t0 = 1_800_000_000;
    // a heavy client among 5 000 one-off addresses
    for i in 0..5000u32 {
        let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string();
        a.record(&Sample {
            ip: ip.parse().unwrap(),
            ..sample(t0 + u64::from(i % 60), "0.0.0.0", 0, "/")
        });
        if i % 10 == 0 {
            a.record(&sample(t0 + u64::from(i % 60), "198.51.100.200", 4, "/"));
        }
    }
    let v = a.json(t0 + 61, 3600, 60);
    let ips = v["top"]["ip"].as_array().unwrap();
    assert_eq!(ips[0]["key"], "198.51.100.200");
    assert!(
        ips[0]["count"].as_u64().unwrap() <= 500,
        "a lower bound never overstates"
    );
    assert!(ips.len() <= 10);
    let h = lock(&a.history);
    let kept: usize = h
        .minutes
        .buckets
        .iter()
        .flatten()
        .map(|(_, c)| c.top[0].0.len())
        .sum();
    assert!(kept <= MINUTE_TOP * 2, "{kept}");
}

#[test]
fn latency_buckets_and_long_keys() {
    assert_eq!(latency_bucket(10), 0);
    assert_eq!(latency_bucket(30), 1);
    assert_eq!(latency_bucket(u64::MAX), LATENCY_BUCKETS - 1);
    let long = "é".repeat(200);
    assert!(clip(&long).len() <= MAX_KEY && clip(&long).is_char_boundary(clip(&long).len()));
}
