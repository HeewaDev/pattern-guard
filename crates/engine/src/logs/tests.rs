use super::*;

#[test]
fn combined_line() {
    let l = r#"203.0.113.7 - - [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif?x=1 HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08 [en] (Win98; I ;Nav)""#;
    let r = parse_line(l, LogFormat::Combined).unwrap().unwrap();
    assert_eq!(r.event.actor, "ip:203.0.113.7");
    assert_eq!(r.event.action, "GET");
    assert_eq!(r.event.target, "/apache_pb.gif?x=1");
    assert_eq!(r.status, Some(200));
    assert_eq!(
        r.event.user_agent.as_deref(),
        Some("Mozilla/4.08 [en] (Win98; I ;Nav)")
    );
    // 2000-10-10T20:55:36Z
    assert_eq!(r.event.unix_secs(), 971211336.0);
}

#[test]
fn combined_ipv6_and_dash_ua() {
    let l = r#"2001:db8::1 - - [01/Jan/2024:00:00:00 +0000] "POST /login HTTP/2.0" 401 12 "-" "-""#;
    let r = parse_line(l, LogFormat::Combined).unwrap().unwrap();
    assert_eq!(r.status, Some(401));
    assert_eq!(r.event.user_agent, None);
    assert_eq!(r.event.unix_secs(), 1704067200.0);
}

fn with_user(user: &str) -> String {
    format!(
        r#"198.51.100.9 - {user} [23/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 401 12 "-" "Mozilla/5.0""#
    )
}

#[test]
fn remote_user_cannot_set_the_time() {
    // nginx logs the Basic-auth user name with spaces and brackets unescaped.
    let server_time = 1_795_428_000.0; // 2026-11-23T10:00:00Z
    for user in [
        "x [01/Jan/2099:00:00:00 +0000]",
        "[01/Jan/2099:00:00:00 +0000]",
        "a] [b [01/Jan/2099:00:00:00 +0000] c",
        r"x [01/Jan/2099:00:00:00 +0000]\x22",
        "\"\"", // Apache logs an empty user name as ""
    ] {
        let r = parse_line(&with_user(user), LogFormat::Combined)
            .unwrap()
            .unwrap();
        assert_eq!(r.event.unix_secs(), server_time, "user {user:?}");
        assert_eq!(r.status, Some(401), "user {user:?}");
        assert_eq!(r.event.target, "/");
    }
}

#[test]
fn escaped_quotes_stay_inside_their_field() {
    // Apache escapes `"` as `\"`; the client must not be able to forge the status.
    let l = r#"198.51.100.9 - - [23/Nov/2026:10:00:00 +0000] "GET /x\" 200 1 \"-\" \"ua HTTP/1.1" 401 12 "-" "Mozilla/5.0 \"quoted\"""#;
    let r = parse_line(l, LogFormat::Combined).unwrap().unwrap();
    assert_eq!(r.status, Some(401));
    assert_eq!(r.event.target, r#"/x\""#);
    assert_eq!(
        r.event.user_agent.as_deref(),
        Some(r#"Mozilla/5.0 \"quoted\""#)
    );
}

#[test]
fn hostile_timestamps_are_errors_not_panics() {
    for user_time in [
        "01/Jan/999999999999:00:00:00 +0000", // ≈ 3e19 s: Duration overflow
        "01/Jan/400000000000:00:00:00 +0000", // ≈ 1e19 s: SystemTime overflow
        "01/Jan/9223372036854775807:00:00:00 +0000",
        "01/Jan/2026:00:00:00 +1é2", // byte 2 inside a multi-byte character
        "01/Jan/2026:00:00:00 +é",
        "01/Jan/2026:00:00:inf +0000",
        "01/Jan/2026:00:00:NaN +0000",
        "01/Jan/2026:00:00:1e300 +0000",
        "01/Jan/2026:99:00:00 +0000",
        "01/Jan/2026:00:00:00:00 +0000",
        "00/Jan/2026:00:00:00 +0000",
        "01/Jan/1969:00:00:00 +0000",
        "01/Jan/2026:00:00:00 +9999",
        "01/Jan/-2026:00:00:00 +0000",
        "01/Jan/+2026:00:00:00 +0000",
        "",
    ] {
        let l =
            format!(r#"198.51.100.9 - - [{user_time}] "GET / HTTP/1.1" 200 12 "-" "Mozilla/5.0""#);
        assert!(
            parse_line(&l, LogFormat::Combined).is_err(),
            "{user_time:?} should be rejected"
        );
    }
    for ts in ["1e20", "-1", "1e300", "253402300800", "-0.5"] {
        let l = format!(r#"{{"ts": {ts}, "ip": "1.2.3.4", "path": "/"}}"#);
        assert!(parse_line(&l, LogFormat::Jsonl).is_err(), "ts {ts}");
    }
    let l = r#"{"ts": 253402300799, "ip": "1.2.3.4", "path": "/"}"#;
    assert!(parse_line(l, LogFormat::Jsonl).unwrap().is_some());
    // Fractional seconds still parse.
    let l = r#"198.51.100.9 - - [01/Jan/2024:00:00:01.5 +0000] "GET / HTTP/1.1" 200 1"#;
    let r = parse_line(l, LogFormat::Combined).unwrap().unwrap();
    assert_eq!(r.event.unix_secs(), 1704067201.5);
    assert_eq!(r.event.user_agent, None);
}

#[test]
fn jsonl_line() {
    let l = r#"{"ts": 1700000000.5, "ip": "198.51.100.4", "method": "POST", "path": "/login", "status": 401, "ua": "python-requests/2.32", "fp": "t13d", "label": "bot", "scenario": "stuffing"}"#;
    let r = parse_line(l, LogFormat::Jsonl).unwrap().unwrap();
    assert_eq!(r.event.actor, "ip:198.51.100.4");
    assert_eq!(r.event.fingerprint.as_deref(), Some("t13d"));
    assert_eq!(r.label, Some(true));
    assert_eq!(r.scenario.as_deref(), Some("stuffing"));
    assert!(parse_line(r#"{"ts": 1, "path": "/"}"#, LogFormat::Jsonl).is_err());
    assert!(parse_line("   ", LogFormat::Jsonl).unwrap().is_none());
}

#[test]
fn detect_format() {
    assert_eq!(LogFormat::detect("{\"ts\":1}"), LogFormat::Jsonl);
    assert_eq!(LogFormat::detect("1.2.3.4 - - [..."), LogFormat::Combined);
}

/// Runs timestamps through `ReplayOrder`; returns the indices it keeps.
fn kept(ts: &[f64]) -> Vec<usize> {
    let mut o = ReplayOrder::new();
    let mut out = Vec::new();
    let mut take = |r: Ordered<usize>| {
        if let Ordered::Keep(i) = r {
            out.push(i);
        }
    };
    for (i, &t) in ts.iter().enumerate() {
        if let Some(r) = o.push(t, i) {
            take(r);
        }
    }
    while let Some(r) = o.finish() {
        take(r);
    }
    out
}

#[test]
fn replay_order_skips_a_lone_future_timestamp() {
    let t0 = 1_795_428_000.0;
    let mut ts: Vec<f64> = (0..100).map(|i| t0 + i as f64).collect();
    ts[50] = 4_070_908_800.0; // 2099
    ts[0] = t0 + 86_400.0; // also as the very first record
    let k = kept(&ts);
    assert_eq!(k.len(), 98);
    assert!(!k.contains(&50) && !k.contains(&0));
    // Several consecutive bad lines (fewer than half the look-ahead) are skipped too.
    ts[60..69].fill(t0 + 1e6);
    assert_eq!(kept(&ts).len(), 89);
}

#[test]
fn replay_order_keeps_real_gaps_and_sparse_logs() {
    let t0 = 1_795_428_000.0;
    // Busy hour, an eight-hour silence, another busy hour.
    let mut ts: Vec<f64> = (0..3600).map(|i| t0 + i as f64).collect();
    ts.extend((0..3600).map(|i| t0 + 9.0 * 3600.0 + i as f64));
    assert_eq!(kept(&ts).len(), ts.len());
    // One request every ten minutes; a three-line log; a single line.
    let sparse: Vec<f64> = (0..50).map(|i| t0 + 600.0 * i as f64).collect();
    assert_eq!(kept(&sparse).len(), 50);
    assert_eq!(kept(&[t0, t0 + 7200.0, t0 + 7201.0]).len(), 3);
    assert_eq!(kept(&[t0]), vec![0]);
    // Small disorder (Apache logs the request start time at completion).
    let jitter: Vec<f64> = (0..200)
        .map(|i| t0 + i as f64 - if i % 7 == 0 { 30.0 } else { 0.0 })
        .collect();
    assert_eq!(kept(&jitter).len(), 200);
}

#[test]
fn replay_order_skips_records_far_in_the_past() {
    let t0 = 1_795_428_000.0;
    // Today's log followed by yesterday's (concatenated in the wrong order).
    let mut ts: Vec<f64> = (0..100).map(|i| t0 + i as f64).collect();
    ts.extend((0..100).map(|i| t0 - 86_400.0 + i as f64));
    assert_eq!(kept(&ts), (0..100).collect::<Vec<_>>());
}
