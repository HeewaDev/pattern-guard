//! Detect mode, and `detect_layers`: prevent mode with some layers only watching.

use std::time::Duration;

use hyper::StatusCode;

use crate::harness::{
    Gw, form_value, line_of, log_lines, log_lines_where, send, start_gateway, start_gateway_toml,
    start_upstream,
};

#[tokio::test]
async fn detect_mode_logs_but_forwards() {
    let dir = std::env::temp_dir().join(format!("pg_gw_log_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    let r = send(
        gw.addr,
        "GET",
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        &[],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body.contains("pattern_guard_would_mitigate_total 1"),
        "{}",
        m.body
    );
    for _ in 0..20 {
        if std::fs::read_to_string(&log)
            .map(|s| s.contains("\"xss\""))
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let line = std::fs::read_to_string(&log).unwrap();
    let v: serde_json::Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
    assert_eq!(v["event_type"], "alert");
    assert_eq!(v["pattern_guard"]["enforced"], false);
    assert_eq!(v["pattern_guard"]["waf"][0]["class"], "xss");
    assert!(v["srcip"].is_string());
}

/// A prevent-mode gateway whose `layers` only watch (`detect_layers`), with `extra`
/// sections. Its behavioural engine decides the same for every request: `mode = "rules"`
/// with no rule leaves the risk at 0, and `bands` (risk bands) place 0 where the test
/// needs it; none allows it. Repeat offenders are banned after 3 blocks within 60 s.
async fn watching_gateway(
    name: &str,
    layers: &str,
    bands: &str,
    extra: &str,
) -> (Gw, std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("pg_gw_watch_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let guard = dir.join("guard.toml");
    std::fs::write(&guard, format!("[guard]\nmode = \"rules\"\n{bands}")).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let up = start_upstream().await;
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"prevent\"\ndetect_layers = [{layers}]\n\
         guard_config = {:?}\ndelay_max_secs = 0.2\n{extra}\n\
         [bans]\nthreshold = 3\nwindow_secs = 60\nban_secs = 300\n\
         [client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n\
         [log]\ndecisions = {:?}\n",
        guard.display().to_string(),
        log.display().to_string(),
    );
    (start_gateway_toml(&toml).await, log, dir)
}

/// `name`'s value in the Prometheus text `m`.
fn metric_value(m: &str, name: &str) -> u64 {
    (m.lines())
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("{name} missing: {m}"))
}

fn reasons_of(line: &serde_json::Value) -> Vec<String> {
    (line["pattern_guard"]["reasons"].as_array().unwrap().iter())
        .map(|r| r.as_str().unwrap().to_string())
        .collect()
}

/// Live findings A-1 to A-3: the behavioural engine must not be enforced on the first
/// deployment while its WAF can be. With `behaviour` watched, an attack is refused by the
/// WAF, and what only the engine would stop is forwarded, logged as detect mode logs it,
/// and bans no one.
#[tokio::test]
async fn detect_layers_behaviour_enforces_the_waf_and_only_watches_the_engine() {
    // an engine that would block every request
    let bands = "allow_below = 0.0\nwarn_below = 0.0\ndelay_below = 0.0\n";
    let (gw, log, dir) = watching_gateway("behaviour", "\"behaviour\"", bands, "").await;
    let visitor = ("x-forwarded-for", "203.0.113.80");
    for _ in 0..3 {
        let r = send(gw.addr, "GET", "/shop", &[visitor], "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.starts_with("upstream GET /shop"), "{}", r.body);
    }
    let attacker = ("x-forwarded-for", "203.0.113.81");
    let xss = "/s?q=%3Cscript%3Ealert(1)%3C/script%3E";
    let r = send(gw.addr, "GET", xss, &[attacker], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);

    let lines = log_lines(&log, 4).await;
    let shop: Vec<&serde_json::Value> = (lines.iter())
        .filter(|l| l["http"]["url"] == "/shop")
        .collect();
    assert_eq!(shop.len(), 3, "{lines:?}");
    for l in &shop {
        let pg = &l["pattern_guard"];
        assert_eq!(pg["action"], "block", "{l}");
        assert_eq!(pg["layer"], "behaviour", "{l}");
        assert_eq!(pg["enforced"], false, "{l}");
        assert_eq!(pg["mode"], "detect", "{l}");
        assert_eq!(l["http"]["status"], 200, "{l}");
        assert!(
            !reasons_of(l)
                .iter()
                .any(|r| r.starts_with("detect_layers:")),
            "as detect mode writes it: {l}"
        );
    }
    // the third would-be block reaches the threshold: noted, and nothing is banned
    let noted: Vec<bool> = (shop.iter())
        .map(|l| reasons_of(l).contains(&"would ban for 300s".to_string()))
        .collect();
    assert_eq!(noted, [false, false, true], "{lines:?}");
    let waf = line_of(&lines, xss);
    let pg = &waf["pattern_guard"];
    assert_eq!(pg["action"], "block", "{waf}");
    assert_eq!(pg["layer"], "waf", "{waf}");
    assert_eq!(pg["enforced"], true, "{waf}");
    assert_eq!(pg["mode"], "prevent", "{waf}");
    assert_eq!(waf["http"]["status"], 403, "{waf}");
    let reasons = reasons_of(waf);
    assert!(
        reasons.iter().any(|r| r.starts_with("waf:xss")),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&"detect_layers: behaviour would block".to_string()),
        "the engine's would-be block, noted: {reasons:?}"
    );

    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        !bans.contains("203.0.113.80") && !bans.contains("203.0.113.81"),
        "{bans}"
    );
    let r = send(gw.addr, "GET", "/shop", &[visitor], "").await;
    assert_eq!(r.status, StatusCode::OK, "not banned");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert_eq!(metric_value(&m, "pattern_guard_would_mitigate_total"), 4);
    assert_eq!(
        metric_value(&m, "pattern_guard_blocked_total{layer=\"waf\"}"),
        1,
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `waf` watched, attacks reach the application and are logged as detect mode logs
/// them; repeated ones, near-duplicates included, never ban the client.
#[tokio::test]
async fn detect_layers_waf_forwards_attacks_logs_them_and_bans_no_one() {
    // a quiet engine: allows every request (risk 0 below the default allow_below)
    let (gw, log, dir) = watching_gateway("waf", "\"waf\"", "", "").await;
    let scanner = ("x-forwarded-for", "203.0.113.82");
    let xss = "/s?q=%3Cscript%3Ealert(1)%3C/script%3E";
    for _ in 0..5 {
        let r = send(gw.addr, "GET", xss, &[scanner], "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.starts_with("upstream GET /s?q="), "{}", r.body);
    }
    let r = send(gw.addr, "GET", "/shop", &[scanner], "").await;
    assert_eq!(r.status, StatusCode::OK, "not banned");

    // (the clean request is allowed, so it is not logged)
    let lines = log_lines(&log, 5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    for l in &lines {
        let pg = &l["pattern_guard"];
        assert_eq!(pg["action"], "block", "{l}");
        assert_eq!(pg["layer"], "waf", "{l}");
        assert_eq!(pg["enforced"], false, "{l}");
        assert_eq!(pg["mode"], "detect", "{l}");
        assert_eq!(pg["waf"][0]["class"], "xss", "{l}");
        assert_eq!(l["http"]["status"], 200, "{l}");
    }
    let noted: Vec<bool> = (lines.iter())
        .map(|l| reasons_of(l).contains(&"would ban for 300s".to_string()))
        .collect();
    // the third block; the two after it fall inside the ban it would have made
    assert_eq!(noted, [false, false, true, false, false], "{lines:?}");

    // a client iterating on a payload: the near-duplicate ban is only noted too
    let attacker = "203.0.113.83";
    let form = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("x-forwarded-for", attacker),
    ];
    let mut hosts = vec!["127.0.0.1; id".to_string(), "127.0.0.1; i\\d".to_string()];
    hosts.extend([9, 8, 7, 6, 5].map(|n| format!("127.0.0.1; i${n}d")));
    for host in &hosts {
        let body = format!("host={}", form_value(host));
        let r = send(gw.addr, "POST", "/tools/ping", &form, &body).await;
        assert_eq!(r.status, StatusCode::OK, "{host}: {}", r.body);
    }
    let lines = log_lines_where(&log, 1, |l| {
        reasons_of(l).contains(&"near-duplicates: would ban".to_string())
    })
    .await;
    let ping = (lines.iter())
        .filter(|l| l["http"]["url"] == "/tools/ping")
        .collect::<Vec<_>>();
    assert!(
        ping.iter().all(|l| l["pattern_guard"]["enforced"] == false
            && l["pattern_guard"]["layer"] == "waf"
            && l["http"]["status"] == 200),
        "{ping:?}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert_eq!(
        metric_value(&m, "pattern_guard_near_duplicates_total{result=\"ban\"}"),
        1,
        "{m}"
    );
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        !bans.contains("203.0.113.82") && !bans.contains(attacker),
        "{bans}"
    );
    let r = send(gw.addr, "GET", "/shop", &[form[1]], "").await;
    assert_eq!(r.status, StatusCode::OK, "not banned");
    let _ = std::fs::remove_dir_all(&dir);

    // the other layers are still enforced: a terminal rule blocks
    let rule = "[[rules]]\nname = \"no admin\"\npath = \"/admin\"\naction = \"block\"\n";
    let (gw, _log, dir) = watching_gateway("waf_rule", "\"waf\"", "", rule).await;
    let r = send(gw.addr, "GET", "/admin", &[scanner], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `data_leak` watched, a leaking answer is passed on: alone, it is logged as detect
/// mode logs a leak; next to an enforced decision, the line shows that one and notes it.
#[tokio::test]
async fn detect_layers_data_leak_passes_the_answer_on_and_logs_it() {
    let extra = "[response_inspection]\nenabled = true\nmax_bytes = 4096\n\
                 [[rules]]\nname = \"slow leak\"\npath = \"/leakslow\"\naction = \"delay\"\n";
    let (gw, log, dir) = watching_gateway("leak", "\"data_leak\"", "", extra).await;
    let client = ("x-forwarded-for", "203.0.113.84");
    let r = send(gw.addr, "GET", "/leak", &[client], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("SQL syntax"), "passed on: {}", r.body);
    let r = send(gw.addr, "GET", "/leakslow", &[client], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("SQL syntax"), "passed on: {}", r.body);

    let lines = log_lines(&log, 2).await;
    let alone = line_of(&lines, "/leak");
    let pg = &alone["pattern_guard"];
    assert_eq!(pg["action"], "allow", "{alone}");
    assert_eq!(pg["enforced"], false, "{alone}");
    assert_eq!(pg["mode"], "detect", "{alone}");
    let reasons = reasons_of(alone);
    assert!(
        reasons.iter().any(|r| r.starts_with("data_leak:")),
        "{reasons:?}"
    );
    assert!(
        !reasons.iter().any(|r| r.starts_with("detect_layers:")),
        "{reasons:?}"
    );
    let delayed = line_of(&lines, "/leakslow");
    let pg = &delayed["pattern_guard"];
    assert_eq!(pg["action"], "delay", "{delayed}");
    assert_eq!(pg["layer"], "rule", "{delayed}");
    assert_eq!(pg["enforced"], true, "{delayed}");
    let reasons = reasons_of(delayed);
    assert!(
        reasons.iter().any(|r| r.starts_with("data_leak:"))
            && reasons.contains(&"detect_layers: data_leak would block".to_string()),
        "{reasons:?}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        !m.contains("pattern_guard_blocked_total{layer=\"data_leak\"}"),
        "no leak block: {m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
