//! Uniform answers, standard layers, fake success and the tarpit.

use std::time::Duration;

use hyper::StatusCode;

use super::XSS;
use crate::harness::{log_lines, send, start_gateway};

/// Header names (without `date`), sorted.
fn header_names(h: &hyper::HeaderMap) -> Vec<String> {
    let mut v: Vec<String> = h
        .keys()
        .map(|k| k.to_string())
        .filter(|k| k != "date")
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn uniform_blocks_look_the_same_whatever_the_layer() {
    let dir = std::env::temp_dir().join(format!("pg_gw_uniform_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "[block_response]\nmode = \"uniform\"\n[protocol]\nmax_url_bytes = 300\nrestricted_extensions = [\".bak\"]\n[traps]\npaths = [\"/wp-login.php\"]\n[[rate_limits]]\nname = \"one\"\npath = \"/limited\"\nrequests = 1\nper_secs = 60\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    let long = format!("/search?q={}", "a".repeat(400));
    let mut seen = Vec::new();
    for (accept, net) in [
        ("application/json", "203.0.113"),
        ("text/html", "198.51.100"),
    ] {
        let mut answers = Vec::new();
        for (n, path) in [
            (1, format!("/s{XSS}")),     // waf
            (2, "/backup.bak".into()),   // protocol, 403
            (3, long.clone()),           // protocol, 414
            (4, "/wp-login.php".into()), // trap
            (5, "/limited".into()),      // rate limit: the second request, 429
        ] {
            let ip = format!("{net}.{n}");
            let h = [("accept", accept), ("x-forwarded-for", ip.as_str())];
            if n == 5 {
                assert_eq!(
                    send(gw.addr, "GET", &path, &h, "").await.status,
                    StatusCode::OK
                );
            }
            let r = send(gw.addr, "GET", &path, &h, "").await;
            answers.push((r.status, header_names(&r.headers), r.body.len()));
            seen.push(r.body);
        }
        for a in &answers {
            assert_eq!(a, &answers[0], "{accept}: {answers:?}");
        }
        assert_eq!(answers[0].0, StatusCode::FORBIDDEN);
        assert!(!answers[0].1.contains(&"retry-after".to_string()));
    }
    assert!(seen[0].contains("\"blocked\"") && seen[5].contains("Access denied"));
    // the log keeps the real layer and decided status
    let lines = log_lines(&log, 10).await;
    let blocks: Vec<(String, u64, String)> = lines
        .iter()
        .filter(|v| {
            v["pattern_guard"]["enforced"] == true && v["pattern_guard"]["action"] == "block"
        })
        .map(|v| {
            (
                v["pattern_guard"]["layer"].as_str().unwrap().to_string(),
                v["http"]["status"].as_u64().unwrap(),
                v["pattern_guard"]["response_mode"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            )
        })
        .collect();
    for want in [
        ("waf", 403),
        ("protocol", 403),
        ("protocol", 414),
        ("trap", 403),
        ("rate_limit", 429),
    ] {
        let n = blocks
            .iter()
            .filter(|(l, s, m)| (l.as_str(), *s) == want && m == "uniform")
            .count();
        assert_eq!(n, 2, "{want:?} in {blocks:?}");
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"uniform\"} 10"),
        "{m}"
    );
}

#[tokio::test]
async fn standard_layers_keep_their_own_answer() {
    let gw = start_gateway(
        "[block_response]\nmode = \"uniform\"\nstandard_layers = [\"rate_limit\"]\n[[rate_limits]]\nname = \"one\"\npath = \"/limited\"\nrequests = 1\nper_secs = 60\n",
    )
    .await;
    send(gw.addr, "GET", "/limited", &[], "").await;
    let r = send(gw.addr, "GET", "/limited", &[], "").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.contains_key("retry-after"));
    let r = send(
        gw.addr,
        "GET",
        &format!("/s{XSS}"),
        &[("x-forwarded-for", "198.51.100.9")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"standard\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"uniform\"} 1"),
        "{m}"
    );
}

#[tokio::test]
async fn fake_success_answers_a_plausible_200_and_detect_mode_is_unaffected() {
    let gw = start_gateway("[block_response]\nmode = \"fake_success\"\n").await;
    let r = send(
        gw.addr,
        "GET",
        &format!("/s{XSS}"),
        &[("accept", "text/html")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        r.body.starts_with("<!doctype html>") && !r.body.contains("denied"),
        "{}",
        r.body
    );
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["cache-control"], "no-store");
    let json = [
        ("accept", "application/json"),
        ("x-forwarded-for", "198.51.100.20"),
    ];
    let r = send(gw.addr, "GET", &format!("/api/orders{XSS}"), &json, "").await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "[]"));
    let r = send(gw.addr, "GET", &format!("/api/orders/17{XSS}"), &json, "").await;
    assert_eq!(r.body, "{}");
    let form = [
        ("x-forwarded-for", "198.51.100.21"),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let r = send(
        gw.addr,
        "POST",
        "/api/orders",
        &form,
        "note=%3Cscript%3Ealert(1)%3C/script%3E",
    )
    .await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    // a challenge is still a challenge
    let gw2 = start_gateway(
        "[block_response]\nmode = \"fake_success\"\n[access]\nchallenge = [\"198.51.100.0/24\"]\n",
    )
    .await;
    let r = send(
        gw2.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "198.51.100.30")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("challenge_required"));
    // detect mode never answers for the app
    let detect =
        start_gateway("mode = \"detect\"\n[block_response]\nmode = \"fake_success\"\n").await;
    let r = send(detect.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.starts_with("upstream GET /s"), "{}", r.body);
    let m = send(detect.admin, "GET", "/metrics", &[], "").await.body;
    assert!(!m.contains("pattern_guard_block_responses_total{"), "{m}");
}

#[tokio::test]
async fn a_tarpit_is_slow_and_capped() {
    let gw =
        start_gateway("[block_response]\nmode = \"tarpit\"\ntarpit_secs = 0.6\ntarpit_max = 1\n")
            .await;
    let timed = |ip: &'static str| async move {
        let started = std::time::Instant::now();
        let r = send(
            gw.addr,
            "GET",
            &format!("/s{XSS}"),
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        (started.elapsed(), r.status, r.body.len())
    };
    let (a, b) = tokio::join!(timed("198.51.100.50"), timed("198.51.100.51"));
    let (slow, fast) = if a.0 > b.0 { (a, b) } else { (b, a) };
    assert!(slow.0 >= Duration::from_millis(500), "{slow:?}");
    assert!(
        fast.0 < Duration::from_millis(400),
        "over the cap: at once ({fast:?})"
    );
    assert_eq!((slow.1, slow.2), (fast.1, fast.2), "the same answer");
    assert_eq!(slow.1, StatusCode::FORBIDDEN);
    // the slot is given back
    let again = timed("198.51.100.52").await;
    assert!(again.0 >= Duration::from_millis(500), "{again:?}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"tarpit\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"uniform\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_tarpit_active 0"), "{m}");
}
