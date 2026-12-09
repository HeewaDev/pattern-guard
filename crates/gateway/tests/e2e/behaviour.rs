//! The behavioural engine on client kinds: an unsure engine on server, app and browser
//! routes, and a first write on a server route.

use std::time::Duration;

use hyper::StatusCode;

use crate::harness::{Gw, line_of, log_lines, send, start_gateway_toml, start_upstream};

/// A gateway whose behavioural engine is unsure of every request, whatever its model:
/// `mode = "rules"` with no rule leaves the risk at 0 without the model, and the bands
/// put 0 in the challenge band (`delay_below = 0`, `challenge_below = 1`). The engine's
/// delay is 0.3 s. `POST /webhooks/` is a server route, `/app/v<n>/` an app route.
async fn unsure_gateway(
    name: &str,
    challenge: bool,
    extra: &str,
) -> (Gw, std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("pg_gw_unsure_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let guard = dir.join("guard.toml");
    std::fs::write(
        &guard,
        "[guard]\nmode = \"rules\"\nallow_below = 0.0\nwarn_below = 0.0\ndelay_below = 0.0\nchallenge_below = 1.0\ndelay_secs = 0.3\n",
    )
    .unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let up = start_upstream().await;
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"prevent\"\nguard_config = {:?}\ndelay_max_secs = 3.0\n{extra}\n\
         [challenge]\nenabled = {challenge}\ndifficulty = 8\n\
         [clients]\n\
         [[clients.routes]]\npath = \"/webhooks/\"\nmethods = [\"POST\"]\nkind = \"server\"\n\
         [[clients.routes]]\npath_regex = \"^/app/v[0-9]+/\"\nkind = \"app\"\n\
         [log]\ndecisions = {:?}\n",
        guard.display().to_string(),
        log.display().to_string(),
    );
    (start_gateway_toml(&toml).await, log, dir)
}

/// Live finding A-3: with the challenge off, an unsure engine used to block a supplier's
/// webhook and a mobile app. On their routes it is now forwarded and logged.
#[tokio::test]
async fn an_unsure_engine_forwards_server_and_app_routes_even_with_the_challenge_off() {
    let rule =
        "[[rules]]\nname = \"hook check\"\npath = \"/webhooks/ops\"\naction = \"challenge\"\n";
    let (gw, log, dir) = unsure_gateway("server", false, rule).await;
    let json = [("content-type", "application/json")];
    let r = send(gw.addr, "POST", "/webhooks/pay", &json, r#"{"amount":1}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body.starts_with("upstream POST /webhooks/pay"),
        "{}",
        r.body
    );
    let r = send(gw.addr, "GET", "/app/v2/feed", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // an operator's challenge on a server route is unchanged: a block with the challenge off
    let r = send(gw.addr, "POST", "/webhooks/ops", &json, "{}").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let lines = log_lines(&log, 3).await;
    let hook = line_of(&lines, "/webhooks/pay");
    let pg = &hook["pattern_guard"];
    assert_eq!(pg["action"], "allow", "{hook}");
    assert_eq!(pg["layer"], "behaviour", "{hook}");
    assert_eq!(pg["enforced"], true, "{hook}");
    assert_eq!(hook["http"]["status"], 200, "{hook}");
    let reasons = pg["reasons"].to_string();
    assert!(
        reasons.contains("ml:") && reasons.contains("unsure:not-challenged (server route)"),
        "{reasons}"
    );
    let app = line_of(&lines, "/app/v2/feed")["pattern_guard"]["reasons"].to_string();
    assert!(app.contains("unsure:not-challenged (app route)"), "{app}");
    let ops = &line_of(&lines, "/webhooks/ops")["pattern_guard"];
    assert_eq!(ops["action"], "block", "{ops}");
    assert_eq!(ops["layer"], "rule", "{ops}");

    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_requests_total{action=\"warn\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_requests_total{action=\"block\"} 1"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// On a browser route an unsure engine is challenged when the challenge is on, and
/// delayed (by its own delay, not `delay_max_secs`) when it is off: never blocked.
#[tokio::test]
async fn an_unsure_engine_delays_a_browser_route_with_the_challenge_off_and_challenges_it_on() {
    let html = [("accept", "text/html")];
    let (gw, log, dir) = unsure_gateway("browser_off", false, "").await;
    let started = std::time::Instant::now();
    let r = send(gw.addr, "GET", "/shop", &html, "").await;
    let took = started.elapsed();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.starts_with("upstream GET /shop"), "{}", r.body);
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_millis(2500),
        "the engine's 0.3 s: {took:?}"
    );
    // no encoding moves a request onto the server route, nor another method
    let r = send(gw.addr, "POST", "/%77ebhooks/pay", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let r = send(gw.addr, "GET", "/webhooks/pay", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let lines = log_lines(&log, 3).await;
    for url in ["/shop", "/%77ebhooks/pay", "/webhooks/pay"] {
        let pg = &line_of(&lines, url)["pattern_guard"];
        assert_eq!(pg["action"], "delay", "{url}: {pg}");
        assert_eq!(pg["layer"], "behaviour", "{url}: {pg}");
        let reasons = pg["reasons"].to_string();
        assert!(
            reasons.contains("unsure:delayed (challenge disabled)"),
            "{reasons}"
        );
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_requests_total{action=\"delay\"} 3"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_requests_total{action=\"block\"} 0"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // the same requests with the challenge on: the browser route is challenged as before,
    // the server route still isn't
    let (gw, log, dir) = unsure_gateway("browser_on", true, "").await;
    let r = send(gw.addr, "GET", "/shop", &html, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body.contains("var N=\""),
        "the proof-of-work page: {}",
        r.body
    );
    let r = send(gw.addr, "GET", "/shop?api=1", &[], "").await;
    assert!(r.body.contains("challenge_required"), "{}", r.body);
    let r = send(gw.addr, "POST", "/webhooks/pay", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let lines = log_lines(&log, 3).await;
    let pg = &line_of(&lines, "/shop")["pattern_guard"];
    assert_eq!(pg["action"], "challenge", "{pg}");
    assert!(!pg["reasons"].to_string().contains("unsure:"), "{pg}");
    let pg = &line_of(&lines, "/webhooks/pay")["pattern_guard"];
    assert_eq!(pg["action"], "allow", "{pg}");
    assert!(
        (pg["reasons"].to_string()).contains("unsure:not-challenged (server route)"),
        "{pg}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Live finding A-1, with the built-in model: a supplier's webhook is a write from a
/// client that never reads first. On a route declared `server` the engine doesn't count
/// that; on any other route the same first request is delayed for it.
#[tokio::test]
async fn a_first_write_on_a_server_route_is_not_held_against_the_caller() {
    // one fresh gateway per request: each is its caller's first contact
    async fn first_post(name: &str, path: &str) -> serde_json::Value {
        let dir = std::env::temp_dir().join(format!("pg_gw_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let _ = std::fs::remove_file(&log);
        let up = start_upstream().await;
        let toml = format!(
            "upstream = \"http://{up}\"\nmode = \"prevent\"\ndelay_max_secs = 0.2\n\
             [challenge]\nenabled = false\n\
             [clients]\n\
             [[clients.routes]]\npath = \"/webhooks/\"\nmethods = [\"POST\"]\nkind = \"server\"\n\
             [log]\ndecisions = {:?}\ninclude_allowed = true\n",
            log.display().to_string(),
        );
        let gw = start_gateway_toml(&toml).await;
        let h = [
            ("content-type", "application/json"),
            ("user-agent", "okhttp/4.9.1"),
        ];
        let r = send(gw.addr, "POST", path, &h, "{}").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let lines = log_lines(&log, 1).await;
        let line = line_of(&lines, path)["pattern_guard"].clone();
        let _ = std::fs::remove_dir_all(&dir);
        line
    }
    let hook = first_post("server_route", "/webhooks/supplier/events").await;
    assert_eq!(hook["action"], "allow", "{hook}");
    assert!(
        !hook["reasons"].to_string().contains("cold_write"),
        "{hook}"
    );
    assert!(hook["risk"].as_f64().unwrap() < 0.3, "{hook}");
    // the same request on a route nobody declared
    let other = first_post("undeclared_route", "/orders/callback/events").await;
    assert_eq!(other["action"], "delay", "{other}");
    assert!(
        other["reasons"].to_string().contains("cold_write"),
        "{other}"
    );
}
