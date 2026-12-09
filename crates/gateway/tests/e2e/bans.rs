//! `[bans]` and `[traps]`: repeat offenders and trap visitors banned, the ban detect
//! mode would make, and trap hits a browser makes for a page.

use hyper::StatusCode;

use crate::harness::{Resp, log_lines, send, start_gateway};

#[tokio::test]
async fn repeat_offenders_and_trap_visitors_get_banned() {
    let gw = start_gateway(
        "[bans]\nthreshold = 3\nwindow_secs = 60\nban_secs = 300\n[traps]\npaths = [\"/wp-login.php\"]\n[waf]\ninspect_body_bytes = 65536\n",
    )
    .await;
    // three WAF blocks → banned; then even a clean request is refused
    let attacker = ("x-forwarded-for", "203.0.113.50");
    for _ in 0..3 {
        let r = send(
            gw.addr,
            "GET",
            "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[attacker],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[attacker], "").await.status,
        StatusCode::FORBIDDEN
    );
    // bodies too large to inspect (past 64 KiB here: `max_body_bytes` is under the 128 KiB
    // default) are refused each time, but that is no sign of an attack: those blocks don't ban
    let poster = ("x-forwarded-for", "203.0.113.52");
    let json = ("content-type", "application/json");
    let big = format!(r#"{{"body":"{}"}}"#, "word ".repeat(14_000));
    for _ in 0..4 {
        let r = send(gw.addr, "POST", "/api/posts", &[poster, json], &big).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    let list = send(gw.admin, "GET", "/bans", &[], "").await;
    assert!(!list.body.contains("203.0.113.52"), "{}", list.body);
    // one visit to a trap → banned at once
    let prober = ("x-forwarded-for", "203.0.113.51");
    assert_eq!(
        send(gw.addr, "GET", "/wp-login.php", &[prober], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::FORBIDDEN
    );
    // admin: list and unban
    let list = send(gw.admin, "GET", "/bans", &[], "").await;
    assert!(
        list.body.contains("203.0.113.50") && list.body.contains("honeypot trap /wp-login.php"),
        "{}",
        list.body
    );
    let r = send(gw.admin, "POST", "/bans/unban?ip=203.0.113.51", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.admin, "GET", "/bans/unban?ip=1.2.3.4", &[], "")
            .await
            .status,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

/// Live finding A-5: in detect mode a scanner's blocks were logged one by one and the ban
/// they add up to was neither made nor noted.
#[tokio::test]
async fn detect_mode_notes_the_ban_it_would_make_and_bans_no_one() {
    let dir = std::env::temp_dir().join(format!("pg_gw_wouldban_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[bans]\nthreshold = 3\nwindow_secs = 60\nban_secs = 300\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    let scanner = ("x-forwarded-for", "203.0.113.60");
    for _ in 0..5 {
        let r = send(
            gw.addr,
            "GET",
            "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[scanner],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    }
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[scanner], "").await.status,
        StatusCode::OK
    );
    let list = send(gw.admin, "GET", "/bans", &[], "").await;
    assert!(!list.body.contains("203.0.113.60"), "{}", list.body);
    // (the clean request is allowed, so it is not logged)
    let lines = log_lines(&log, 5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    let noted: Vec<bool> = lines
        .iter()
        .map(|v| {
            v["pattern_guard"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "would ban for 300s")
        })
        .collect();
    // the third block; the two after it fall inside the ban it would have made
    assert_eq!(noted, [false, false, true, false, false], "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|v| v["pattern_guard"]["enforced"] == false)
    );
}

#[tokio::test]
async fn a_trap_a_browser_fetches_for_a_page_is_logged_not_banned() {
    let dir = std::env::temp_dir().join(format!("pg_gw_trap_page_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "[traps]\npaths = [\"/wp-login.php\"]\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    // `<img src=/wp-login.php>` in a comment: every viewer's browser fetches it; the
    // path posted in a chat, fetched by its previewer
    let image = [
        ("x-forwarded-for", "203.0.113.55"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-dest", "image"),
    ];
    let preview = [
        ("x-forwarded-for", "203.0.113.56"),
        (
            "user-agent",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        ),
    ];
    // forwarded, or challenged by the behavioural engine (a new client on a probe path),
    // never blocked
    let not_blocked =
        |r: &Resp| r.status == StatusCode::OK || r.body.contains("challenge_required");
    for h in [&image[..], &preview[..]] {
        let r = send(gw.addr, "GET", "/wp-login.php", h, "").await;
        assert!(not_blocked(&r), "{h:?}: {}", r.body);
        let ip = h[0];
        let r = send(gw.addr, "GET", "/shop", &[ip], "").await;
        assert!(not_blocked(&r), "not banned: {h:?}: {}", r.body);
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.5"), "{bans}");
    let lines = log_lines(&log, 2).await;
    let reasons: Vec<&str> = (lines.iter())
        .flat_map(|v| v["pattern_guard"]["reasons"].as_array().unwrap().iter())
        .filter_map(|r| r.as_str())
        .collect();
    for want in [
        "trap-log:/wp-login.php (sec-fetch-site=same-origin)",
        "trap-log:/wp-login.php (previewer)",
    ] {
        assert!(reasons.contains(&want), "{want}: {reasons:?}");
    }
    // a scanner probing the path is banned at once, as before
    let probe = [
        ("x-forwarded-for", "192.0.2.57"),
        ("user-agent", "curl/8.5.0"),
    ];
    let r = send(gw.addr, "GET", "/wp-login.php", &probe, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(bans.contains("192.0.2.57"), "{bans}");
    let _ = std::fs::remove_dir_all(&dir);
}
