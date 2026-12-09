//! `[sessions]`: a session through recon, probe and mutation; detect mode and log.

use hyper::StatusCode;

use crate::harness::{send, start_gateway};

#[tokio::test]
async fn a_session_through_recon_probe_and_mutation_is_banned_and_its_account_blocked() {
    let gw = start_gateway("[sessions]\nenabled = true\naction = \"block\"\n").await;
    let get = |ip: &'static str, path: &'static str, auth: Option<&'static str>| async move {
        let mut h = vec![("x-forwarded-for", ip)];
        if let Some(a) = auth {
            h.push(("authorization", a));
        }
        send(gw.addr, "GET", path, &h, "").await.status
    };
    const XSS: &str = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E";
    const SQLI: &str = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    // one address: robots.txt, an XSS payload, then SQL injection (a second class)
    let ip = "203.0.113.90";
    assert_eq!(get(ip, "/robots.txt", None).await, StatusCode::OK);
    assert_eq!(get(ip, XSS, None).await, StatusCode::FORBIDDEN);
    assert_eq!(get(ip, SQLI, None).await, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains(ip) && bans.contains("session:recon>probe>mutation"),
        "{bans}"
    );
    // an agent that rotates its address but keeps its token is one session: its token
    // is blocked from every address, the addresses that never decided are not banned
    let token = Some("Bearer eyJhbGciOiJIUzI1NiJ9.agent-token.sig");
    assert_eq!(
        get("198.51.100.91", "/openapi.json", token).await,
        StatusCode::OK
    );
    assert_eq!(
        get("198.51.100.92", XSS, token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("198.51.100.93", SQLI, token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("198.51.100.94", "/", token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get("198.51.100.94", "/", None).await, StatusCode::OK);
    let other = Some("Bearer eyJhbGciOiJIUzI1NiJ9.a-customer.sig");
    assert_eq!(get("198.51.100.95", "/", other).await, StatusCode::OK);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_sessions_decided_total 2")
            && m.contains("pattern_guard_session_account_blocks_total 1")
            && m.contains("pattern_guard_blocked_total{layer=\"session\"} 1"),
        "{m}"
    );
    // A person whose search was blocked by mistake, who then edits it and browses on,
    // is never decided: a false positive is a probe, an edit is no mutation.
    let person = "203.0.113.95";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(person.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let h = [("x-forwarded-for", person), ("cookie", cookie.as_str())];
    let r = send(
        gw.addr,
        "GET",
        "/search?q=how+to+call+/usr/bin/id+from+a+script",
        &h,
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "the false positive");
    for path in [
        "/search?q=how+to+call+the+id+command+from+a+script",
        "/",
        "/products",
        "/cart",
    ] {
        assert_eq!(
            send(gw.addr, "GET", path, &h, "").await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains(person), "{bans}");
}

#[tokio::test]
async fn sessions_in_detect_mode_or_with_log_only_log() {
    for extra in [
        "mode = \"detect\"\n[sessions]\nenabled = true\naction = \"block\"\n",
        "[sessions]\nenabled = true\n",
    ] {
        let gw = start_gateway(extra).await;
        let ip = "203.0.113.96";
        for path in [
            "/robots.txt",
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        ] {
            send(gw.addr, "GET", path, &[("x-forwarded-for", ip)], "").await;
        }
        let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
        assert!(!bans.contains("session:"), "{extra}: {bans}");
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        assert!(
            m.contains("pattern_guard_sessions_decided_total 1"),
            "{extra}: {m}"
        );
    }
}
