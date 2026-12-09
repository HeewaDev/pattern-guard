//! The admin listener: its endpoints, the admin token, browser checks and the console.

use hyper::StatusCode;

use crate::harness::{send, start_gateway, start_gateway_for, start_upstream};

#[tokio::test]
async fn body_limit_and_admin_endpoints() {
    let gw = start_gateway("").await;
    let big = "a".repeat(200_000);
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &[("content-type", "text/plain")],
        &big,
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    send(gw.addr, "GET", "/api/items/42", &[], "").await;
    send(gw.addr, "GET", "/api/items/43", &[], "").await;
    let inv = send(gw.admin, "GET", "/inventory", &[], "").await;
    assert!(inv.body.contains("GET /api/items/{n}"), "{}", inv.body);
    let h = send(gw.admin, "GET", "/healthz", &[], "").await;
    assert_eq!(h.body, "ok");
}

#[tokio::test]
async fn admin_token_browser_checks_events_and_ui() {
    const TOKEN: &str = "admin-token-0123456789abcdef";
    let up = start_upstream().await;
    let gw = start_gateway_for(up, &format!("[admin]\ntoken = \"{TOKEN}\"\n")).await;
    let bearer = format!("Bearer {TOKEN}");
    let auth = [("authorization", bearer.as_str())];
    // a block, for /events
    let attack = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    let r = send(
        gw.addr,
        "GET",
        attack,
        &[("x-forwarded-for", "198.51.100.80")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    send(
        gw.addr,
        "GET",
        "/products",
        &[("x-forwarded-for", "198.51.100.81")],
        "",
    )
    .await;

    // open: health and the UI's files (no data in them)
    assert_eq!(
        send(gw.admin, "GET", "/healthz", &[], "").await.status,
        StatusCode::OK
    );
    let ui = send(gw.admin, "GET", "/ui/", &[], "").await;
    assert_eq!(ui.status, StatusCode::OK);
    assert!(ui.body.contains("/ui/app.js") && ui.body.contains("/ui/app.css"));
    let csp = ui.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert_eq!(ui.headers["cache-control"], "no-store");
    let js = send(gw.admin, "GET", "/ui/app.js", &[], "").await;
    assert!(
        js.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(js.body.len() > 10_000, "the built UI");
    let css = send(gw.admin, "GET", "/ui/app.css", &[], "").await;
    assert_eq!(css.status, StatusCode::OK);
    let s: serde_json::Value = serde_json::from_str(
        &send(gw.admin, "GET", "/analytics?range=1h", &auth, "")
            .await
            .body,
    )
    .unwrap();
    assert_eq!(s["totals"]["requests"], 2, "the block and the allow: {s}");
    assert_eq!(s["totals"]["actions"]["block"], 1);
    assert_eq!(s["layers"]["waf"], 1);
    assert_eq!(s["top"]["ip"].as_array().unwrap().len(), 2);
    let bad = send(gw.admin, "GET", "/analytics?range=1y", &auth, "").await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let root = send(gw.admin, "GET", "/", &[], "").await;
    assert_eq!(
        (root.status, root.headers["location"].to_str().unwrap()),
        (StatusCode::SEE_OTHER, "/ui/")
    );

    // everything else needs the token
    for path in [
        "/analytics",
        "/bans",
        "/metrics",
        "/summary",
        "/events",
        "/inventory",
        "/inventory/openapi.json",
    ] {
        let r = send(gw.admin, "GET", path, &[], "").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(r.headers.contains_key("www-authenticate"));
        let wrong = send(
            gw.admin,
            "GET",
            path,
            &[("authorization", "Bearer admin-token-wrong-000000000")],
            "",
        )
        .await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            send(gw.admin, "GET", path, &auth, "").await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let unban = send(gw.admin, "POST", "/bans/unban?ip=192.0.2.1", &[], "").await;
    assert_eq!(unban.status, StatusCode::UNAUTHORIZED);

    // /events: the block, newest first, as its decision-log line; the allow isn't there
    let ev: serde_json::Value = serde_json::from_str(
        &send(gw.admin, "GET", "/events?limit=10", &auth, "")
            .await
            .body,
    )
    .unwrap();
    let events = ev["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{ev}");
    assert_eq!(events[0]["pattern_guard"]["action"], "block");
    assert_eq!(events[0]["pattern_guard"]["layer"], "waf");
    assert_eq!(events[0]["src_ip"], "198.51.100.80");
    let s: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/summary", &auth, "").await.body).unwrap();
    assert_eq!(
        (s["mode"].as_str(), s["admin_token"].as_bool()),
        (Some("prevent"), Some(true))
    );
    assert!(s["features"]["waf"].as_bool().unwrap());

    // a browser on another site can't use the token-less parts or lift a ban (CSRF), and a
    // name rebound to this address isn't accepted (DNS rebinding)
    let host = gw.admin.to_string();
    let cross = [
        ("sec-fetch-site", "cross-site"),
        ("origin", "https://evil.example"),
    ];
    let r = send(
        gw.admin,
        "POST",
        "/bans/unban?ip=192.0.2.1",
        &[&auth[..], &cross[..]].concat(),
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let rebound = [("host", "evil.example"), ("sec-fetch-site", "same-origin")];
    assert_eq!(
        send(gw.admin, "GET", "/ui/", &rebound, "").await.status,
        StatusCode::FORBIDDEN
    );
    let own_origin = format!("http://{host}");
    let same = [
        ("sec-fetch-site", "same-origin"),
        ("origin", own_origin.as_str()),
    ];
    let r = send(
        gw.admin,
        "POST",
        "/bans/unban?ip=192.0.2.1",
        &[&auth[..], &same[..]].concat(),
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "the UI itself: {}", r.body);

    // metrics_public: Prometheus without the token
    let gw2 = start_gateway_for(
        up,
        &format!("[admin]\ntoken = \"{TOKEN}\"\nmetrics_public = true\n"),
    )
    .await;
    assert_eq!(
        send(gw2.admin, "GET", "/metrics", &[], "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw2.admin, "GET", "/bans", &[], "").await.status,
        StatusCode::UNAUTHORIZED
    );
}
