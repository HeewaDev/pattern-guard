//! The gatekeeping layers: operations and logins, the access lists, custom rules,
//! rate limits, protocol enforcement, country policy, and encoded paths that try to
//! walk around them.

use hyper::StatusCode;
use pattern_guard_gateway::config::GatewayConfig;

use crate::harness::{send, start_gateway};

#[tokio::test]
async fn business_operations_and_logins_are_protected() {
    let gw = start_gateway(
        r#"
[[operations]]
name = "checkout"
path = "/checkout"
methods = ["POST"]
account = "header:authorization"
limit = { requests = 2, per_secs = 3600 }

[[operations]]
name = "payment callback"
path = "/payment/callback"
allowed_ips = ["203.0.113.0/24"]
unique = "json:transaction_id"

[[logins]]
name = "login"
path = "/signin"
account = "json:email"
max_failures = 3
action = "block"
"#,
    )
    .await;
    // per-account budget, whatever IP the account uses
    for ip in ["198.51.100.1", "198.51.100.2"] {
        let h = [("authorization", "Bearer alice"), ("x-forwarded-for", ip)];
        let r = send(gw.addr, "POST", "/checkout", &h, "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }
    let h = [
        ("authorization", "Bearer alice"),
        ("x-forwarded-for", "198.51.100.3"),
    ];
    let r = send(gw.addr, "POST", "/checkout", &h, "").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(r.headers.contains_key("retry-after"));
    // (from a fresh IP: the one just refused now looks risky to the behavioural ML)
    let h = [
        ("authorization", "Bearer bob"),
        ("x-forwarded-for", "198.51.100.4"),
    ];
    let r = send(gw.addr, "POST", "/checkout", &h, "").await;
    assert_eq!(r.status, StatusCode::OK, "other accounts unaffected");

    // payment callback: accepted once from the provider, replay refused, others refused
    let cb = r#"{"transaction_id": "TX-77", "status": "paid"}"#;
    let provider = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "203.0.113.5"),
    ];
    let r = send(gw.addr, "POST", "/payment/callback", &provider, cb).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = send(gw.addr, "POST", "/payment/callback", &provider, cb).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "replay: {}", r.body);
    assert!(r.body.contains("replay"));
    let stranger = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "192.0.2.99"),
    ];
    let r = send(
        gw.addr,
        "POST",
        "/payment/callback",
        &stranger,
        r#"{"transaction_id": "TX-78"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);

    // distributed brute force on one account: locked from any IP
    let login = r#"{"email": "alice@example.com", "password": "guess"}"#;
    for k in 1..=3 {
        let ip = format!("198.51.100.{}", 10 + k);
        let h = [
            ("content-type", "application/json"),
            ("x-forwarded-for", ip.as_str()),
        ];
        let r = send(gw.addr, "POST", "/signin", &h, login).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "upstream answers");
    }
    let h = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "198.51.100.99"),
    ];
    let r = send(gw.addr, "POST", "/signin", &h, login).await;
    assert_eq!(
        r.status,
        StatusCode::TOO_MANY_REQUESTS,
        "account locked: {}",
        r.body
    );
}

#[tokio::test]
async fn deny_list_uses_client_ip_from_trusted_proxy() {
    let gw = start_gateway("[access]\ndeny = [\"192.0.2.0/28\"]").await;
    let r = send(gw.addr, "GET", "/", &[("x-forwarded-for", "192.0.2.5")], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "198.51.100.5")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn custom_rules_gatekeep() {
    let gw = start_gateway(
        r#"
[[rules]]
name = "admin only from office"
path = "/admin"
not_ips = ["10.0.0.0/8"]
action = "block"
[[rules]]
name = "trusted scanner"
headers = [{ name = "x-scanner-token", regex = "^s3cret$" }]
action = "allow"
[[rules]]
name = "no sqlmap"
user_agent_regex = "(?i)sqlmap"
action = "block"
"#,
    )
    .await;
    let outsider = ("x-forwarded-for", "203.0.113.5");
    let office = ("x-forwarded-for", "10.1.1.1");
    assert_eq!(
        send(gw.addr, "GET", "/admin/users", &[outsider], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(gw.addr, "GET", "/admin/users", &[office], "")
            .await
            .status,
        StatusCode::OK
    );
    // an allow rule bypasses every other layer, even an obvious payload
    let r = send(
        gw.addr,
        "GET",
        "/search?q=%27%20OR%20%271%27%3D%271",
        &[outsider, ("x-scanner-token", "s3cret")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[outsider, ("user-agent", "sqlmap/1.8")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"rule\"} 2"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn rate_limits_answer_429_with_retry_after() {
    let gw = start_gateway(
        r#"
[[rate_limits]]
name = "login"
path = "/login"
methods = ["POST"]
requests = 3
per_secs = 60
"#,
    )
    .await;
    let ip = ("x-forwarded-for", "203.0.113.40");
    for _ in 0..3 {
        let r = send(gw.addr, "POST", "/login", &[ip], "user=a&pass=b").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let r = send(gw.addr, "POST", "/login", &[ip], "user=a&pass=b").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers.get("retry-after").unwrap(), "20");
    assert!(r.body.contains("rate_limited"));
    // other IPs and other routes are unaffected
    let other = ("x-forwarded-for", "203.0.113.41");
    assert_eq!(
        send(gw.addr, "POST", "/login", &[other], "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[ip], "").await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn protocol_enforcement_uses_the_right_status_codes() {
    let gw = start_gateway(
        "[protocol]\nmax_url_bytes = 200\nrestricted_extensions = [\".bak\", \".sql\"]\n",
    )
    .await;
    assert_eq!(
        send(gw.addr, "TRACE", "/", &[], "").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let long = format!("/search?q={}", "a".repeat(300));
    assert_eq!(
        send(gw.addr, "GET", &long, &[], "").await.status,
        StatusCode::URI_TOO_LONG
    );
    assert_eq!(
        send(gw.addr, "GET", "/backup/site.bak", &[], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = send(gw.addr, "GET", "/download?file=a.php%00.png", &[], "").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("NUL byte"), "{}", r.body);
    assert_eq!(
        send(gw.addr, "GET", "/fine", &[], "").await.status,
        StatusCode::OK
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"protocol\"} 4"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn country_policy_and_country_rules() {
    let dir = std::env::temp_dir().join(format!("pg_gw_geo_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let csv = dir.join("countries.csv");
    std::fs::write(
        &csv,
        "1.0.0.0,1.0.0.255,AU\n5.0.0.0,5.255.255.255,DE\n203.0.113.0,203.0.113.255,XX\n",
    )
    .unwrap();
    let gw = start_gateway(&format!(
        "[geo]\ndatabase = \"{}\"\ndeny_countries = [\"XX\"]\nchallenge_countries = [\"DE\"]\n[[rules]]\nname = \"no admin from AU\"\npath = \"/admin\"\ncountries = [\"au\"]\naction = \"block\"\n",
        csv.display()
    ))
    .await;
    let xff = |ip: &'static str| ("x-forwarded-for", ip);
    assert_eq!(
        send(gw.addr, "GET", "/", &[xff("203.0.113.9")], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let de = send(gw.addr, "GET", "/", &[xff("5.1.1.1")], "").await;
    assert!(de.body.contains("challenge_required"), "{}", de.body);
    assert_eq!(
        send(gw.addr, "GET", "/admin", &[xff("1.0.0.5")], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[xff("1.0.0.5")], "")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.addr, "GET", "/", &[xff("198.51.100.1")], "")
            .await
            .status,
        StatusCode::OK,
        "unknown country passes"
    );

    let cfg = GatewayConfig::from_toml_str(
        "upstream = \"http://127.0.0.1:1\"\n[geo]\ndeny_countries = [\"XX\"]\n",
    )
    .unwrap();
    let err = pattern_guard_gateway::build_state(cfg)
        .err()
        .expect("needs a database");
    assert!(err.contains("[geo] database"), "{err}");
}

/// Paths the application decodes (`%61dmin`, `%2E`, `..;`, `//`, upper case) can't walk
/// around protections, and can't move a request into an exemption (security review F1).
#[tokio::test]
async fn encoded_paths_cannot_walk_around_policies() {
    let gw = start_gateway(
        r#"
[waf]
exclude_paths = ["/health"]
[protocol]
restricted_extensions = [".sql"]
[traps]
paths = ["/wp-admin"]
ban_secs = 1
[[rules]]
name = "no admin"
path = "/admin"
action = "block"
[[rules]]
name = "public static files"
path = "/static/"
action = "allow"
"#,
    )
    .await;
    let xss = "x=%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    for (n, path) in [
        "/%61dmin/secret",
        "/ADMIN/secret",
        "//admin/secret",
        "/x/../admin/secret",
        "/admin;x=1/secret",
    ]
    .iter()
    .enumerate()
    {
        let ip = format!("203.0.113.{}", 30 + n);
        let r = send(gw.addr, "GET", path, &[("x-forwarded-for", &ip)], "").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    for path in ["/dump%2Esql", "/dump.SQL", "/dump.sql;v=1"] {
        let r = send(
            gw.addr,
            "GET",
            path,
            &[("x-forwarded-for", "203.0.113.40")],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    // an exemption needs the raw and the canonical path: the WAF still sees these
    for path in ["/health/..;/app", "/health/%2e%2e/app", "/static/../app"] {
        let target = format!("{path}?{xss}");
        let r = send(
            gw.addr,
            "GET",
            &target,
            &[("x-forwarded-for", "203.0.113.41")],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    // real exemptions still work
    let r = send(
        gw.addr,
        "GET",
        &format!("/health/live?{xss}"),
        &[("x-forwarded-for", "203.0.113.42")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // a trap hit through an encoded path still bans
    let r = send(
        gw.addr,
        "GET",
        "/%77p-admin/",
        &[("x-forwarded-for", "203.0.113.43")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(
        r.body.contains("request_id") || r.body.contains("blocked"),
        "{}",
        r.body
    );
}
