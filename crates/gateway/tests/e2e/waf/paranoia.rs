//! Paranoia levels: `paranoia` blocks, `detection_paranoia` only notes.

use hyper::StatusCode;
use pattern_guard_gateway::config::GatewayConfig;

use crate::harness::{log_lines, send, start_gateway, test_dir};

#[tokio::test]
async fn waf_paranoia_2_blocks_the_strict_patterns() {
    let path = "/p?x=%24a%281%29"; // `$a(1)`: a PHP variable function call
    let default = start_gateway("mode = \"prevent\"").await;
    let r = send(
        default.addr,
        "GET",
        path,
        &[("x-forwarded-for", "198.51.100.50")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "logged only at paranoia 1");
    let strict = start_gateway("mode = \"prevent\"\n[waf]\nparanoia = 2").await;
    let r = send(
        strict.addr,
        "GET",
        path,
        &[("x-forwarded-for", "198.51.100.50")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn waf_detection_paranoia_notes_what_a_higher_level_would_block() {
    let dir = test_dir("detection_paranoia");
    let log = dir.join("decisions.log");
    let gw = start_gateway(&format!(
        "mode = \"prevent\"\n[waf]\nparanoia = 1\ndetection_paranoia = 2\n[log]\ndecisions = {log:?}\ninclude_allowed = true\n"
    ))
    .await;
    // `$a(1)`: only paranoia 2 blocks it; a clean request: neither
    let r = send(
        gw.addr,
        "GET",
        "/p?x=%24a%281%29",
        &[("x-forwarded-for", "198.51.100.140")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "blocking stays at paranoia 1");
    send(
        gw.addr,
        "GET",
        "/p?x=hello",
        &[("x-forwarded-for", "198.51.100.141")],
        "",
    )
    .await;
    let lines = log_lines(&log, 2).await;
    let reasons = |ip: &str| {
        lines.iter().find(|l| l["src_ip"] == ip).unwrap()["pattern_guard"]["reasons"].to_string()
    };
    let r = reasons("198.51.100.140");
    assert!(
        r.contains("waf at paranoia 2 would block") && r.contains("query:x"),
        "{r}"
    );
    assert!(!reasons("198.51.100.141").contains("would block"));
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_waf_detection_only_total 1"),
        "{m}"
    );
    // below paranoia: refused
    assert!(
        GatewayConfig::from_toml_str(
            "upstream = \"http://x\"\n[waf]\nparanoia = 2\ndetection_paranoia = 1\n"
        )
        .is_err()
    );
}
