//! What the WAF leaves out: `exclude_params` and `[[waf.exclusions]]`.

use hyper::StatusCode;

use crate::harness::{log_lines, send, start_gateway, start_gateway_for, start_upstream};

#[tokio::test]
async fn excluded_params_are_not_inspected() {
    let gw = start_gateway("[waf]\nexclude_params = [\"html\"]").await;
    let r = send(
        gw.addr,
        "GET",
        "/save?html=%3Cscript%3Ex()%3C/script%3E",
        &[],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn waf_exclusions_let_an_editor_post_html_but_nothing_else() {
    let up = start_upstream().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_excl_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.log");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway_for(
        up,
        &format!(
            "[waf]\nexclusion_packages = [\"wordpress\"]\n[[waf.exclusions]]\nname = \"snippets\"\npaths = [\"/api/*/snippets\"]\nlocations = [\"json.code\"]\nclasses = [\"command_injection\"]\n[log]\ndecisions = {log:?}\ninclude_allowed = true\n"
        ),
    )
    .await;
    let form = |ip: &'static str| {
        [
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-forwarded-for", ip),
        ]
    };
    let json = |ip: &'static str| {
        [
            ("content-type", "application/json"),
            ("x-forwarded-for", ip),
        ]
    };
    let html = "content=%3Cp%3EHello%3C%2Fp%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let sqli = format!("{html}&post_title=1%27%20UNION%20SELECT%20user_pass%20FROM%20wp_users--");
    // one client per request, so each request has its own log line
    send(
        gw.addr,
        "POST",
        "/blog/wp-admin/post.php",
        &form("198.51.100.90"),
        html,
    )
    .await;
    send(gw.addr, "POST", "/contact", &form("198.51.100.91"), html).await;
    send(
        gw.addr,
        "POST",
        "/blog/wp-admin/post.php",
        &form("198.51.100.92"),
        &sqli,
    )
    .await;
    send(
        gw.addr,
        "POST",
        "/wp-admin/post.php/../../contact",
        &form("198.51.100.93"),
        html,
    )
    .await;
    send(
        gw.addr,
        "POST",
        "/api/v1/snippets",
        &json("198.51.100.94"),
        r#"{"code":"ls -la | grep conf; id; whoami"}"#,
    )
    .await;
    send(
        gw.addr,
        "POST",
        "/api/v1/snippets",
        &json("198.51.100.95"),
        r#"{"code":"1' UNION SELECT password FROM users--"}"#,
    )
    .await;
    let lines = log_lines(&log, 6).await;
    let of = |ip: &str| {
        let l = lines
            .iter()
            .find(|l| l["src_ip"] == ip)
            .unwrap_or_else(|| panic!("no line for {ip}"));
        let pg = &l["pattern_guard"];
        let waf: Vec<String> = (pg["waf"].as_array().unwrap().iter())
            .map(|f| {
                format!(
                    "{} at {}",
                    f["class"].as_str().unwrap(),
                    f["location"].as_str().unwrap()
                )
            })
            .collect();
        (
            pg["layer"].as_str().unwrap().to_string(),
            waf,
            pg["reasons"].to_string(),
        )
    };
    // the editor's HTML: no WAF finding on the editor's path (WordPress in a subdirectory)
    let (layer, waf, reasons) = of("198.51.100.90");
    assert!(waf.is_empty() && layer != "waf", "{layer} {waf:?}");
    assert!(
        reasons.contains("waf exclusion: WordPress: post editor"),
        "{reasons}"
    );
    // the same payload elsewhere: blocked by the WAF
    assert_eq!(of("198.51.100.91").0, "waf");
    // another field of the editor's request is still inspected
    let (layer, waf, _) = of("198.51.100.92");
    assert_eq!(layer, "waf");
    assert_eq!(waf, ["sql_injection at body:post_title"]);
    // a traversal doesn't borrow the editor's exclusion
    assert_eq!(of("198.51.100.93").0, "waf");
    // an own rule: shell in a snippet's code passes the WAF (only command injection is
    // excluded: `/etc/passwd` would still be path traversal), SQL injection doesn't
    let (layer, waf, reasons) = of("198.51.100.94");
    assert!(waf.is_empty() && layer != "waf", "{layer} {waf:?}");
    assert!(reasons.contains("waf exclusion: snippets"));
    assert_eq!(of("198.51.100.95").0, "waf");
    let _ = std::fs::remove_dir_all(&dir);
}
