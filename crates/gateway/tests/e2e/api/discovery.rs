//! Shadow APIs, changes and the draft spec; scanners and junk routes that must not
//! fill the inventory.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use pattern_guard_gateway::config::GatewayConfig;
use tokio::net::TcpListener;

use super::upstream::{inventory_route, start_api_gateway, start_api_upstream};
use crate::harness::{log_lines_where, send, test_dir};

#[tokio::test]
async fn api_discovery_reports_shadow_apis_and_changes_and_exports_a_draft() {
    let dir = test_dir("discovery");
    let spec = dir.join("openapi.yaml");
    std::fs::write(
        &spec,
        "openapi: 3.0.3\ninfo: {title: shop, version: '1'}\npaths:\n  /api/orders/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, required: true, schema: {type: integer}}\n        - {name: page, in: query, schema: {type: integer}}\n  /api/legacy:\n    get: {}\n",
    )
    .unwrap();
    let extra = format!("[api]\nspec = {:?}\n", spec.display().to_string());
    let (gw, log) = start_api_gateway(&dir, &extra).await;
    let client = ("x-forwarded-for", "198.51.100.20");
    let second = ("x-forwarded-for", "198.51.100.21");
    let third = ("x-forwarded-for", "198.51.100.22");
    let json = ("content-type", "application/json");
    let bearer = ("authorization", "Bearer abc");
    // undocumented routes are shadow APIs once three clients used them; a documented one is
    // confirmed by its first use
    let mut reqs = vec![("GET", "/api/orders/5?page=2", vec![client], "")];
    for c in [client, second, third] {
        reqs.push(("GET", "/api/internal/export", vec![c], ""));
    }
    reqs.push(("GET", "/missing", vec![client], ""));
    reqs.push(("GET", "/api/orders/6?page=1&debug=1", vec![client], ""));
    for c in [client, second, third] {
        reqs.push((
            "POST",
            "/api/v2/carts",
            vec![c, json, bearer],
            r#"{"sku": "A-1", "qty": 2}"#,
        ));
    }
    for (method, path, headers, body) in reqs {
        let r = send(gw.addr, method, path, &headers, body).await;
        assert_ne!(r.status, StatusCode::FORBIDDEN, "alerts never block");
    }

    // shadow APIs and the change, each once, as their own event lines
    let is_api = |v: &serde_json::Value| v["event_type"] == "api";
    let lines = log_lines_where(&log, 3, is_api).await;
    let api: Vec<&serde_json::Value> = lines.iter().filter(|v| is_api(v)).collect();
    assert_eq!(api.len(), 3, "{api:?}");
    let kinds: Vec<(&str, &str)> = api
        .iter()
        .map(|v| {
            let a = &v["pattern_guard"]["api"];
            (a["kind"].as_str().unwrap(), a["route"].as_str().unwrap())
        })
        .collect();
    assert!(kinds.contains(&("shadow", "GET /api/internal/export")));
    assert!(kinds.contains(&("shadow", "POST /api/v2/carts")));
    let change = api
        .iter()
        .find(|v| v["pattern_guard"]["api"]["kind"] == "change")
        .unwrap();
    let a = &change["pattern_guard"]["api"];
    assert_eq!(
        (a["param"].as_str(), a["in"].as_str()),
        (Some("debug"), Some("query"))
    );
    assert_eq!(a["type"], "integer");
    assert_eq!(a["spec_path"], "/api/orders/{id}");
    assert_eq!(change["src_ip"], "198.51.100.20");
    assert!(change["pattern_guard"]["request_id"].is_string());
    assert!(change["http"].get("url").is_none(), "no values, no URL");
    assert!(!lines.iter().any(|v| v.to_string().contains("/missing")));

    // the inventory says how each route compares with the spec
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    let orders = inventory_route(&inv, "GET /api/orders/{n}");
    assert_eq!(orders["spec"]["status"], "documented");
    assert_eq!(orders["spec"]["path"], "/api/orders/{id}");
    assert_eq!(orders["params"][0]["name"], "debug");
    assert_eq!(orders["params"][1]["name"], "page");
    assert_eq!(orders["params"][1]["type"], "integer");
    let export = inventory_route(&inv, "GET /api/internal/export");
    assert_eq!(export["spec"]["status"], "shadow");
    // a 404 is no evidence: it adds no route at all
    let has = |route: &str| {
        inv["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["route"] == route)
    };
    assert!(!has("GET /missing"));
    assert_eq!(
        (inv["confirmed"].as_u64(), inv["probation"].as_u64()),
        (Some(3), Some(0))
    );
    let carts = inventory_route(&inv, "POST /api/v2/carts");
    assert_eq!(carts["auth"]["schemes"][0], "bearer");
    assert_eq!(carts["stats"]["served"], 3);
    assert_eq!(inv["spec"]["operations"], 2);
    assert_eq!(inv["spec"]["used"], 1);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_alerts_total{kind=\"shadow\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_api_alerts_total{kind=\"change\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_api_routes 3"), "{m}");

    // the draft lists the routes the application served
    let draft = send(gw.admin, "GET", "/inventory/openapi.json", &[], "").await;
    assert_eq!(draft.headers["content-type"], "application/json");
    let d: serde_json::Value = serde_json::from_str(&draft.body).unwrap();
    assert_eq!(d["openapi"], "3.0.3");
    let paths = d["paths"].as_object().unwrap();
    let listed: Vec<&str> = paths.keys().map(String::as_str).collect();
    assert_eq!(
        listed,
        ["/api/internal/export", "/api/orders/{n}", "/api/v2/carts"]
    );
    let post = &paths["/api/v2/carts"]["post"];
    let body = &post["requestBody"]["content"]["application/json"]["schema"]["properties"];
    assert_eq!(body["qty"]["type"], "integer");
    assert_eq!(post["security"][0]["bearer"], serde_json::json!([]));
    assert_eq!(
        paths["/api/orders/{n}"]["get"]["x-pattern-guard"]["documented"],
        true
    );

    // a reload reads the spec again: the shadow route is documented now
    std::fs::write(
        &spec,
        "openapi: 3.0.3\ninfo: {title: shop, version: '2'}\npaths:\n  /api/internal/export:\n    get: {}\n",
    )
    .unwrap();
    let cfg = gw.state.compiled().cfg.clone();
    pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    let export = inventory_route(&inv, "GET /api/internal/export");
    assert_eq!(export["spec"]["status"], "documented");
    // an unreadable spec is refused like any other config error
    std::fs::write(&spec, "openapi: [").unwrap();
    let cfg = gw.state.compiled().cfg.clone();
    let e = pattern_guard_gateway::reload(&gw.state, cfg).unwrap_err();
    assert!(e.contains("api.spec"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `n` letters for `i` (`0` → `a`, `27` → `bb`…), for paths without digits (a digit would be
/// templated away and make every probe the same route).
fn letters(mut i: usize) -> String {
    let mut s = String::new();
    loop {
        s.push((b'a' + (i % 26) as u8) as char);
        i /= 26;
        if i == 0 {
            return s;
        }
    }
}

#[tokio::test]
async fn scanner_probes_against_a_catch_all_app_are_no_shadow_apis() {
    let dir = test_dir("scanner");
    let spec = dir.join("openapi.yaml");
    std::fs::write(
        &spec,
        "openapi: 3.0.3\ninfo: {title: shop, version: '1'}\npaths:\n  /api/orders/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, required: true, schema: {type: integer}}\n  /api/legacy:\n    get: {}\n  /api/webhook:\n    post: {}\n",
    )
    .unwrap();
    let extra = format!(
        "[access]\nallow = [\"198.51.100.99\"]\n[api]\nspec = {:?}\n",
        spec.display().to_string()
    );
    let (gw, log) = start_api_gateway(&dir, &extra).await;
    let scanners = ["203.0.113.66", "203.0.113.67", "203.0.113.68"];
    let xff = |ip: &'static str| ("x-forwarded-for", ip);
    // one scanner, hundreds of clean-looking probes, every one answered 200 (detect mode)
    for i in 0..300 {
        let path = format!("/{}-{}", letters(i), letters(i * 7 + 3));
        let r = send(gw.addr, "GET", &path, &[xff(scanners[0])], "").await;
        assert_eq!(r.status, StatusCode::OK, "the app answers everything");
    }
    for ip in scanners {
        // well-known probes, attacks, and paths the app refuses before routing: never
        // evidence, from however many clients
        for path in [
            "/.env",
            "/wp-login.php",
            "/.git/config",
            "/phpmyadmin/index.php",
            "/backup-site?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/api/legacy?id=1%27%20OR%20%271%27=%271",
            "/auth-first/admin",
            "/auth-first/settings",
        ] {
            send(gw.addr, "GET", path, &[xff(ip)], "").await;
        }
        // CORS preflights are answered for any path: no use of the operations they name,
        // also from the allow list
        for who in [ip, "198.51.100.99"] {
            for path in ["/api/legacy", "/api/orders/1"] {
                let r = send(gw.addr, "OPTIONS", path, &[xff(who)], "").await;
                assert_eq!(r.status, StatusCode::OK);
            }
        }
    }
    // attack traffic and preflights didn't mark the documented operations as used
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    assert_eq!(inv["spec"]["used"], 0, "{}", inv["spec"]);
    assert_eq!(inv["confirmed"], 0, "{inv}");
    assert!(inv["probation"].as_u64().unwrap() >= 300);
    // an allow-listed partner calling a documented webhook marks it as used
    let partner = send(
        gw.addr,
        "POST",
        "/api/webhook",
        &[xff("198.51.100.99")],
        "{}",
    )
    .await;
    assert_eq!(partner.status, StatusCode::OK);
    // a real undocumented route used by three ordinary clients is a shadow API
    for ip in ["198.51.100.40", "198.51.100.41", "198.51.100.42"] {
        let r = send(gw.addr, "GET", "/api/reports", &[xff(ip)], "").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let is_api = |v: &serde_json::Value| v["event_type"] == "api";
    let lines = log_lines_where(&log, 1, is_api).await;
    let api: Vec<&serde_json::Value> = lines.iter().filter(|v| is_api(v)).collect();
    assert_eq!(api.len(), 1, "only the real route: {api:?}");
    assert_eq!(api[0]["pattern_guard"]["api"]["route"], "GET /api/reports");
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    assert_eq!(inv["spec"]["used"], 1, "the webhook: {}", inv["spec"]);
    assert_eq!(inv["confirmed"], 1);
    let has = |route: &str| {
        inv["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["route"] == route)
    };
    assert!(!has("GET /.env"), "a scanner probe is no evidence");
    assert!(
        !has("POST /api/webhook"),
        "trusted requests are no evidence about routes"
    );
    let d: serde_json::Value = serde_json::from_str(
        &send(gw.admin, "GET", "/inventory/openapi.json", &[], "")
            .await
            .body,
    )
    .unwrap();
    let listed: Vec<&str> = d["paths"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(listed, ["/api/reports"], "no draft operation for a probe");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_alerts_total{kind=\"shadow\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_api_routes 1"), "{m}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn junk_routes_cannot_fill_the_inventory() {
    use pattern_guard_gateway::hardening::classify::Class;
    use pattern_guard_gateway::observability::inventory::MAX_PROBATION;
    let dir = test_dir("junk-routes");
    let up = start_api_upstream().await;
    let state = dir.join("state.json");
    let spec = dir.join("openapi.json");
    std::fs::write(&spec, r#"{"openapi": "3.0.3", "paths": {}}"#).unwrap();
    let log = dir.join("decisions.jsonl");
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[api]\nspec = {:?}\nclassify_one_in = 1\n[persistence]\npath = {:?}\ninterval_secs = 0\n[log]\ndecisions = {:?}\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n",
        spec.display().to_string(),
        state.display().to_string(),
        log.display().to_string()
    );
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(pattern_guard_gateway::run_until(
        cfg,
        None,
        l,
        Some(al),
        async {
            let _ = stopped.await;
        },
    ));
    wait_for_listener(addr).await;

    // a scanner: more distinct paths than probation holds, every one a 404
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let junk = MAX_PROBATION + 100;
    let mut tasks = tokio::task::JoinSet::new();
    for w in 0..32usize {
        let client = client.clone();
        tasks.spawn(async move {
            for i in (w..junk).step_by(32) {
                let req = Request::get(format!("http://{addr}/missing/{}", letters(i)))
                    .header("x-forwarded-for", "203.0.113.70")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let resp = client.request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::NOT_FOUND);
                let _ = resp.into_body().collect().await;
            }
        });
    }
    while let Some(r) = tasks.join_next().await {
        r.unwrap();
    }
    let inv: serde_json::Value =
        serde_json::from_str(&send(admin, "GET", "/inventory", &[], "").await.body).unwrap();
    assert_eq!(inv["confirmed"], 0);
    assert_eq!(
        inv["probation"].as_u64(),
        Some(0),
        "404s add no route, so they can't push a waiting one out"
    );

    // a new real route still gets confirmed, alerted on and labelled
    for ip in ["198.51.100.50", "198.51.100.51", "198.51.100.52"] {
        let r = send(addr, "GET", "/api/cards/7", &[("x-forwarded-for", ip)], "").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let lines = log_lines_where(&log, 1, |v| v["event_type"] == "api").await;
    let shadow = lines.iter().find(|v| v["event_type"] == "api").unwrap();
    assert_eq!(
        shadow["pattern_guard"]["api"]["route"],
        "GET /api/cards/{n}"
    );
    for _ in 0..300 {
        let inv: serde_json::Value =
            serde_json::from_str(&send(admin, "GET", "/inventory", &[], "").await.body).unwrap();
        if inventory_route(&inv, "GET /api/cards/{n}")["data"]["sensitivity"]
            == Class::Card.as_str()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inv: serde_json::Value =
        serde_json::from_str(&send(admin, "GET", "/inventory", &[], "").await.body).unwrap();
    let cards = inventory_route(&inv, "GET /api/cards/{n}");
    assert_eq!(cards["confirmed"], true);
    assert_eq!(cards["data"]["sensitivity"], "card");

    // only the confirmed route is persisted
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("graceful shutdown")
        .unwrap()
        .unwrap();
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("state.json.inventory")).unwrap())
            .unwrap();
    let routes: Vec<&str> = saved["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["route"].as_str().unwrap())
        .collect();
    assert_eq!(routes, ["GET /api/cards/{n}"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Waits until `addr` accepts connections.
async fn wait_for_listener(addr: SocketAddr) {
    for _ in 0..500 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{addr} never accepted");
}
