//! `[api] enforce`: what the spec does not allow is answered 400.

use hyper::StatusCode;
use pattern_guard_gateway::config::GatewayConfig;

use crate::harness::{send, start_gateway_for, start_upstream, test_dir};

#[tokio::test]
async fn api_enforce_answers_what_the_spec_does_not_allow_with_400() {
    let dir = test_dir("api_enforce");
    let spec = dir.join("openapi.json");
    std::fs::write(
        &spec,
        r#"{"openapi":"3.0.3","info":{"title":"shop","version":"1"},"paths":{
          "/api/items/{id}":{"get":{"parameters":[
            {"name":"id","in":"path","required":true,"schema":{"type":"integer"}},
            {"name":"page","in":"query","schema":{"type":"integer"}}]}},
          "/api/items":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
            "name":{"type":"string"},"price":{"type":"number"}}}}}}}}}}"#,
    )
    .unwrap();
    let up = start_upstream().await;
    let cfg = |mode: &str| {
        format!(
            "[api]\nspec = {:?}\nenforce = \"{mode}\"\nenforce_paths = [\"/api/\"]\n",
            spec.display().to_string()
        )
    };
    let gw = start_gateway_for(up, &cfg("block")).await;
    let json = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "198.51.100.130"),
    ];
    let get = |path: &'static str| async move {
        send(
            gw.addr,
            "GET",
            path,
            &[("x-forwarded-for", "198.51.100.131")],
            "",
        )
        .await
    };
    assert_eq!(get("/api/items/7?page=2").await.status, StatusCode::OK);
    let r = get("/api/items/7?debug=1").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        get("/api/items/abc").await.status,
        StatusCode::BAD_REQUEST,
        "a typed path parameter"
    );
    assert_eq!(
        get("/api/admin/users").await.status,
        StatusCode::BAD_REQUEST,
        "an undocumented route"
    );
    assert_eq!(
        get("/index.html").await.status,
        StatusCode::OK,
        "outside enforce_paths"
    );
    let r = send(
        gw.addr,
        "DELETE",
        "/api/items/7",
        &[("x-forwarded-for", "198.51.100.132")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "an undocumented method");
    let r = send(
        gw.addr,
        "POST",
        "/api/items",
        &json,
        r#"{"name":"lamp","price":20}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = send(
        gw.addr,
        "POST",
        "/api/items",
        &json,
        r#"{"name":"lamp","price":20,"isAdmin":true}"#,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "mass assignment: an undeclared field"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_violations_total{kind=\"undocumented\"} 3"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_api_violations_total{kind=\"undeclared\"} 2"));
    assert!(m.contains("pattern_guard_blocked_total{layer=\"api\"} 5"));
    // log mode: noted, not refused
    let gw = start_gateway_for(up, &cfg("log")).await;
    let r = send(
        gw.addr,
        "GET",
        "/api/admin/users",
        &[("x-forwarded-for", "198.51.100.133")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_violations_total{kind=\"undocumented\"} 1"),
        "{m}"
    );
    // a spec is needed, and the paths it covers
    assert!(
        GatewayConfig::from_toml_str(
            "upstream = \"http://x\"\n[api]\nenforce = \"block\"\nenforce_paths = [\"/api/\"]\n"
        )
        .is_err()
    );
    assert!(
        GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n[api]\nspec = {:?}\nenforce = \"block\"\n",
            spec.display().to_string()
        ))
        .is_err()
    );
}
