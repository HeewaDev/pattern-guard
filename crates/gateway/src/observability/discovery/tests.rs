use hyper::http::request::Parts;
use serde_json::{Value, json};

use super::openapi::{openapi_path, type_schema};
use super::params::{MAX_REQUEST_PARAMS, field_name, name_part};
use super::record::alert_line;
use crate::observability::apispec::ApiSpec;
use crate::observability::inventory::{Alert, AlertKind, N_TYPES, Observation, ValueType, auth};
use crate::observability::jsonwalk;

use super::*;
use crate::observability::inventory::Inventory;

#[test]
fn templates_keep_api_versions() {
    assert_eq!(template("/api/v2/orders/17?x=1"), "/api/v2/orders/{n}");
    assert_eq!(template("/V1/a"), "/V1/a");
    assert_eq!(template("/v2024/a"), "/v{n}/a", "not a version");
    assert_eq!(template("/img/1001_3.jpg"), "/img/{n}_{n}.jpg");
    assert_eq!(template("/"), "/");
    assert_eq!(template(""), "/");
    assert_eq!(template("/a/"), "/a/");
    assert_eq!(
        template("/users/jane.doe@example.com/orders"),
        "/users/{email}/orders"
    );
    assert_eq!(template("/users/jane%40example.com"), "/users/{email}");
    assert_eq!(
        template("/img/logo@2x.png"),
        "/img/logo@{n}x.png",
        "not an address"
    );
    // generated values become `{token}`, names with digits stay
    assert_eq!(template("/s/V1StGXR8_Z5jdHi6B-myT"), "/s/{token}");
    assert_eq!(
        template("/reset/aB3dE5fG7hI9/confirm"),
        "/reset/{token}/confirm"
    );
    assert_eq!(template("/apis/v1beta1/pods"), "/apis/v{n}beta{n}/pods");
    assert_eq!(template("/oauth2callback"), "/oauth{n}callback");
}

#[test]
fn alert_lines_are_masked() {
    let mut a = Alert {
        kind: AlertKind::Change,
        route: "GET /pay/4111111111111111".into(),
        param: Some(("query:jane@example.com".into(), ValueType::String)),
        spec_path: None,
        last_used: None,
        unused_days: 0,
        logged: true,
    };
    let v: Value = serde_json::from_str(&alert_line(&a, None, true)).unwrap();
    let api = &v["pattern_guard"]["api"];
    assert_eq!(api["route"], "GET /pay/4111********1111");
    assert_eq!(api["template"], "/pay/4111********1111");
    assert_eq!(api["param"], "j***@example.com");
    assert_eq!(api["in"], "query");
    let v: Value = serde_json::from_str(&alert_line(&a, None, false)).unwrap();
    assert_eq!(
        v["pattern_guard"]["api"]["template"],
        "/pay/4111111111111111"
    );
    a.param = None;
    a.route = "GET /api/orders/{n}".into();
    let v: Value = serde_json::from_str(&alert_line(&a, None, true)).unwrap();
    assert_eq!(v["pattern_guard"]["api"]["route"], "GET /api/orders/{n}");
}

#[test]
fn evidence_of_an_endpoint() {
    for (s, want) in [
        (200, true),
        (204, true),
        (304, true),
        (302, false),
        (301, false),
        (303, false), // a POST redirected to a login page proves nothing either
        (401, false),
        (403, false),
        (404, false),
        (500, false),
    ] {
        assert_eq!(evidence(s), want, "{s}");
    }
    let ip = |s: &str| client_key(s.parse().unwrap());
    assert_ne!(ip("198.51.100.1"), ip("198.51.100.2"));
    assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"), "one /64");
    assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:ff00::1"), "one /48");
    assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:2:2::1"));
    assert_eq!(ip("::ffff:198.51.100.1"), ip("198.51.100.1"));
}

#[test]
fn names_never_carry_values() {
    assert_eq!(field_name("page"), "page");
    assert_eq!(field_name("items[0][sku]"), "items[][sku]");
    assert_eq!(field_name("filter[2024-01-31]"), "filter[{date}]");
    assert_eq!(field_name("address_line2"), "address_line2");
    assert_eq!(field_name("4111111111111111"), "{n}");
    assert_eq!(field_name("a[b"), "a[b");
    assert_eq!(name_part("jane@example.com"), "{email}");
    assert_eq!(name_part("2024-01-31T10:00:00Z"), "{date}");
    assert_eq!(name_part("123e4567-e89b-12d3-a456-426614174000"), "{uuid}");
    assert_eq!(name_part("sku2"), "sku2");
    // tokens and short ids are values too
    assert_eq!(name_part("aB3dE5fG7hI9"), "{token}");
    assert_eq!(name_part("abc123"), "{id}");
    assert_eq!(name_part("sha256"), "sha256");
    assert_eq!(
        field_name("tokens[V1StGXR8_Z5jdHi6B-myT]"),
        "tokens[{token}]"
    );
    let p = parts(
        "/x?aB3dE5fG7hI9&page=1",
        &[("content-type", "application/json")],
    );
    let got = request_params(
        &p,
        br#"{"abc123": {"sha256": "x"}, "by": {"k3j5h2l9m8": 1}}"#,
        1 << 16,
    );
    let keys: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "query:{token}",
            "query:page",
            "json:{id}",
            "json:{id}.sha256",
            "json:by",
            "json:by.{token}"
        ]
    );
    let p = parts(
        "/x?ids[0]=1&ids[1]=2",
        &[("content-type", "application/json")],
    );
    let got = request_params(
        &p,
        br#"{"scores": {"17": 1, "18": 2}, "2024-01-01": true, "by": {"jane@example.com": {"n2": 1}}}"#,
        1 << 16,
    );
    let keys: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "query:ids[]",
            "json:scores",
            "json:scores.{n}",
            "json:{date}",
            "json:by",
            "json:by.{email}",
            "json:by.{email}.n2"
        ]
    );
}

#[test]
fn value_types() {
    use ValueType::*;
    for (v, t) in [
        ("42", Integer),
        ("-7", Integer),
        ("0", Integer),
        ("007", String),
        ("12345678901234567890", String),
        ("1.5", Number),
        ("-0.25", Number),
        ("2e10", Number),
        ("1.2.3", String),
        (".5", String),
        ("1e", String),
        ("true", Boolean),
        ("True", String),
        ("123e4567-e89b-12d3-a456-426614174000", Uuid),
        ("123e4567-e89b-12d3-a456-42661417400g", String),
        ("jane.doe+shop@example.co.uk", Email),
        ("logo@2x.png", String),
        ("a@b", String),
        ("@example.com", String),
        ("2024-02-29", Date),
        ("2024-13-01", String),
        ("2024-1-01", String),
        ("2024-02-29T13:45:00Z", DateTime),
        ("2024-02-29T13:45:00.123+02:00", DateTime),
        ("2024-02-29 13:45", DateTime),
        ("2024-02-29T25:00:00Z", String),
        ("2024-02-29T13:45:00X", String),
        ("hello world", String),
    ] {
        assert_eq!(infer_text(v), Some(t), "{v}");
    }
    assert_eq!(infer_text(""), None);
    assert_eq!(infer_text(&"9".repeat(300)), Some(String));
    let j = |v: jsonwalk::Value| infer_json(&v);
    assert_eq!(j(jsonwalk::Value::Num("12")), Integer);
    assert_eq!(j(jsonwalk::Value::Num("1.0")), Number);
    assert_eq!(
        j(jsonwalk::Value::Str("42".into())),
        String,
        "a JSON string stays one"
    );
    assert_eq!(j(jsonwalk::Value::Str("2024-01-02".into())), Date);
    assert_eq!(j(jsonwalk::Value::Null), Null);
}

fn parts(uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut b = hyper::Request::post(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(()).unwrap().into_parts().0
}

#[test]
fn request_parameters() {
    let p = parts(
        "/orders?page=2&sort=asc&utm_source=x&_=123&page=3&e%6Dail=a%40b.io",
        &[("content-type", "application/json")],
    );
    let got = request_params(
        &p,
        br#"{"sku": "A-1", "qty": 2, "gift": null, "to": {"name": "J", "zip": "007"}, "items": [{"id": 1}]}"#,
        1 << 16,
    );
    let keys: Vec<(&str, &str)> = got.iter().map(|(k, t)| (k.as_str(), t.as_str())).collect();
    assert_eq!(
        keys,
        vec![
            ("query:page", "integer"),
            ("query:sort", "string"),
            ("query:email", "email"),
            ("json:sku", "string"),
            ("json:qty", "integer"),
            ("json:gift", "null"),
            ("json:to", "object"),
            ("json:to.name", "string"),
            ("json:to.zip", "string"),
            ("json:items", "array"),
            ("json:items[]", "object"),
            ("json:items[].id", "integer"),
        ]
    );
    // forms, multipart, and a JSON body without a content type
    let p = parts(
        "/login",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let got = request_params(&p, b"user=jane&remember=true", 1 << 16);
    assert_eq!(got[1], ("form:remember".into(), ValueType::Boolean));
    let p = parts("/x", &[]);
    assert_eq!(request_params(&p, b" {\"a\": 1}", 1 << 16)[0].0, "json:a");
    assert!(request_params(&p, b"plain text", 1 << 16).is_empty());
    // bounded: parameters per request, the body cap
    let q: Vec<String> = (0..200).map(|i| format!("p{i}=1")).collect();
    let p = parts(&format!("/x?{}", q.join("&")), &[]);
    assert_eq!(request_params(&p, b"", 0).len(), MAX_REQUEST_PARAMS);
    let p = parts("/x", &[("content-type", "application/json")]);
    let got = request_params(&p, br#"{"a": 1, "b": 2}"#, 8);
    assert_eq!(got, vec![("json:a".into(), ValueType::Integer)]);
}

#[test]
fn auth_kinds() {
    let h = |v: &[(&str, &str)]| auth_flags(&parts("/", v).headers);
    assert_eq!(h(&[]), 0);
    assert_eq!(h(&[("authorization", "Bearer x")]), auth::BEARER);
    assert_eq!(h(&[("authorization", "basic eA==")]), auth::BASIC);
    assert_eq!(h(&[("authorization", "Token x")]), auth::OTHER);
    assert_eq!(
        h(&[("x-api-key", "k"), ("authorization", "Bearer y")]),
        auth::X_API_KEY | auth::BEARER
    );
}

#[test]
fn path_names_and_schemas() {
    let (p, params) = openapi_path("/a/{n}/b/{n}/{uuid}/img_{n}.jpg").unwrap();
    assert_eq!(p, "/a/{n}/b/{n2}/{uuid}/img_{n3}.jpg");
    assert_eq!(params.len(), 4);
    assert!(openapi_path("/cut…").is_none());
    assert!(openapi_path("/a/{x}").is_none(), "braces sent by a client");
    let (p, params) = openapi_path("/users/{email}").unwrap();
    assert_eq!(
        (p.as_str(), params[0].1["format"].as_str()),
        ("/users/{email}", Some("email"))
    );
    let mut t = [0u32; N_TYPES];
    t[ValueType::Integer as usize] = 3;
    assert_eq!(type_schema(&t, true), json!({"type": "integer"}));
    t[ValueType::Number as usize] = 1;
    assert_eq!(type_schema(&t, false), json!({"type": "number"}));
    t[ValueType::String as usize] = 1;
    assert_eq!(type_schema(&t, true), json!({"type": "string"}));
    assert_eq!(type_schema(&t, false), json!({}));
    let mut u = [0u32; N_TYPES];
    u[ValueType::Uuid as usize] = 2;
    u[ValueType::Null as usize] = 1;
    assert_eq!(
        type_schema(&u, false),
        json!({"type": "string", "format": "uuid", "nullable": true})
    );
}

#[test]
fn the_draft_lists_served_routes() {
    let inv = Inventory::default();
    let req = |m: &str, uri: &str, body: &[u8], ct: &str, auth: &str, status: u16| {
        let mut h = vec![("content-type", ct)];
        if !auth.is_empty() {
            h.push(("authorization", auth));
        }
        let p = parts(uri, &h);
        let pq = p.uri.path_and_query().unwrap().as_str().to_string();
        let params = request_params(&p, body, 1 << 16);
        let t = template(&pq);
        let evidence = evidence(status);
        inv.observe(
            &Observation {
                method: m,
                template: &t,
                status,
                blocked: false,
                served: served(status, false),
                evidence,
                used: evidence,
                client: 1,
                op: None,
                params: evidence.then_some((&params[..], auth_flags(&p.headers))),
                now: 1,
            },
            None,
            crate::observability::inventory::Learning {
                requests: 100,
                clients: 1,
            },
        );
    };
    for i in 0..4 {
        req(
            "POST",
            &format!("/api/v1/orders/{i}/items?dry_run=true"),
            format!(r#"{{"sku": "A{i}", "qty": {i}, "tags": ["x"], "ship": {{"zip": "1"}}}}"#)
                .as_bytes(),
            "application/json",
            if i == 0 { "" } else { "Bearer t" },
            201,
        );
    }
    req("GET", "/missing", b"", "", "", 404);
    req("PROPFIND", "/dav", b"", "", "", 207);
    req(
        "PUT",
        "/users/jane@example.com/scores",
        br#"{"by_day": {"2024-01-01": 3, "2024-01-02": 4}}"#,
        "application/json",
        "",
        204,
    );
    let doc = draft_document(&inv.snapshot(), None, 1);
    let paths = doc["paths"].as_object().unwrap();
    assert_eq!(
        paths.len(),
        2,
        "404s and unknown methods are left out: {doc}"
    );
    let scores = &paths["/users/{email}/scores"]["put"];
    assert_eq!(scores["parameters"][0]["schema"]["format"], "email");
    let body = &scores["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(
        body["properties"]["by_day"],
        json!({"type": "object", "additionalProperties": {"type": "integer"}}),
        "a map, not one property per day"
    );
    let op = &paths["/api/v1/orders/{n}/items"]["post"];
    assert_eq!(op["parameters"][0]["name"], "n");
    assert_eq!(op["parameters"][0]["in"], "path");
    assert_eq!(op["parameters"][1]["name"], "dry_run");
    assert_eq!(op["parameters"][1]["required"], true);
    assert_eq!(op["parameters"][1]["schema"]["type"], "boolean");
    let body = &op["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(body["properties"]["qty"]["type"], "integer");
    assert_eq!(body["properties"]["tags"]["items"]["type"], "string");
    assert_eq!(
        body["properties"]["ship"]["properties"]["zip"]["type"],
        "string"
    );
    assert_eq!(body["required"], json!(["qty", "ship", "sku", "tags"]));
    assert_eq!(op["responses"]["201"]["description"], "Observed 4 times");
    assert_eq!(op["security"], json!([{"bearer": []}, {}]));
    assert_eq!(
        doc["components"]["securitySchemes"]["bearer"]["scheme"],
        "bearer"
    );
    // the draft is a document this gateway can load as its spec, and it covers itself
    let spec = ApiSpec::from_json_str(&doc.to_string()).unwrap();
    assert!(spec.find("POST", "/api/v1/orders/9/items").is_some());
    assert!(spec.find("POST", "/api/v2/orders/9/items").is_none());
}
