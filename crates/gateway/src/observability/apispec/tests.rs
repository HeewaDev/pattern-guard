use super::find::{mixed_matches, template_matches_literal};
use super::operation::Piece;
use super::yaml::yaml_to_json;

use super::*;

const V3: &str = r##"{
      "openapi": "3.0.3",
      "info": {"title": "shop", "version": "1"},
      "servers": [{"url": "https://api.example.com/{base}", "variables": {"base": {"default": "api"}}}],
      "paths": {
        "/orders/{id}": {
          "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
          "get": {"parameters": [{"$ref": "#/components/parameters/page"}]},
          "put": {"requestBody": {"$ref": "#/components/requestBodies/Order"}}
        },
        "/orders/export": {"get": {}},
        "/users/{uid}/avatar.{ext}": {"get": {}},
        "/v2/items": {"post": {"requestBody": {"content": {"application/json": {"schema": {
          "type": "object", "properties": {"meta": {"type": "object"}, "tags": {"type": "array", "items": {"type": "string"}}}}}}}}},
        "/search": {"get": {"parameters": [
          {"name": "filter", "in": "query", "style": "deepObject", "schema": {"type": "object"}},
          {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
        "/files/{fid}": {"get": {"parameters": [{"name": "fid", "in": "path", "schema": {"type": "string", "format": "uuid"}}]}},
        "x-internal": {"get": {}}
      },
      "components": {
        "parameters": {"page": {"name": "page", "in": "query", "schema": {"type": "integer"}}},
        "requestBodies": {"Order": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}},
        "schemas": {
          "Order": {"allOf": [{"$ref": "#/components/schemas/Base"}, {"type": "object", "properties": {
            "items": {"type": "array", "items": {"type": "object", "properties": {"sku": {"type": "string"}}}}}}]},
          "Base": {"type": "object", "properties": {"id": {"type": "integer"}, "note": {"type": "string"}}}
        }
      }
    }"##;

fn find<'a>(s: &'a ApiSpec, m: &str, t: &str) -> Option<&'a str> {
    s.find(m, t).map(|i| s.ops[i].path.as_str())
}

#[test]
fn operations_bases_and_matching() {
    let s = ApiSpec::from_json_str(V3).unwrap();
    assert_eq!(s.version, "3.0.3");
    assert_eq!(s.operations().len(), 7, "x-internal is not a path");
    // the server path is the base
    assert_eq!(find(&s, "GET", "/api/orders/{n}"), Some("/orders/{id}"));
    assert_eq!(
        find(&s, "GET", "/api/orders/42"),
        Some("/orders/{id}"),
        "raw paths too"
    );
    assert_eq!(find(&s, "GET", "/orders/{n}"), None, "outside the base");
    // integer path parameters don't take words; literal segments beat parameters
    assert_eq!(
        find(&s, "GET", "/api/orders/export"),
        Some("/orders/export")
    );
    assert_eq!(find(&s, "GET", "/api/orders/{uuid}"), None);
    assert_eq!(find(&s, "PUT", "/api/orders/{n}"), Some("/orders/{id}"));
    assert_eq!(
        find(&s, "DELETE", "/api/orders/{n}"),
        None,
        "undocumented method"
    );
    assert_eq!(find(&s, "HEAD", "/api/orders/{n}"), Some("/orders/{id}"));
    assert_eq!(find(&s, "OPTIONS", "/api/orders/{n}"), Some("/orders/{id}"));
    // mixed segments, versions, uuid parameters, trailing slashes
    assert_eq!(
        find(&s, "GET", "/api/users/{n}/avatar.png"),
        Some("/users/{uid}/avatar.{ext}")
    );
    assert_eq!(find(&s, "GET", "/api/users/{n}/avatar"), None);
    assert_eq!(find(&s, "POST", "/api/v2/items"), Some("/v2/items"));
    assert_eq!(find(&s, "POST", "/api/v{n}/items"), Some("/v2/items"));
    assert_eq!(
        find(&s, "POST", "/api/v3/items"),
        None,
        "another version is not documented"
    );
    assert_eq!(find(&s, "GET", "/api/files/{uuid}"), Some("/files/{fid}"));
    assert_eq!(find(&s, "GET", "/api/files/{n}"), None);
    assert_eq!(find(&s, "GET", "/api/search/"), Some("/search"));
}

#[test]
fn declared_parameters_and_fields() {
    let s = ApiSpec::from_json_str(V3).unwrap();
    let op = |m: &str, t: &str| &s.ops[s.find(m, t).unwrap()];
    let get = op("GET", "/api/orders/1");
    assert_eq!(get.declares("query:page"), Some(true), "via $ref");
    assert_eq!(get.declares("query:debug"), Some(false));
    assert_eq!(get.declares("json:x"), None, "no request body documented");
    let put = op("PUT", "/api/orders/1");
    for f in [
        "json:id",
        "json:note",
        "json:items",
        "json:items[]",
        "json:items[].sku",
        "form:note",
    ] {
        assert_eq!(
            put.declares(f),
            Some(true),
            "{f}: allOf and $refs are followed"
        );
    }
    assert_eq!(put.declares("json:items[].price"), Some(false));
    assert_eq!(put.declares("json:role"), Some(false));
    let items = op("POST", "/api/v2/items");
    assert_eq!(items.declares("json:tags[]"), Some(true));
    assert_eq!(
        items.declares("json:meta.anything"),
        None,
        "a free-form object"
    );
    assert_eq!(items.declares("json:other"), Some(false));
    let search = op("GET", "/api/search");
    assert_eq!(search.declares("query:filter[name]"), Some(true));
    assert_eq!(search.declares("query:q"), Some(true));
    assert_eq!(search.declares("query:x"), Some(false));
}

#[test]
fn swagger_2_and_yaml() {
    let yaml = r#"
swagger: "2.0"
info: {title: legacy, version: "1"}
basePath: /v1
x-defaults: &errors
  "404": {description: missing}
paths:
  /login:
    post:
      parameters:
        - {name: username, in: formData, type: string}
        - {name: password, in: formData, type: string}
      responses:
        <<: *errors
        200: {description: ok}
  /accounts/{id}:
    get:
      parameters:
        - name: id
          in: path
          type: integer
        - name: expand
          in: query
          type: boolean
"#;
    let s = ApiSpec::from_yaml_str(yaml).unwrap();
    assert_eq!(s.version, "2.0");
    let login = &s.ops[s.find("POST", "/v1/login").unwrap()];
    assert_eq!(login.declares("form:password"), Some(true));
    assert_eq!(login.declares("form:remember"), Some(false));
    assert_eq!(find(&s, "GET", "/v1/accounts/{n}"), Some("/accounts/{id}"));
    assert_eq!(
        find(&s, "GET", "/v1/accounts/me"),
        None,
        "an integer parameter"
    );
    let acc = &s.ops[s.find("GET", "/v1/accounts/7").unwrap()];
    assert_eq!(acc.declares("query:expand"), Some(true));

    // OpenAPI 3.1 in YAML: type lists, numbers as versions, unknown keywords
    let yaml31 = "openapi: 3.1.0\ninfo: {title: t, version: 1}\nwebhooks: {}\npaths:\n  /things/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, schema: {type: [integer, 'null']}}\n";
    let s = ApiSpec::from_yaml_str(yaml31).unwrap();
    assert_eq!(find(&s, "GET", "/things/{n}"), Some("/things/{id}"));
}

#[test]
fn bad_documents_are_refused_with_a_reason() {
    for (doc, why) in [
        ("{}", "not an OpenAPI"),
        (r#"{"openapi": "3.0.0"}"#, "no `paths`"),
        (r#"{"swagger": "1.2", "paths": {}}"#, "not an OpenAPI"),
    ] {
        let e = ApiSpec::from_json_str(doc).unwrap_err();
        assert!(e.contains(why), "{e}");
    }
    assert!(
        ApiSpec::from_yaml_str("a: [1, 2")
            .unwrap_err()
            .contains("invalid YAML")
    );
    // a billion-laughs document stays within the node budget
    let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
    for i in 0..12 {
        let prev = if i == 0 {
            "a".to_string()
        } else {
            format!("l{}", i - 1)
        };
        bomb.push_str(&format!(
            "l{i}: &l{i} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
        ));
    }
    let e = yaml_to_json(&bomb).unwrap_err();
    assert!(e.contains("larger than"), "{e}");
    // nested anchors around a large value: every anchored copy counts
    let mut nested = String::from("a: ");
    for i in 0..250 {
        nested.push_str(&format!("&a{i} ["));
    }
    nested.push_str(&"1, ".repeat(10_000));
    nested.push('1');
    nested.push_str(&"]".repeat(250));
    let e = yaml_to_json(&nested).unwrap_err();
    assert!(e.contains("larger than"), "{e}");
    // aliases of a long scalar count its bytes: 1 MiB anchored, 2 000 aliases (8 KB of
    // YAML) would need 2 GiB; it is refused before a copy is made
    let mut wide = format!("a: &a \"{}\"\nb: [", "x".repeat(1024 * 1024));
    wide.push_str(&vec!["*a"; 2000].join(", "));
    wide.push_str("]\n");
    let t = std::time::Instant::now();
    let e = yaml_to_json(&wide).unwrap_err();
    assert!(e.contains("bytes"), "{e}");
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
    // within the budget, aliases of long scalars are fine
    let mut ok = format!("a: &a \"{}\"\nb: [", "x".repeat(1024));
    ok.push_str(&vec!["*a"; 100].join(", "));
    ok.push_str("]\n");
    assert_eq!(
        yaml_to_json(&ok).unwrap()["b"].as_array().unwrap().len(),
        100
    );
    // nesting: the scanner refuses deep flow collections, this reader deep block ones
    let deep = format!("{}1{}", "[".repeat(1000), "]".repeat(1000));
    assert!(yaml_to_json(&deep).is_err());
    let deep = format!("{}1\n", "- ".repeat(1000));
    assert!(yaml_to_json(&deep).unwrap_err().contains("deeper"));
}

#[test]
fn documented_redirects() {
    let spec = ApiSpec::from_json_str(
        r#"{"openapi": "3.0.0", "paths": {
                "/oauth/authorize": {"get": {"responses": {"302": {"description": "to the client"}}}},
                "/logout": {"post": {"responses": {"3XX": {"description": "home"}}}},
                "/orders": {"get": {"responses": {"200": {"description": "ok"}}}}}}"#,
    )
    .unwrap();
    let redirects = |m: &str, p: &str| {
        spec.operation(spec.find(m, p).unwrap())
            .unwrap()
            .redirects()
    };
    assert!(redirects("GET", "/oauth/authorize"));
    assert!(redirects("POST", "/logout"));
    assert!(!redirects("GET", "/orders"));
}

#[test]
fn yaml_scalars() {
    let v = yaml_to_json("a: 1\nb: '1'\nc: true\nd: ~\ne: 1.5\nf: 3.0.3\n200: x\ng: !!str 5\n")
        .unwrap();
    assert_eq!(v["a"], 1);
    assert_eq!(v["b"], "1");
    assert_eq!(v["c"], true);
    assert!(v["d"].is_null());
    assert_eq!(v["e"], 1.5);
    assert_eq!(v["f"], "3.0.3");
    assert_eq!(v["200"], "x");
    assert_eq!(v["g"], "5");
}

#[test]
fn template_segments_against_literals() {
    assert!(template_matches_literal("v{n}", "v2"));
    assert!(template_matches_literal("{n}_{n}.jpg", "10_3.jpg"));
    assert!(!template_matches_literal("{n}_{n}.jpg", "10_.jpg"));
    assert!(!template_matches_literal("v{n}", "version"));
    assert!(template_matches_literal("items", "items"));
    assert!(!template_matches_literal("items", "Items"));
    assert!(template_matches_literal(
        "{uuid}",
        "123e4567-e89b-12d3-a456-426614174000"
    ));
    assert!(mixed_matches(
        &[Piece::Param, Piece::Lit(".json".into())],
        "12.json"
    ));
    assert!(!mixed_matches(
        &[Piece::Param, Piece::Lit(".json".into())],
        ".json"
    ));
    let a_b = [
        Piece::Param,
        Piece::Lit("-".into()),
        Piece::Param,
        Piece::Lit(".json".into()),
    ];
    assert!(mixed_matches(&a_b, "1-2.json"));
    assert!(mixed_matches(&a_b, "a-b-c.json"));
    assert!(!mixed_matches(&a_b, "-2.json"));
    assert!(!mixed_matches(&a_b, "12.json"));
    assert!(mixed_matches(&[Piece::Lit("é".into()), Piece::Param], "éé"));
    // linear: 8 000 hyphens against three parameters take no time
    let many = [
        Piece::Param,
        Piece::Lit("-".into()),
        Piece::Param,
        Piece::Lit("-".into()),
        Piece::Param,
        Piece::Lit(".json".into()),
    ];
    let t = std::time::Instant::now();
    assert!(!mixed_matches(&many, &"-".repeat(8000)));
    assert!(t.elapsed() < std::time::Duration::from_secs(1));
    // long templates aren't matched at all
    let s =
        ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {"/{a}": {"get": {}}}}"#).unwrap();
    assert!(s.find("GET", "/x").is_some());
    assert!(s.find("GET", &format!("/{}", "x".repeat(600))).is_none());
}
