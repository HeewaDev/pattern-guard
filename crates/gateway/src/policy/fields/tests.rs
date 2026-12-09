use hyper::http::request::Parts;

use super::*;
use hyper::Request;

fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(()).unwrap().into_parts().0
}

/// The identifier `spec` read from a body.
fn read(spec: &str, content_type: Option<&str>, body: &[u8]) -> Option<String> {
    let headers: Vec<(&str, &str)> = content_type
        .map(|c| ("content-type", c))
        .into_iter()
        .collect();
    let p = req("POST", "/", &headers);
    let field = Field::parse(spec).unwrap();
    let b = Body::new(body, &p, vec![field.body_path().unwrap()]);
    field.extract(&p, &b)
}

#[test]
fn json_fields_are_read_in_one_pass_like_a_json_parser() {
    let json = Some("application/json");
    let r = |spec, body: &str| read(spec, json, body.as_bytes());
    assert_eq!(
        r("json:user.email", r#"{"user":{"email":"a@x.io"}}"#).as_deref(),
        Some("a@x.io")
    );
    let items = r#"{"items":[{"id":1},{"id":"two"}]}"#;
    assert_eq!(r("json:items.1.id", items).as_deref(), Some("two"));
    assert_eq!(r("json:items.2.id", items), None);
    let scalars = r#"{"n": 12.5, "b": true, "i": -3, "z": null}"#;
    assert_eq!(r("json:n", scalars).as_deref(), Some("12.5"));
    assert_eq!(r("json:b", scalars).as_deref(), Some("true"));
    assert_eq!(r("json:i", scalars).as_deref(), Some("-3"));
    assert_eq!(r("json:z", scalars), None);
    assert_eq!(
        r("json:email", r#"{"email":{"x":"y"}}"#),
        None,
        "not a scalar"
    );
    // the last duplicate wins, as in JSON parsers
    assert_eq!(
        r("json:email", r#"{"email":"a","email":"b"}"#).as_deref(),
        Some("b")
    );
    assert_eq!(r("json:email", r#"{"email":"a","email":[1]}"#), None);
    let dup = r#"{"user":{"email":"a"},"user":{"name":"n"}}"#;
    assert_eq!(r("json:user.email", dup), None);
    // what precedes a syntax error (NaN, comments: lenient parsers accept them) counts
    assert_eq!(
        r("json:email", r#"{"email":"a", "x": NaN}"#).as_deref(),
        Some("a")
    );
    // deep nesting in another field is skipped, not refused
    let deep = format!(
        r#"{{"x":{}{},"email":"a"}}"#,
        "[".repeat(500),
        "]".repeat(500)
    );
    assert_eq!(r("json:email", &deep).as_deref(), Some("a"));
    // padding cannot push the identifier out of view
    let padded = format!(r#"{{"pad":"{}","email":"victim"}}"#, "x".repeat(200_000));
    assert_eq!(r("json:email", &padded).as_deref(), Some("victim"));
    let form = Some("application/x-www-form-urlencoded");
    let padded = format!("pad={}&username=victim", "x".repeat(200_000));
    assert_eq!(
        read("form:username", form, padded.as_bytes()).as_deref(),
        Some("victim")
    );
}

#[test]
fn the_body_is_read_the_way_the_application_reads_it() {
    let form = Some("application/x-www-form-urlencoded");
    // a body that is valid JSON and also a form with a clean `email` field: a
    // URL-encoded body is a form to PHP and every framework, so the form decides
    let both = br#"{"a":"&email=target&","email":"decoy"}"#;
    assert_eq!(read("form:email", form, both).as_deref(), Some("target"));
    assert_eq!(read("json:email", form, both).as_deref(), Some("target"));
    // any other type is read as JSON first
    assert_eq!(
        read("form:email", Some("text/plain"), both).as_deref(),
        Some("decoy")
    );
    assert_eq!(read("json:email", None, both).as_deref(), Some("decoy"));
    // forms keep the first value; keys are decoded once
    assert_eq!(
        read("form:email", form, b"email=a&email=b").as_deref(),
        Some("a")
    );
    assert_eq!(
        read("form:email", form, b"%65mail=a%40x").as_deref(),
        Some("a@x")
    );
    assert_eq!(read("form:e mail", form, b"e+mail=a").as_deref(), Some("a"));
    assert_eq!(
        read("form:email", form, b"%2565mail=a"),
        None,
        "decoded once"
    );
    // multipart: text fields only, never file parts
    let mp = b"--b\r\nContent-Disposition: form-data; name=\"email\"; filename=\"e.txt\"\r\n\r\nfile\r\n--b--\r\n";
    assert_eq!(
        read("form:email", Some("multipart/form-data; boundary=b"), mp),
        None
    );
}
