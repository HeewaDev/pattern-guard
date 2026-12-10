//! Bodies read as the application reads them: wide and hiding charsets, unknown or
//! other content types, large and deep JSON.

use pattern_guard_waf::Inspector;

use crate::harness::*;

/// UTF-16 / UTF-32 bodies are transcoded before inspection; charsets that hide content
/// (EBCDIC, UTF-7) are flagged.
#[test]
fn wide_and_hiding_charsets() {
    let w = Inspector::new();
    let attack = r#"{"comment":"<script>alert(1)</script>"}"#;
    let utf16 = utf16le(attack);
    let with_bom = [&[0xFF, 0xFE][..], &utf16].concat();
    for (ct, body) in [
        (Some("application/json; charset=utf-16"), &utf16),
        (Some("text/plain; charset=utf-16le"), &utf16),
        (Some("application/json"), &with_bom),
        (Some("application/json"), &utf16), // undeclared: RFC 4627 null-byte detection
        (None, &utf16),
    ] {
        assert!(request_score(&w, &[], ct, body) >= BLOCK, "{ct:?}");
    }
    let ebcdic = b"\x89\x84\x7e\xf1"; // "id=1" in IBM037
    assert!(
        request_score(
            &w,
            &[],
            Some("application/x-www-form-urlencoded; charset=ibm037"),
            ebcdic
        ) >= BLOCK
    );
    let benign = utf16le(r#"{"name":"O'Brien","note":"see you at 5"}"#);
    assert!(request_score(&w, &[], Some("application/json; charset=utf-16"), &benign) < BLOCK);
    assert!(
        request_score(
            &w,
            &[],
            Some("application/x-www-form-urlencoded; charset=ISO-8859-1"),
            b"name=O%27Brien"
        ) < BLOCK
    );
}

/// A content coding in the charset slot (`charset=gzip+enc`) is no charset: a packed
/// body passes, and an attack under the same label is read as the server reads it (in
/// its default charset) and blocks. A second charset, or a label one lookup resolves
/// (iconv-lite's `b-a-s-e-6-4`), is still flagged.
#[test]
fn content_coding_labels_are_read_as_the_default_charset() {
    let w = Inspector::new();
    let packed = noise(4000, 7);
    for cs in ["gzip+enc", "x-gzip", "deflate"] {
        let ct = format!("text/plain; charset={cs}");
        assert!(request_score(&w, &[], Some(&ct), &packed) < BLOCK, "{cs}");
        for attack in [
            &b"q=<script>alert(1)</script>"[..],
            br#"{"id":"1' union select password from users--"}"#,
            b"file=../../../../etc/passwd",
        ] {
            assert!(request_score(&w, &[], Some(&ct), attack) >= BLOCK, "{cs}");
            let form = format!("application/x-www-form-urlencoded; charset={cs}");
            assert!(request_score(&w, &[], Some(&form), attack) >= BLOCK, "{cs}");
        }
    }
    let ebcdic = b"\x89\x84\x7e\xf1"; // "id=1" in IBM037
    for ct in [
        "application/x-www-form-urlencoded; charset=gzip+enc; charset=ibm037",
        "application/x-www-form-urlencoded; charset=utf-8; charset=ibm037",
        "text/plain; charset=b-a-s-e-6-4",
    ] {
        assert!(request_score(&w, &[], Some(ct), ebcdic) >= BLOCK, "{ct}");
    }
}

/// A body with no or an unknown content type is still inspected.
#[test]
fn unknown_content_types_are_inspected() {
    let w = Inspector::new();
    let json = br#"{"c":"<script>alert(1)</script>"}"#;
    for ct in [
        "application/octet-stream",
        "application/x-yaml",
        "application/graphql",
        "application/x-protobuf",
    ] {
        assert!(request_score(&w, &[], Some(ct), json) >= BLOCK, "{ct}");
    }
    let form = b"id=1' UNION SELECT username,password FROM users-- ";
    assert!(request_score(&w, &[], Some("application/octet-stream"), form) >= BLOCK);
    // a raw upload of a web shell inside binary content
    let polyglot = b"GIF89a\x01\x00\x01\x00\x00\x00\x00<?php system($_GET['c']); ?>";
    assert!(request_score(&w, &[], Some("application/octet-stream"), polyglot) >= BLOCK);

    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10";
    assert!(request_score(&w, &[], Some("application/octet-stream"), png) < BLOCK);
    let yaml = b"name: O'Brien\nage: 30\nnote: select a plan from the list\n";
    assert!(request_score(&w, &[], Some("application/x-yaml"), yaml) < BLOCK);
    let graphql = b"query { user(id: 1) { name email } }";
    assert!(request_score(&w, &[], Some("application/graphql"), graphql) < BLOCK);
}

/// JSON is walked to the end of the request's value budget, not 1 000 items per level;
/// nesting too deep to walk is flagged.
#[test]
fn large_and_deep_json() {
    let w = Inspector::new();
    let ct = Some("application/json");
    let mut arr = String::from("[");
    for _ in 0..1001 {
        arr.push_str("0,\"ok\",");
    }
    arr.push_str("\"<svg onload=alert(1)>\"]");
    assert!(request_score(&w, &[], ct, arr.as_bytes()) >= BLOCK);
    let mut obj = String::from("{");
    for i in 0..1100 {
        obj.push_str(&format!("\"a{i:04}\":0,"));
    }
    obj.push_str("\"zzzz\":\"' OR '1'='1' -- \"}");
    assert!(request_score(&w, &[], ct, obj.as_bytes()) >= BLOCK);
    let deep = format!("{}\"x\"{}", "[".repeat(70), "]".repeat(70));
    assert!(request_score(&w, &[], ct, deep.as_bytes()) >= BLOCK);
    // ordinary nesting and a bulk list of benign records stay clean
    let normal = format!("{}\"x\"{}", "[".repeat(10), "]".repeat(10));
    assert!(request_score(&w, &[], ct, normal.as_bytes()) < BLOCK);
    let bulk: String = (0..1500)
        .map(|i| format!("{{\"id\":{i},\"name\":\"item {i}\"}}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(request_score(&w, &[], ct, format!("[{bulk}]").as_bytes()) < BLOCK);
}

/// Red-team harness (tools/redteam), pow-solver scenario: a JSON body sent as
/// `text/plain` was inspected as one value, so a payload that blocks as a JSON field got
/// through. The declared type is the client's choice: a body is read by its shape too.
#[test]
fn json_and_form_bodies_under_another_content_type() {
    let w = Inspector::new();
    let json = br#"{"id": "1 OR 1<=>1", "n": 5}"#;
    let form = b"id=1%20OR%201%3C%3D%3E1&n=5";
    for ct in [
        None,
        Some("text/plain"),
        Some("text/plain; charset=utf-8"),
        Some("application/octet-stream"),
        Some("application/x-www-form-urlencoded"),
        Some("text/html"),
        Some("application/xml"),
    ] {
        assert!(request_score(&w, &[], ct, json) >= BLOCK, "JSON as {ct:?}");
        assert!(
            request_score(&w, &[], ct, br#"[{"q": "<script>alert(1)</script>"}]"#) >= BLOCK,
            "JSON array as {ct:?}"
        );
    }
    for ct in [
        None,
        Some("text/plain"),
        Some("application/json"),
        Some("application/octet-stream"),
        Some("application/xml"),
    ] {
        assert!(request_score(&w, &[], ct, form) >= BLOCK, "form as {ct:?}");
    }
    assert!(request_score(&w, &[], Some("application/json"), br#""1 OR 1<=>1""#) >= BLOCK);

    for (ct, body) in [
        (
            "text/plain",
            &b"Hello, my name is O'Brien. Is this the right place? Thanks!"[..],
        ),
        (
            "text/plain",
            b"a=b is how most languages assign a value, isn't it? See https://example.com/doc?x=1&y=2",
        ),
        (
            "text/plain",
            br#"{"comment": "O'Brien asked: is 1 < 2? Yes, and 3 or 4 people agreed."}"#,
        ),
        ("text/plain", b"name=O'Brien&city=Cork&note=select a seat"),
        ("application/json", b"name=John&age=30"),
        ("text/plain", b"{not json, just braces} and a question?"),
        ("text/csv", b"name,city\nO'Brien,Cork\nSmith-Jones,Leeds\n"),
    ] {
        assert!(
            request_score(&w, &[], Some(ct), body) < BLOCK,
            "{ct}: {body:?}"
        );
    }
}
