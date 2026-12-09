//! The two body budgets, at the gateway's defaults: parameters (a form, JSON or XML body,
//! a multipart body's fields and names) are inspected whole up to 128 KiB and flagged
//! past it; text file content (a body that is a file, a multipart body's text files
//! together) is inspected up to a budget of its own, 64 KiB, and never flagged; binary
//! files are still searched whole for server code.

use pattern_guard_waf::{Finding, HttpRequest, InspectLimits, Inspection, Inspector};

const KIB: usize = 1024;

const SQLI: &str = "' UNION SELECT username,password FROM users--";
const XSS: &str = "<script>alert(document.cookie)</script>";

/// The caps `WafConfig::inspect_limits` sets at the gateway's defaults
/// (`inspect_body_bytes` = 128 KiB, `inspect_file_bytes` = 64 KiB; values may be as long
/// as the body).
fn gateway_default() -> InspectLimits {
    InspectLimits::default()
        .with_max_value_len(128 * KIB)
        .with_max_body_len(128 * KIB)
        .with_max_file_len(64 * KIB)
}

fn inspect(w: &Inspector, ct: Option<&str>, body: &[u8], limits: InspectLimits) -> Inspection {
    w.inspect_with(
        &HttpRequest {
            path_and_query: "/submit",
            headers: &[],
            content_type: ct,
            body,
        },
        limits,
    )
}

/// `n` bytes of harmless text.
fn pad(n: usize) -> String {
    let mut s = "padding text, ".repeat(n / 14 + 1);
    s.truncate(n);
    s
}

fn flagged(i: &Inspection) -> bool {
    i.findings
        .iter()
        .any(|f| f.indicators == ["inspection_limit"])
}

/// Found for what it is: a finding that blocks, other than `inspection_limit`.
fn found(i: &Inspection) -> bool {
    i.findings
        .iter()
        .any(|f| f.score >= 7.0 && f.indicators != ["inspection_limit"])
}

fn blocked(i: &Inspection) -> bool {
    i.findings.iter().any(|f| f.score >= 7.0)
}

fn json(before: usize, payload: &str, after: usize) -> String {
    format!(
        "{{\"pad\":\"{}\",\"q\":\"{payload}\",\"more\":\"{}\"}}",
        pad(before),
        pad(after)
    )
}

fn form(before: usize, payload: &str, after: usize) -> String {
    format!(
        "pad={}&q={}&more={}",
        pad(before),
        payload.replace(' ', "+"),
        pad(after)
    )
}

/// A multipart body of `parts`: (name, file name, content).
fn multipart(parts: &[(&str, Option<&str>, &str)]) -> String {
    let mut body = String::new();
    for (name, file, content) in parts {
        let disposition = match file {
            Some(f) => {
                format!("form-data; name=\"{name}\"; filename=\"{f}\"\r\nContent-Type: text/plain")
            }
            None => format!("form-data; name=\"{name}\""),
        };
        body.push_str(&format!(
            "--XyZ\r\nContent-Disposition: {disposition}\r\n\r\n{content}\r\n"
        ));
    }
    body.push_str("--XyZ--\r\n");
    body
}

const MULTIPART: Option<&str> = Some("multipart/form-data; boundary=XyZ");

/// A 100 KiB body of parameters is inspected whole: not flagged, and a payload past the
/// first 64 KiB is found for what it is.
#[test]
fn parameters_are_inspected_whole_up_to_128_kib() {
    let w = Inspector::new();
    let lim = gateway_default();
    for (ct, body) in [
        (Some("application/json"), json(100 * KIB, "hello", 0)),
        (
            Some("application/x-www-form-urlencoded"),
            form(100 * KIB, "hello", 0),
        ),
        // the content decides: JSON under a file's type is parameters
        (
            Some("application/octet-stream"),
            json(100 * KIB, "hello", 0),
        ),
    ] {
        let i = inspect(&w, ct, body.as_bytes(), lim);
        assert!(!blocked(&i), "{ct:?}: {:?}", i.findings);
    }
    for payload in [SQLI, XSS] {
        for (ct, body) in [
            (Some("application/json"), json(100 * KIB, payload, 0)),
            (
                Some("application/x-www-form-urlencoded"),
                form(100 * KIB, payload, 0),
            ),
            (Some("text/plain"), json(100 * KIB, payload, 0)),
            (None, form(70 * KIB, payload, 50 * KIB)),
        ] {
            assert!(body.len() <= 128 * KIB);
            let i = inspect(&w, ct, body.as_bytes(), lim);
            assert!(found(&i), "{ct:?}, {payload}: {:?}", i.findings);
            assert!(!flagged(&i), "{ct:?}, {payload}: {:?}", i.findings);
        }
    }
    // multipart fields and names count against the same 128 KiB
    let body = multipart(&[("pad", None, &pad(100 * KIB)), ("q", None, SQLI)]);
    let i = inspect(&w, MULTIPART, body.as_bytes(), lim);
    assert!(found(&i) && !flagged(&i), "{:?}", i.findings);
}

/// A body of parameters longer than 128 KiB is flagged (blocked), clean or not, and a
/// payload past the first 128 KiB is blocked at any place.
#[test]
fn parameters_past_128_kib_are_flagged() {
    let w = Inspector::new();
    let lim = gateway_default();
    for (ct, body) in [
        (Some("application/json"), json(200 * KIB, "hello", 0)),
        (
            Some("application/x-www-form-urlencoded"),
            form(200 * KIB, "hello", 0),
        ),
        (
            Some("application/octet-stream"),
            json(200 * KIB, "hello", 0),
        ),
        (MULTIPART, multipart(&[("pad", None, &pad(200 * KIB))])),
    ] {
        let i = inspect(&w, ct, body.as_bytes(), lim);
        assert!(flagged(&i), "{ct:?}: {:?}", i.findings);
        assert!(blocked(&i), "{ct:?}");
    }
    for payload in [SQLI, XSS] {
        for (before, after) in [
            (130 * KIB, 0),
            (128 * KIB - 20, KIB),
            (128 * KIB, 128 * KIB),
            (256 * KIB, 0),
        ] {
            for (ct, body) in [
                (Some("application/json"), json(before, payload, after)),
                (
                    Some("application/x-www-form-urlencoded"),
                    form(before, payload, after),
                ),
                (Some("text/plain"), form(before, payload, after)),
                (
                    MULTIPART,
                    multipart(&[
                        ("pad", None, &pad(before)),
                        ("q", None, payload),
                        ("more", None, &pad(after)),
                    ]),
                ),
            ] {
                let i = inspect(&w, ct, body.as_bytes(), lim);
                assert!(blocked(&i), "{ct:?}, {payload} after {before} bytes");
            }
        }
    }
}

/// A multipart upload's text file is inspected up to 64 KiB, the file budget, and the
/// rest isn't flagged; fields after it are inspected on the parameters' budget, which
/// file content doesn't count against.
#[test]
fn text_file_content_has_its_own_64_kib_budget() {
    let w = Inspector::new();
    let lim = gateway_default();
    let file = |at: usize, payload: &str| {
        let mut s = pad(at);
        s.push_str(payload);
        s.push_str(&pad(100 * KIB - s.len()));
        s
    };
    let upload = |content: &str, after: &str| {
        let body = multipart(&[
            ("doc", Some("notes.txt"), content),
            ("comment", None, after),
        ]);
        inspect(&w, MULTIPART, body.as_bytes(), lim)
    };
    let i = upload(&pad(100 * KIB), "Thanks, O'Brien");
    assert!(i.findings.is_empty(), "{:?}", i.findings);
    for payload in [SQLI, XSS] {
        // inside the first 64 KiB: found
        for at in [10 * KIB, 64 * KIB - payload.len()] {
            let i = upload(&file(at, payload), "Thanks");
            assert!(found(&i), "{payload} at {at}: {:?}", i.findings);
        }
        // past them: not inspected, and not flagged (files are stored, not parsed)
        let i = upload(&file(64 * KIB, payload), "Thanks");
        assert!(i.findings.is_empty(), "{payload}: {:?}", i.findings);
        // a field after the file is inspected
        let i = upload(&pad(100 * KIB), payload);
        assert!(found(&i), "{payload} after a file: {:?}", i.findings);
    }
    // 100 KiB of fields and 300 KiB of text files: within both budgets, not flagged
    let big = pad(100 * KIB);
    let body = multipart(&[
        ("a", Some("a.txt"), &big),
        ("note", None, &big),
        ("b", Some("b.txt"), &big),
        ("c", Some("c.txt"), &big),
    ]);
    let i = inspect(&w, MULTIPART, body.as_bytes(), lim);
    assert!(i.findings.is_empty(), "{:?}", i.findings);
}

/// A body that is a file (plain text, CSV, binary, with a file's type or none) has the
/// file budget too: its first 64 KiB are inspected, the rest isn't flagged, and binary
/// content is searched whole for server code, also between 64 and 128 KiB.
#[test]
fn a_body_that_is_a_file_has_the_file_budget() {
    let w = Inspector::new();
    let lim = gateway_default();
    let text = |at: usize| {
        let mut s = pad(at);
        s.push_str(XSS);
        s.push_str(&pad(100 * KIB - s.len()));
        s
    };
    for ct in [None, Some("text/plain"), Some("text/csv")] {
        let i = inspect(&w, ct, text(10 * KIB).as_bytes(), lim);
        assert!(found(&i), "{ct:?}: {:?}", i.findings);
        let i = inspect(&w, ct, text(64 * KIB).as_bytes(), lim);
        assert!(i.findings.is_empty(), "{ct:?}: {:?}", i.findings);
    }
    // binary content (a raw image upload): server code anywhere in it is found
    let binary = |len: usize, code_at: usize| {
        let mut b: Vec<u8> = (0..len as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let code = b"<?php system($_GET['c']); ?>";
        b[code_at..code_at + code.len()].copy_from_slice(code);
        b
    };
    let php = |f: &Finding| f.indicators == ["upload_embedded_php"];
    for ct in [None, Some("image/jpeg"), Some("application/octet-stream")] {
        for (len, at) in [
            (100 * KIB, 90 * KIB),
            (300 * KIB, 299 * KIB),
            (100 * KIB, KIB),
        ] {
            let i = inspect(&w, ct, &binary(len, at), lim);
            assert!(
                i.findings.iter().any(php),
                "{ct:?} {len} at {at}: {:?}",
                i.findings
            );
            assert!(!flagged(&i), "{ct:?} {len} at {at}");
        }
    }
}

/// Each budget is kept to on its own: a smaller file budget doesn't shrink the
/// parameters', and a larger one inspects more of a file (each file as far as a value).
#[test]
fn the_budgets_are_independent() {
    let w = Inspector::new();
    let file = |at: usize| {
        let mut s = pad(at);
        s.push_str(SQLI);
        s.push_str(&pad(100 * KIB - s.len()));
        multipart(&[("doc", Some("notes.txt"), &s)])
    };
    let small = gateway_default().with_max_file_len(4 * KIB);
    let i = inspect(&w, MULTIPART, file(5 * KIB).as_bytes(), small);
    assert!(i.findings.is_empty(), "{:?}", i.findings);
    let i = inspect(&w, MULTIPART, file(3 * KIB).as_bytes(), small);
    assert!(found(&i), "{:?}", i.findings);
    let body = json(100 * KIB, SQLI, 0);
    let i = inspect(&w, Some("application/json"), body.as_bytes(), small);
    assert!(found(&i) && !flagged(&i), "{:?}", i.findings);
    let large = gateway_default().with_max_file_len(256 * KIB);
    let i = inspect(&w, MULTIPART, file(90 * KIB).as_bytes(), large);
    assert!(found(&i), "{:?}", i.findings);
    let i = inspect(&w, MULTIPART, file(90 * KIB).as_bytes(), gateway_default());
    assert!(i.findings.is_empty(), "{:?}", i.findings);
}
