//! Reports a browser sends of its own accord: Content Security Policy violations.

use serde_json::{Map, Value};

/// The fields of a CSP violation report (`application/csp-report`, CSP Level 2 and 3).
const CSP_REPORT: &[&str] = &[
    "document-uri",
    "referrer",
    "blocked-uri",
    "violated-directive",
    "effective-directive",
    "original-policy",
    "disposition",
    "status-code",
    "script-sample",
    "source-file",
    "line-number",
    "column-number",
];

/// The body of a Reporting API `csp-violation` report (`application/reports+json`).
const CSP_VIOLATION: &[&str] = &[
    "documentURL",
    "referrer",
    "blockedURL",
    "effectiveDirective",
    "originalPolicy",
    "sourceFile",
    "sample",
    "disposition",
    "statusCode",
    "lineNumber",
    "columnNumber",
];

/// A Reporting API report around its body.
const REPORT: &[&str] = &["type", "age", "url", "user_agent", "body"];

/// Whether `body` is a CSP violation report and nothing else, as a browser sends it: with
/// `Content-Type: application/csp-report`, `{"csp-report": {…}}`; with
/// `application/reports+json`, a list of `csp-violation` reports. Every field is one of
/// the standard ones and holds a string, a number or null. Whoever sends a request picks
/// its type and fields, so this tells only that the request carries no field but a
/// report's: nothing an application would read as anything but a report.
pub(super) fn is_csp_report(content_type: Option<&str>, body: &[u8]) -> bool {
    let media = content_type.unwrap_or("").split(';').next().unwrap_or("");
    let media = media.trim().to_ascii_lowercase();
    let fields_only = |m: &Map<String, Value>, names: &[&str]| {
        m.iter().all(|(k, x)| {
            names.contains(&k.as_str())
                && matches!(x, Value::String(_) | Value::Number(_) | Value::Null)
        })
    };
    let report = |r: &Value| {
        r.as_object().is_some_and(|m| {
            m.get("type").and_then(Value::as_str) == Some("csp-violation")
                && (m.iter()).all(|(k, x)| match k.as_str() {
                    "body" => x.as_object().is_some_and(|b| fields_only(b, CSP_VIOLATION)),
                    _ => REPORT.contains(&k.as_str()) && !x.is_object() && !x.is_array(),
                })
        })
    };
    match media.as_str() {
        "application/csp-report" => match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(m)) => {
                m.len() == 1
                    && (m.get("csp-report").and_then(Value::as_object))
                        .is_some_and(|r| fields_only(r, CSP_REPORT))
            }
            _ => false,
        },
        "application/reports+json" => match serde_json::from_slice::<Value>(body) {
            Ok(Value::Array(a)) => !a.is_empty() && a.iter().all(report),
            _ => false,
        },
        _ => false,
    }
}
