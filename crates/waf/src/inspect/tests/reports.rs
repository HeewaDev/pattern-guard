//! Browser reports: a CSP violation report names addresses the server never fetches.

use crate::indicators::AttackClass::{RemoteFileInclusion, Ssrf};
use crate::inspect::{HttpRequest, InspectLimits, Inspector};

fn ssrf_score(w: &Inspector, url: &str, ct: &str, body: &str, paranoia: u8) -> f64 {
    let limits = InspectLimits {
        paranoia,
        ..InspectLimits::default()
    };
    (w.inspect_with(
        &HttpRequest {
            path_and_query: url,
            headers: &[],
            content_type: Some(ct),
            body: body.as_bytes(),
        },
        limits,
    )
    .findings
    .iter())
    .filter(|f| matches!(f.class, Ssrf | RemoteFileInclusion))
    .map(|f| f.score)
    .fold(0.0, f64::max)
}

/// A report of a page's script probing local ports, or of a page opened from a
/// developer's machine: logged, not blocked (and blocked at paranoia 2).
#[test]
fn csp_reports_of_local_addresses_are_logged() {
    let w = Inspector::new();
    let report = |blocked: &str, document: &str| {
        format!(
            r#"{{"csp-report":{{"document-uri":"{document}","referrer":"","violated-directive":"connect-src","effective-directive":"connect-src","original-policy":"default-src 'self'; connect-src 'self' https:; report-uri /csp","disposition":"enforce","blocked-uri":"{blocked}","line-number":12,"column-number":345,"source-file":"https://cdn.example.com/fp.js","status-code":0,"script-sample":""}}}}"#
        )
    };
    let reports_json = |blocked: &str| {
        format!(
            r#"[{{"age":12,"type":"csp-violation","url":"https://shop.example.com/cart","user_agent":"Mozilla/5.0","body":{{"blockedURL":"{blocked}","disposition":"enforce","documentURL":"https://shop.example.com/cart","effectiveDirective":"connect-src","originalPolicy":"connect-src 'self'","referrer":"","sample":"","statusCode":200,"lineNumber":1,"columnNumber":2}}}}]"#
        )
    };
    for (ct, body) in [
        (
            "application/csp-report",
            report("wss://127.0.0.1:5939/", "https://shop.example.com/"),
        ),
        (
            "application/csp-report",
            report("ws://localhost:63342/", "https://shop.example.com/"),
        ),
        (
            "application/csp-report",
            report("https://cdn.example.com/a.js", "http://localhost:3000/"),
        ),
        (
            "application/csp-report",
            report("http://192.168.1.20:8080/", "https://shop.example.com/"),
        ),
        (
            "application/reports+json",
            reports_json("wss://127.0.0.1:3389/"),
        ),
    ] {
        let s = ssrf_score(&w, "/csp-report?id=1", ct, &body, 1);
        assert!((4.0..7.0).contains(&s), "{body}: {s}");
        assert!(
            ssrf_score(&w, "/csp-report?id=1", ct, &body, 2) >= 7.0,
            "{body}"
        );
    }
    // an address no browser writes, or the cloud metadata service: still blocked
    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://0x7f000001/",
        "http://2130706433/",
    ] {
        let body = report(blocked, "https://shop.example.com/");
        let s = ssrf_score(&w, "/csp-report", "application/csp-report", &body, 1);
        assert!(s >= 7.0, "{blocked}: {s}");
    }
}

/// An SSRF payload dressed as a report: a field no report has, a nested value, the
/// report beside other fields, a JSON content type, or a parameter of the report's URL.
#[test]
fn ssrf_dressed_as_a_csp_report_still_blocks() {
    let w = Inspector::new();
    let blocked = |url: &str, ct: &str, body: &str| ssrf_score(&w, url, ct, body, 1) >= 7.0;
    let csp = "application/csp-report";
    for (url, ct, body) in [
        // ordinary JSON and query parameters
        (
            "/api/preview",
            "application/json",
            r#"{"url":"http://10.0.0.5:8080/admin"}"#,
        ),
        (
            "/api/preview?url=http://127.0.0.1:6379/",
            "application/json",
            "{}",
        ),
        // the report's shape with a JSON type
        (
            "/api/preview",
            "application/json",
            r#"{"csp-report":{"blocked-uri":"http://10.0.0.5:8080/admin"}}"#,
        ),
        // a field no report has
        (
            "/api/preview",
            csp,
            r#"{"csp-report":{"blocked-uri":"x","url":"http://10.0.0.5:8080/admin"}}"#,
        ),
        // a field beside the report
        (
            "/api/preview",
            csp,
            r#"{"csp-report":{"blocked-uri":"x"},"url":"http://10.0.0.5:8080/admin"}"#,
        ),
        // a nested value in a report field
        (
            "/api/preview",
            csp,
            r#"{"csp-report":{"blocked-uri":{"href":"http://10.0.0.5:8080/admin"}}}"#,
        ),
        // the report's URL
        (
            "/fetch?target=http://10.0.0.5:8080/admin",
            csp,
            r#"{"csp-report":{"blocked-uri":"inline"}}"#,
        ),
        // a Reporting API list with another kind of report in it
        (
            "/reports",
            "application/reports+json",
            r#"[{"type":"webhook","url":"https://a.example","body":{"url":"http://10.0.0.5/"}}]"#,
        ),
        (
            "/reports",
            "application/reports+json",
            r#"[{"type":"csp-violation","body":{"blockedURL":"x"},"callback":"http://10.0.0.5/"}]"#,
        ),
    ] {
        assert!(blocked(url, ct, body), "{url} {body}");
    }
}
