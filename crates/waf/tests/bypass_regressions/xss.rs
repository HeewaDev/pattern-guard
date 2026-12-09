//! Script URIs as link targets, and XInclude.

use pattern_guard_waf::Inspector;

use crate::harness::*;

/// CRS 941220 / 941130 (development data): a script URI as a link target without a call's
/// parentheses (`<a href="vbscript:MsgBox 1">`, scored 3), and an XInclude element that
/// fetches a document (scored 5).
#[test]
fn script_uri_attributes_and_xinclude() {
    let w = Inspector::new();
    for attack in [
        "<a href=\"vbscript:MsgBox 1\">XSS</a>",
        "<form action='javascript:alert`1`'>",
        "<acp xmlns:xi=\"http://www.w3.org/2001/XInclude\"><xi:include href=\"http://evil.example/x\"/></acp>",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "Never put javascript: in an href",
        "<a href=\"https://example.com/javascript-guide\">guide</a>",
        "XInclude (xi:include) merges XML documents",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}
