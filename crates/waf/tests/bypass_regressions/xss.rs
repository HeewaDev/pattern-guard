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

/// A function called through `Function.prototype` is the same call: `alert.call(null, 1)`,
/// `confirm.apply(null, [1])` and `prompt.bind(null)(1)` run what `alert(1)` runs, and are
/// scored as it is (GoTestWAF's REST and SOAP cases sent them in JSON and XML). Prose and
/// code that name these methods without calling a dialog are not.
#[test]
fn calls_through_call_apply_and_bind_count_as_calls() {
    let w = Inspector::new();
    for attack in [
        "alert(1)",
        "alert.call(null,1)",
        "confirm.call(null, 1)",
        "alert.apply(null, [1])",
        "prompt . apply ( null , ['x'] )",
        "alert.call( , \"XSS\");",
        "prompt.bind(null)(1)",
        "eval.call(window, 'x')",
        "x';confirm.call(null,1)//",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "Function.prototype.call and apply differ in how they take arguments",
        "please confirm your call with the bank",
        "fn.apply(this, args)",
        "alert the team, then call the customer",
        "an alert.call is logged when the pager fires",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}
