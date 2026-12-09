//! The strict indicators, counted only at paranoia level 2.

use pattern_guard_waf::{HttpRequest, Inspector};

use crate::harness::*;

/// Paranoia level 2: the strict indicators count only there (CRS PL1 patterns real users
/// also send). Level 1, the default, leaves the same values below the block score.
#[test]
fn strict_indicators_need_paranoia_2() {
    use pattern_guard_waf::InspectLimits;
    let w = Inspector::new();
    let at = |level: u8, v: &str| {
        let req = HttpRequest {
            path_and_query: &format!("/p?x={}", v.replace(' ', "%20")),
            headers: &[],
            content_type: None,
            body: b"",
        };
        w.inspect_with(&req, InspectLimits::default().with_paranoia(level))
            .max_score()
    };
    for v in [
        "$a(1)",
        "$__['o'](5)",
        "[php]phpinfo();[/php]",
        "${cmd}",
        // a brace list (`{l,-lh}s`, which builds `ls -lhs`, blocks at level 1 as an
        // obfuscated command)
        "{id,name}",
        "x onabcdefgh=1",
        "window.location",
        "COALESCE(",
        "while(true);",
        "module.exports=",
        "cat<<<ifconfig",
        "opcache.jit=1255",
        "gunzip -c /var/log/sensitive_log_file.gz",
    ] {
        assert!(at(1, v) < BLOCK, "level 1: {v}");
        assert!(at(2, v) >= BLOCK, "level 2: {v}");
    }
    // prose stays below the block score at level 2 too
    for v in [
        "O'Brien",
        "time is money",
        "jQuery's $( selects elements",
        "while we wait",
    ] {
        assert!(at(2, v) < BLOCK, "level 2: {v}");
    }
}
