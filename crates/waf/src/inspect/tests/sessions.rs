//! Session fixation.

use crate::indicators::AttackClass::SessionFixation;
use crate::inspect::{HttpRequest, Inspector};

#[test]
fn session_fixation_needs_missing_or_foreign_referer() {
    let w = Inspector::new();
    let run = |referer: Option<&str>| {
        let mut headers = vec![("Host".to_string(), "shop.example.com".to_string())];
        if let Some(r) = referer {
            headers.push(("Referer".to_string(), r.to_string()));
        }
        w.inspect(&HttpRequest {
            path_and_query: "/login.php?JSESSIONID=74B0CB414BD77D17",
            headers: &headers,
            content_type: None,
            body: b"",
        })
        .findings
        .iter()
        .any(|f| f.class == SessionFixation && f.score >= 7.0)
    };
    assert!(run(None));
    assert!(run(Some("http://attacker.example.net/x")));
    assert!(!run(Some("https://shop.example.com/cart")));
}

/// What the victim's browser does with an attacker's link, form or frame is a
/// navigation: flagged with any fetch metadata, and without any (older browsers).
/// A page's own script or subresource carrying its `sessionId` (analytics beacons,
/// API calls, pixels) is not, whichever site it goes to.
#[test]
fn session_fixation_is_a_navigation_not_a_script_or_subresource_request() {
    let w = Inspector::new();
    let flagged = |url: &str, fetch: &[(&str, &str)], ct: Option<&str>, body: &str| {
        let mut headers = vec![
            ("Host".to_string(), "shop.example.com".to_string()),
            (
                "Referer".to_string(),
                "https://news.example.org/".to_string(),
            ),
        ];
        headers.extend(fetch.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        w.inspect(&HttpRequest {
            path_and_query: url,
            headers: &headers,
            content_type: ct,
            body: body.as_bytes(),
        })
        .findings
        .iter()
        .any(|f| f.class == SessionFixation && f.score >= 7.0)
    };
    let meta = |site, mode, dest| -> Vec<(&str, &str)> {
        vec![
            ("Sec-Fetch-Site", site),
            ("Sec-Fetch-Mode", mode),
            ("Sec-Fetch-Dest", dest),
        ]
    };
    let form = Some("application/x-www-form-urlencoded");
    let login = "sessionid=4F2A9C1D&user=a";
    // the attack: a link, an auto-submitted form, a frame, an embedded object
    for (fetch, url, ct, body) in [
        (
            meta("cross-site", "navigate", "document"),
            "/login?JSESSIONID=4F2A9C1D",
            None,
            "",
        ),
        (
            meta("none", "navigate", "document"),
            "/login?sessionid=4F2A9C1D",
            None,
            "",
        ),
        (
            meta("cross-site", "navigate", "iframe"),
            "/app?session_id=4F2A9C1D",
            None,
            "",
        ),
        (
            meta("cross-site", "navigate", "document"),
            "/login",
            form,
            login,
        ),
        (
            meta("cross-site", "no-cors", "object"),
            "/app?PHPSESSID=4F2A9C1D",
            None,
            "",
        ),
        (
            meta("cross-site", "no-cors", "fencedframe"),
            "/app?PHPSESSID=4F2A9C1D",
            None,
            "",
        ),
        (
            meta("cross-site", "nested-navigate", "iframe"),
            "/app?sessionid=1",
            None,
            "",
        ),
        (
            meta("cross-site", "websocket", "websocket"),
            "/ws?sessionid=1",
            None,
            "",
        ),
        // no fetch metadata (older browsers), or only part of it
        (vec![], "/login?session-id=4F2A9C1D", None, ""),
        (vec![], "/login", form, login),
        (
            vec![("Sec-Fetch-Mode", "cors")],
            "/login?sessionid=4F2A9C1D",
            None,
            "",
        ),
        (
            vec![("Sec-Fetch-Dest", "image")],
            "/login?sessionid=4F2A9C1D",
            None,
            "",
        ),
    ] {
        assert!(flagged(url, &fetch, ct, body), "{url} {fetch:?}");
    }
    // a page's own script or subresource, same site or not (shapes from recorded
    // browsing: an A/B-testing delivery call, a pixel, a fraud-check script, an
    // events API, a text/plain beacon)
    for (fetch, url, ct, body) in [
        (
            meta("cross-site", "cors", "empty"),
            "/rest/v1/delivery?client=shop&sessionId=6f1c0e2a9b7d4c3e8a5f1b2c3d4e5f60&version=2.6.1",
            Some("text/plain"),
            "{\"context\":{\"channel\":\"web\"}}",
        ),
        (
            meta("same-site", "no-cors", "image"),
            "/v1/rb?sessionid=8d2e6f40-11aa-4c3b-9e77-0a1b2c3d4e5f&t=1712345678",
            None,
            "",
        ),
        (
            meta("cross-site", "no-cors", "script"),
            "/fp/tags.js?org_id=abc123&session_id=c7a9e0d1b2f34a5b",
            None,
            "",
        ),
        (
            meta("same-origin", "cors", "empty"),
            "/api/events",
            Some("application/json"),
            "{\"session_id\":\"c7a9e0d1b2f34a5b\",\"event\":\"view\"}",
        ),
        (
            meta("cross-site", "no-cors", "empty"),
            "/collect",
            Some("text/plain;charset=UTF-8"),
            "session_id=c7a9e0d1b2f34a5b&event=scroll",
        ),
    ] {
        assert!(!flagged(url, &fetch, ct, body), "{url} {fetch:?}");
    }
}
