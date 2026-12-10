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
    assert!(!run(Some("https://www.shop.example.com:8443/cart")));
    // a name that only ends like this host is another site
    assert!(run(Some("https://othershop.example.com/")));
    assert!(run(Some("https://evil.example/?shop.example.com")));
}

/// `/login;jsessionid=…`: the path parameter a Java servlet container reads its session
/// from, with another site's Referer. Without a Referer it is a bookmark, a shared link or
/// a crawler following a URL-rewritten link.
#[test]
fn session_fixation_through_a_path_parameter() {
    let w = Inspector::new();
    let with_referer = |url: &str, referer: bool| {
        let mut headers = vec![("Host".to_string(), "shop.example.com".to_string())];
        if referer {
            headers.push((
                "Referer".to_string(),
                "https://mail.example.net/".to_string(),
            ));
        }
        w.inspect(&HttpRequest {
            path_and_query: url,
            headers: &headers,
            content_type: None,
            body: b"",
        })
        .findings
        .iter()
        .any(|f| f.class == SessionFixation && f.score >= 7.0)
    };
    let flagged = |url: &str| with_referer(url, true);
    assert!(!with_referer("/login;jsessionid=5C1D8E0A77F3B2E9", false));
    assert!(with_referer("/login?jsessionid=5C1D8E0A77F3B2E9", false));
    assert!(flagged(
        "/login;jsessionid=5C1D8E0A77F3B2E94D6A1C0B3F2E8D71"
    ));
    assert!(flagged(
        "/app/login.jsp;JSESSIONID=5C1D8E0A77F3B2E94D6A1C0B3F2E8D71?next=/"
    ));
    assert!(flagged("/shop;foo=1;jsessionid=AB12/cart"));
    assert!(!flagged("/fp/tags.js;tracker=AB12?org=1"));
    assert!(!flagged("/products/a;b"));
}

/// The browser's own word that a request comes from a page of this site
/// (`Sec-Fetch-Site: same-origin` or `same-site`) is as good as a Referer of this site:
/// no page can set it. `cross-site` and `none` (a link opened from a mail client) stay
/// flagged.
#[test]
fn session_fixation_is_from_another_site() {
    let w = Inspector::new();
    let flagged = |site: &str, url: &str| {
        let headers = [
            ("Host".to_string(), "pay.example.com".to_string()),
            // what the gateway would see behind a proxy that rewrites Host
            (
                "Referer".to_string(),
                "https://www.example.com/basket".to_string(),
            ),
            ("Sec-Fetch-Site".to_string(), site.to_string()),
            ("Sec-Fetch-Mode".to_string(), "navigate".to_string()),
            ("Sec-Fetch-Dest".to_string(), "document".to_string()),
        ];
        w.inspect(&HttpRequest {
            path_and_query: url,
            headers: &headers,
            content_type: None,
            body: b"",
        })
        .findings
        .iter()
        .any(|f| f.class == SessionFixation && f.score >= 7.0)
    };
    for url in [
        "/checkout?sessionId=9b1e2c3d",
        "/login?PHPSESSID=9b1e2c3d4f",
    ] {
        assert!(!flagged("same-origin", url), "{url}");
        assert!(!flagged("same-site", url), "{url}");
        assert!(flagged("cross-site", url), "{url}");
        assert!(flagged("none", url), "{url}");
    }
}

/// A payment, chat or fraud-check widget that another site frames gets that page's id
/// as `sessionId` / `session_id`: logged, not blocked. A framework's own session name in
/// a frame, a generic one at the top level, and a generic one named like a cookie the
/// request carries (the application's own session cookie) still block.
#[test]
fn session_fixation_in_a_frame_another_site_embeds() {
    let w = Inspector::new();
    let score = |url: &str, dest: &str, cookie: Option<&str>| {
        let mut headers = vec![
            ("Host".to_string(), "widget.example.com".to_string()),
            (
                "Referer".to_string(),
                "https://store.example.net/".to_string(),
            ),
            ("Sec-Fetch-Site".to_string(), "cross-site".to_string()),
            ("Sec-Fetch-Mode".to_string(), "navigate".to_string()),
            ("Sec-Fetch-Dest".to_string(), dest.to_string()),
        ];
        if let Some(c) = cookie {
            headers.push(("Cookie".to_string(), c.to_string()));
        }
        (w.inspect(&HttpRequest {
            path_and_query: url,
            headers: &headers,
            content_type: None,
            body: b"",
        })
        .findings
        .iter())
        .filter(|f| f.class == SessionFixation)
        .map(|f| f.score)
        .fold(0.0, f64::max)
    };
    // widgets (made-up values in the shapes recorded)
    for url in [
        "/smart/buttons?style.layout=horizontal&sessionID=uid_1a2b3c4d5e_abcdefghijk&env=production",
        "/fp/top_fp.html?org_id=abc123de&session_id=0f9e8d7c6b5a49382716a5b4c3d2e1f0",
        "/payment/index.html?withretry=1&sessionId=k3j4h5g6f7d8s9a0q1w2e3r4",
        "/core?session-id=3_s_9f8e7d6c-5b4a-4321-8fed-cba987654321",
    ] {
        let s = score(url, "iframe", None);
        assert!((4.0..7.0).contains(&s), "{url}: {s}");
        assert!(score(url, "frame", Some("theme=dark")) < 7.0, "{url}");
    }
    // still blocked
    for (url, dest, cookie) in [
        ("/login?session_id=0f9e8d7c6b5a4938", "document", None),
        (
            "/login?sessionid=0f9e8d7c6b5a4938",
            "iframe",
            Some("lang=en; SessionId=x1"),
        ),
        ("/login?JSESSIONID=5C1D8E0A77F3B2E9", "iframe", None),
        ("/login;jsessionid=5C1D8E0A77F3B2E9", "iframe", None),
        ("/login?PHPSESSID=8sd7f6g5h4j3k2l1", "iframe", None),
        (
            "/login?ASP.NET_SessionId=abcdefghijklmnopqrstuvwx",
            "iframe",
            None,
        ),
        ("/login?CFID=1234&CFTOKEN=56789012", "iframe", None),
        // a framework's name counts whichever comes first
        (
            "/login?session_id=1&PHPSESSID=8sd7f6g5h4j3k2l1",
            "iframe",
            None,
        ),
    ] {
        assert!(score(url, dest, cookie) >= 7.0, "{url} {dest} {cookie:?}");
    }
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
            "/app?JSESSIONID=4F2A9C1D",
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
            "/app?phpsessid=1",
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
