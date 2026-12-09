//! Where decoys go (and where not): pages, robots.txt, and answers left untouched.

use hyper::StatusCode;

use super::site::{
    SITE_HOME, decoy_gateway, html_from, read_decoys, start_site, tag_around, visible_links,
};
use crate::harness::{between, send, start_gateway_for};

#[tokio::test]
async fn decoys_are_injected_and_normal_browsing_never_touches_them() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("203.0.113.70"), "").await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(home.body.len() > SITE_HOME.len(), "{}", home.body);
    assert_eq!(
        home.headers["content-length"],
        home.body.len().to_string().as_str()
    );
    let (link, endpoint, key, field) = read_decoys(&home.body);
    let link_tag = tag_around(
        &home.body,
        home.body.find(" rel=\"nofollow\"").unwrap(),
        "<a ",
    );
    for attr in [" hidden", " aria-hidden=\"true\"", " tabindex=\"-1\""] {
        assert!(link_tag.contains(attr), "{link_tag}");
    }
    let field_tag = tag_around(
        &home.body,
        home.body.find(" autocomplete=\"off\"").unwrap(),
        "<input ",
    );
    for attr in [" hidden", " aria-hidden=\"true\"", " form=\""] {
        assert!(field_tag.contains(attr), "{field_tag}");
    }
    assert!(!home.body.contains("<script") && !home.body.contains("style="));
    // the field is in the POST form only
    let post_form = between(&home.body, "<form method=\"post\"", "</form>");
    assert!(post_form.contains(&field));
    assert!(!between(&home.body, "<form action=\"/search\"", "</form>").contains(&field));

    // a person browsing: the links they see, the forms as a browser submits them (the
    // honeypot field names another form, so it isn't sent), the search, robots.txt
    let me = html_from("203.0.113.70");
    let mut pages = vec![home.body.clone()];
    for path in visible_links(&home.body) {
        let r = send(gw.addr, "GET", &path, &me, "").await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        for next in visible_links(&r.body) {
            assert_eq!(
                send(gw.addr, "GET", &next, &me, "").await.status,
                StatusCode::OK
            );
        }
        pages.push(r.body);
    }
    let form = [
        ("accept", "text/html"),
        ("x-forwarded-for", "203.0.113.70"),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let sent = send(
        gw.addr,
        "POST",
        "/contact",
        &form,
        "email=o%27brien%40example.com&message=Hello%21",
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK);
    for path in [
        "/search?q=coffee+grinder",
        "/robots.txt",
        "/api/items",
        "/about",
    ] {
        assert_eq!(
            send(gw.addr, "GET", path, &me, "").await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.70"), "{bans}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(!m.contains("pattern_guard_decoy_touches_total{"), "{m}");
    assert!(m.contains("pattern_guard_decoys_injected_total{response=\"html\"}"));
    // every page got the same decoys (one deployment)
    for p in &pages {
        assert!(p.contains(&link), "{p}");
    }
    assert!(!endpoint.is_empty() && !key.is_empty());
}

#[tokio::test]
async fn robots_txt_lists_the_decoys_or_is_served() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, endpoint, _, _) = read_decoys(&home.body);
    // asked for gzip: the gateway fetches it uncompressed so the lines can be added
    let r = send(
        gw.addr,
        "GET",
        "/robots.txt",
        &[("accept-encoding", "gzip")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("content-encoding").is_none());
    assert!(r.body.starts_with("User-agent: *\n"), "{}", r.body);
    assert!(r.body.contains("Disallow: /private/\n"));
    assert!(r.body.contains(&format!("Disallow: {link}\n")));
    assert!(r.body.contains(&format!("Disallow: {endpoint}\n")));
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    let only_robots: Vec<&str> = r
        .body
        .lines()
        .filter_map(|l| l.strip_prefix("Disallow: "))
        .filter(|p| *p != "/private/" && *p != link && *p != endpoint)
        .collect();
    assert_eq!(only_robots.len(), 2, "{}", r.body);
    // the application has none: a minimal one
    let r = send(gw.addr, "GET", "/robots.txt", &[("x-robots", "none")], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert!(
        r.body.starts_with("User-agent: *\nDisallow: "),
        "{}",
        r.body
    );
    assert!(!r.body.contains("Not found"));
    // a crawler that ignores robots.txt
    let r = send(
        gw.addr,
        "GET",
        only_robots[0],
        &[("x-forwarded-for", "198.51.100.97")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("198.51.100.97") && bans.contains("decoy robots"),
        "{bans}"
    );
}

#[tokio::test]
async fn compressed_large_streamed_and_api_responses_are_untouched() {
    let gw = decoy_gateway("").await;
    let html = [("accept", "text/html")];
    let r = send(gw.addr, "GET", "/gz", &[("accept-encoding", "gzip")], "").await;
    assert_eq!(r.headers["content-encoding"], "gzip");
    assert!(!r.body.contains("hidden"), "{}", r.body);
    let r = send(gw.addr, "GET", "/big", &html, "").await;
    assert_eq!(r.body.len(), "<!doctype html><body></body>".len() + 10_000);
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    let r = send(gw.addr, "GET", "/stream", &html, "").await;
    assert_eq!(
        r.body.len(),
        "<!doctype html><body></body>".len() + 6000,
        "streamed on"
    );
    assert!(!r.body.contains("hidden"));
    let r = send(gw.addr, "GET", "/api/items", &[], "").await;
    assert_eq!(r.body, "{\"items\":[\"</body>\"]}");
    // a short streamed page is complete within the cap: it gets the decoys and a length
    let r = send(gw.addr, "GET", "/stream-small", &html, "").await;
    assert!(r.body.contains(" rel=\"nofollow\""), "{}", r.body);
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    // without [deception], nothing changes
    let plain = start_gateway_for(start_site().await, "").await;
    let r = send(plain.addr, "GET", "/", &html, "").await;
    assert_eq!(r.body, SITE_HOME);
    let r = send(plain.addr, "GET", "/robots.txt", &[], "").await;
    assert_eq!(r.body, "User-agent: *\nDisallow: /private/\n");
}
