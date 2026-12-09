//! Touches that ban no one: what a browser fetches for a page, and the key in an
//! upload or on an exempted route.

use hyper::StatusCode;

use super::site::{decoy_gateway, html_from, read_decoys};
use crate::harness::{log_lines, send};

#[tokio::test]
async fn a_decoy_a_browser_fetches_for_a_page_is_logged_and_bans_no_one() {
    let dir = std::env::temp_dir().join(format!("pg_gw_decoy_page_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = decoy_gateway(&format!("[log]\ndecisions = \"{}\"", log.display())).await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, _, key, _) = read_decoys(&home.body);

    // `![](<hidden link>)` posted in a comment: every viewer's browser fetches the image,
    // with the viewer's cookies
    let image = [
        ("x-forwarded-for", "203.0.113.60"),
        ("cookie", "session=viewer"),
        (
            "accept",
            "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
        ),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ];
    let r = send(gw.addr, "GET", &link, &image, "").await;
    assert_eq!(r.status, StatusCode::OK, "forwarded: {}", r.body);
    // a link to `/?q=<key>` on another site, clicked; the hidden link sent in an email
    // and opened from the mail application; an old browser loading the image
    let clicked = [
        ("x-forwarded-for", "203.0.113.61"),
        ("accept", "text/html"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-user", "?1"),
    ];
    let from_mail = [
        ("x-forwarded-for", "203.0.113.62"),
        ("accept", "text/html"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-user", "?1"),
    ];
    let old_browser = [
        ("x-forwarded-for", "203.0.113.63"),
        (
            "accept",
            "image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
        ),
    ];
    for (path, h) in [
        (format!("/?q={key}"), &clicked[..]),
        (link.clone(), &from_mail[..]),
        (link.clone(), &old_browser[..]),
    ] {
        let r = send(gw.addr, "GET", &path, h, "").await;
        assert_eq!(r.status, StatusCode::OK, "{path} {h:?}");
    }
    // the link posted in Slack (its previewer fetches it), a link to it on another site
    // opened in an old Safari (a Referer from that site), an old iPhone following a
    // redirect to it (no Fetch Metadata, no Referer)
    let host = gw.addr.to_string();
    let previewed = [
        ("x-forwarded-for", "203.0.113.65"),
        (
            "user-agent",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        ),
    ];
    let referred_by = [
        ("x-forwarded-for", "203.0.113.66"),
        ("accept", "text/html"),
        ("referer", "https://forum.example/thread/7"),
    ];
    let old_iphone = [
        ("x-forwarded-for", "203.0.113.67"),
        ("accept", "text/html"),
        (
            "user-agent",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.6 Mobile/15E148 Safari/604.1",
        ),
    ];
    for h in [&previewed[..], &referred_by[..], &old_iphone[..]] {
        let r = send(gw.addr, "GET", &link, h, "").await;
        // forwarded, or challenged by the behavioural engine (a new client on an odd
        // path), never blocked
        let challenged = r.body.contains("challenge_required") || r.body.contains("var N=\"");
        assert!(
            r.status == StatusCode::OK || challenged,
            "{h:?}: {}",
            r.body
        );
    }
    // the key in the Referer (`<meta name=referrer content=unsafe-url>` on the attacker's
    // page) and in a cookie an attribution script filled from the landing URL: nothing
    let referred = [
        ("x-forwarded-for", "203.0.113.64"),
        ("referer", &format!("https://evil.example/{key}?k={key}")),
        ("cookie", &format!("utm_term={key}; session=viewer")),
    ];
    let r = send(gw.addr, "GET", "/products", &referred, "").await;
    assert_eq!(r.status, StatusCode::OK);
    // all of them keep browsing: no ban, no account or subnet mark
    for ip in [
        "203.0.113.60",
        "203.0.113.61",
        "203.0.113.62",
        "203.0.113.63",
    ] {
        let h = [("x-forwarded-for", ip), ("cookie", "session=viewer")];
        let r = send(gw.addr, "GET", "/products", &h, "").await;
        assert_eq!(r.status, StatusCode::OK, "{ip}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.6"), "{bans}");
    // logged, so they stay visible
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_decoy_touches_total{decoy=\"link\",result=\"logged\"} 6",
        "pattern_guard_decoy_touches_total{decoy=\"key\",result=\"logged\"} 1",
    ] {
        assert!(m.contains(line), "{line}: {m}");
    }
    assert!(!m.contains("result=\"banned\""), "{m}");
    let lines = log_lines(&log, 7).await;
    let logged: Vec<(String, String)> = (lines.iter())
        .flat_map(|v| {
            let action = v["pattern_guard"]["action"].as_str().unwrap().to_string();
            (v["pattern_guard"]["reasons"].as_array().unwrap().iter())
                .filter_map(|r| r.as_str())
                .filter(|r| r.starts_with("trap-log:decoy:"))
                .map(move |r| (action.clone(), r.to_string()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(logged.len(), 7, "{lines:?}");
    // not blocked (the behavioural engine may still delay a new client)
    assert!(logged.iter().all(|(a, _)| a != "block"), "{logged:?}");
    for want in [
        "trap-log:decoy:link (sec-fetch-site=same-origin)",
        "trap-log:decoy:key (sec-fetch-site=cross-site)",
        "trap-log:decoy:link (sec-fetch-user)",
        "trap-log:decoy:link (accept)",
        "trap-log:decoy:link (previewer)",
        "trap-log:decoy:link (referer)",
        "trap-log:decoy:link (old-safari)",
    ] {
        assert!(logged.iter().any(|(_, r)| r == want), "{want}: {logged:?}");
    }

    // the same link from curl or a script is a trap hit, also with a Referer from this
    // site (a crawling scanner's)
    let curl = [
        ("x-forwarded-for", "192.0.2.65"),
        ("accept", "*/*"),
        ("user-agent", "curl/8.5.0"),
    ];
    let referer = format!("http://{host}/");
    let crawler = [
        ("x-forwarded-for", "192.0.2.66"),
        ("referer", referer.as_str()),
    ];
    for h in [&curl[..], &crawler[..]] {
        let r = send(gw.addr, "GET", &link, h, "").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{h:?}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("192.0.2.65") && bans.contains("decoy link"),
        "{bans}"
    );
    assert!(bans.contains("192.0.2.66"), "{bans}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_key_in_an_upload_or_on_an_exempted_route_bans_no_one() {
    // the WAF off, so it doesn't judge the HTML in these uploads; the decoys still look
    let gw = decoy_gateway(
        "[waf]\nenabled = false\nexclude_paths = [\"/hooks/\"]\n[[rules]]\nname = \"editor\"\npath = \"/cms/\"\naction = \"skip_waf\"",
    )
    .await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let page = home.body.clone();
    let (_, _, key, field) = read_decoys(&page);
    assert!(page.contains(&key) && page.contains(&field));
    let from = |ip: &'static str, ct: &'static str| [("x-forwarded-for", ip), ("content-type", ct)];
    let quoted = serde_json::to_string(&page).unwrap();

    // a HAR file of the page, sent to a support form
    let har = format!(
        "{{\"log\":{{\"version\":\"1.2\",\"entries\":[{{\"request\":{{\"method\":\"GET\",\"url\":\"https://shop.example/\"}},\"response\":{{\"status\":200,\"content\":{{\"mimeType\":\"text/html\",\"text\":{quoted}}}}}}}]}}}}"
    );
    let r = send(
        gw.addr,
        "POST",
        "/support/har",
        &from("203.0.113.71", "application/json"),
        &har,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // the saved page uploaded as a file and pasted into the message
    let upload = format!(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"page.html\"\r\nContent-Type: text/html\r\n\r\n{page}\r\n--b\r\nContent-Disposition: form-data; name=\"message\"\r\n\r\n{page}\r\n--b--\r\n"
    );
    let mp = from("203.0.113.72", "multipart/form-data; boundary=b");
    let r = send(gw.addr, "POST", "/support/ticket", &mp, &upload).await;
    assert_eq!(r.status, StatusCode::OK);
    // an inline editor saving innerHTML, and a quote-reply of a post that shows the key
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let form = "application/x-www-form-urlencoded";
    let save = format!("title=Home&content={}", enc(&page));
    let r = send(
        gw.addr,
        "POST",
        "/pages/save",
        &from("203.0.113.73", form),
        &save,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let reply = format!("message={}", enc(&format!("> the key was {key}\nThanks!")));
    let r = send(
        gw.addr,
        "POST",
        "/forum/reply",
        &from("203.0.113.74", form),
        &reply,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // routes the operator exempted from payload inspection: a webhook, the editor (in
    // the body and the target)
    let hook = format!("token={key}&{field}=x");
    let r = send(
        gw.addr,
        "POST",
        "/hooks/billing",
        &from("203.0.113.75", form),
        &hook,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let edit = format!("/cms/edit?q={key}");
    let h = [("x-forwarded-for", "203.0.113.76")];
    let r = send(gw.addr, "GET", &edit, &h, "").await;
    assert_eq!(r.status, StatusCode::OK);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.7"), "{bans}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(!m.contains("pattern_guard_decoy_touches_total{"), "{m}");

    // the key as a value of its own elsewhere: a client that read the comment; first in
    // a JSON body, too
    let r = send(
        gw.addr,
        "POST",
        "/login",
        &from("192.0.2.77", form),
        &format!("user=admin&password={key}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let json = format!("{{\"api_key\":\"{key}\",\"limit\":10}}");
    let api = from("192.0.2.78", "application/json");
    let r = send(gw.addr, "POST", "/api/orders", &api, &json).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // ... and in a request header, also on the exempted routes
    for (path, ip) in [
        ("/hooks/billing", "192.0.2.79"),
        ("/cms/edit", "192.0.2.80"),
    ] {
        let h = [("x-forwarded-for", ip), ("x-api-key", key.as_str())];
        let r = send(gw.addr, "GET", path, &h, "").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    for ip in ["192.0.2.77", "192.0.2.78", "192.0.2.79", "192.0.2.80"] {
        assert!(bans.contains(ip), "{ip}: {bans}");
    }
    assert_eq!(bans.matches("decoy key").count(), 4, "{bans}");
}
