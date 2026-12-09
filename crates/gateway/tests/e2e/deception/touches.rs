//! Touches that ban: the hidden link, the key, the endpoint, the honeypot field, and
//! the account and subnet marks they leave.

use hyper::StatusCode;

use super::site::{decoy_gateway, html_from, read_decoys};
use crate::harness::send;

#[tokio::test]
async fn touching_a_decoy_bans_the_ip_and_account_and_challenges_the_subnet() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, endpoint, key, _) = read_decoys(&home.body);

    // an agent following the hidden link with its token
    let agent = [
        ("accept", "text/html"),
        ("x-forwarded-for", "203.0.113.80"),
        ("authorization", "Bearer agent-token"),
    ];
    let r = send(gw.addr, "GET", &link, &agent, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Access denied"), "{}", r.body);
    assert_eq!(
        send(gw.addr, "GET", "/products", &agent, "").await.status,
        StatusCode::FORBIDDEN
    );
    // the same token from another address is blocked too
    let moved = [
        ("x-forwarded-for", "198.51.100.80"),
        ("authorization", "Bearer agent-token"),
    ];
    let r = send(gw.addr, "GET", "/account", &moved, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("\"blocked\""), "{}", r.body);
    // a neighbour in the /24 is challenged, not blocked; a stranger is let through
    let r = send(gw.addr, "GET", "/products", &html_from("203.0.113.81"), "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("var N=\""), "the proof-of-work page");
    let r = send(
        gw.addr,
        "GET",
        "/api/items",
        &[("x-forwarded-for", "203.0.113.82")],
        "",
    )
    .await;
    assert!(r.body.contains("challenge_required"), "{}", r.body);
    assert_eq!(
        send(gw.addr, "GET", "/products", &html_from("198.51.100.81"), "")
            .await
            .status,
        StatusCode::OK
    );
    // the key from the comment, the endpoint it names
    let r = send(
        gw.addr,
        "GET",
        "/api/items",
        &[("x-forwarded-for", "192.0.2.90"), ("x-api-key", &key)],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        gw.addr,
        "GET",
        &endpoint,
        &[("x-forwarded-for", "192.0.2.91")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    for (ip, why) in [
        ("203.0.113.80", "decoy link"),
        ("192.0.2.90", "decoy key"),
        ("192.0.2.91", "decoy endpoint"),
    ] {
        assert!(
            bans.contains(ip) && bans.contains(why),
            "{ip} {why}: {bans}"
        );
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_decoy_touches_total{decoy=\"link\",result=\"banned\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_blocked_total{layer=\"trap\"} 3"),
        "{m}"
    );
    // an unban (a mistake) lifts the account and subnet marks that client left
    let r = send(gw.admin, "POST", "/bans/unban?ip=203.0.113.80", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        send(gw.addr, "GET", "/account", &moved, "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.addr, "GET", "/products", &html_from("203.0.113.81"), "")
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_filled_honeypot_field_bans_even_in_detect_mode_but_is_enforced_only_in_prevent() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (_, _, _, field) = read_decoys(&home.body);
    let form = |ip: &'static str| {
        [
            ("x-forwarded-for", ip),
            ("content-type", "application/x-www-form-urlencoded"),
        ]
    };
    // sent empty (an old browser that ignores the `form` attribute): not a touch
    let r = send(
        gw.addr,
        "POST",
        "/contact",
        &form("203.0.113.90"),
        &format!("email=a%40b.example&{field}="),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // filled in by a form-filling bot
    let r = send(
        gw.addr,
        "POST",
        "/contact",
        &form("198.51.100.95"),
        &format!("email=a%40b.example&{field}=https%3A%2F%2Fspam.example"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(
            gw.addr,
            "GET",
            "/",
            &[("x-forwarded-for", "198.51.100.95")],
            ""
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let detect = decoy_gateway("mode = \"detect\"").await;
    let home = send(detect.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    assert!(
        home.body.contains(" rel=\"nofollow\""),
        "injected in detect mode too"
    );
    let (_, _, _, field) = read_decoys(&home.body);
    let r = send(
        detect.addr,
        "POST",
        "/contact",
        &form("198.51.100.96"),
        &format!("{field}=spam"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    let bans = send(detect.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("198.51.100.96") && bans.contains("decoy field"),
        "{bans}"
    );
}

#[tokio::test]
async fn a_cookie_session_is_banned_only_when_its_client_sent_the_key() {
    let gw = decoy_gateway(
        "[[operations]]\nname = \"cart\"\npath = \"/cart\"\naccount = \"cookie:session\"",
    )
    .await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, _, key, _) = read_decoys(&home.body);
    // a script that follows the hidden link with a session cookie: banned by IP only
    // (a third party could have made a browser fetch that link)
    let followed = [
        ("x-forwarded-for", "192.0.2.90"),
        ("cookie", "session=linked"),
    ];
    let r = send(gw.addr, "GET", &link, &followed, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // one that sends the key in a header with its session: no page can add that header
    // without a preflight, so the session is banned from every address
    let sent = [
        ("x-forwarded-for", "192.0.2.91"),
        ("cookie", "session=sent-key"),
        ("x-api-key", key.as_str()),
    ];
    let r = send(gw.addr, "GET", "/api/items", &sent, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let elsewhere =
        |session: &'static str| [("x-forwarded-for", "198.51.100.92"), ("cookie", session)];
    let r = send(gw.addr, "GET", "/cart", &elsewhere("session=sent-key"), "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = send(gw.addr, "GET", "/cart", &elsewhere("session=linked"), "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}
