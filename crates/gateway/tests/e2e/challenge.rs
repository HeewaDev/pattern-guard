//! `[challenge]`: the proof-of-work round trip, challenged form posts, and automated
//! browsers.

use hyper::StatusCode;
use pattern_guard_gateway::intel::{IntelAction, IntelEntry};
use pattern_guard_gateway::ipnet::Cidr;
use sha2::{Digest, Sha256};

use crate::harness::{between, send, start_gateway, start_gateway_toml, start_upstream};

#[tokio::test]
async fn proof_of_work_challenge_round_trip() {
    let gw = start_gateway("").await;
    gw.state.learned.intel.add(
        Cidr::parse("192.0.2.60").unwrap(),
        IntelEntry {
            action: IntelAction::Challenge,
            source: "test".into(),
            reason: "suspicious".into(),
            expires: None,
        },
    );
    let xff = ("x-forwarded-for", "192.0.2.60");
    let html = ("accept", "text/html");
    let page = send(gw.addr, "GET", "/shop?item=1", &[xff, html], "").await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.body.contains("not a bot"));
    // API clients get JSON instead of a page
    let api = send(gw.addr, "GET", "/shop", &[xff], "").await;
    assert!(api.body.contains("challenge_required"));

    let vars = &page.body[page.body.find("var N=").unwrap()..];
    let nonce = between(vars, "var N=\"", "\"");
    let e = between(vars, ",E=", ",");
    let d: u32 = between(vars, ",D=", ",").parse().unwrap();
    let s = between(vars, ",S=\"", "\"");
    let counter = (0u64..)
        .find(|c| {
            let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
            pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
        })
        .unwrap();
    let verify = format!(
        "/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&r=%2Fshop%3Fitem%3D1"
    );
    let v = send(gw.addr, "GET", &verify, &[xff], "").await;
    assert_eq!(v.status, StatusCode::FOUND);
    assert_eq!(v.headers.get("location").unwrap(), "/shop?item=1");
    let cookie = v
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let ok = send(
        gw.addr,
        "GET",
        "/shop?item=1",
        &[xff, html, ("cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    // the cookie is bound to the IP it was issued for
    let other = send(
        gw.addr,
        "GET",
        "/shop",
        &[("x-forwarded-for", "192.0.2.61"), ("cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(
        other.status,
        StatusCode::OK,
        "other IP isn't flagged, so passes anyway"
    );
    gw.state.learned.intel.add(
        Cidr::parse("192.0.2.61").unwrap(),
        IntelEntry {
            action: IntelAction::Challenge,
            source: "test".into(),
            reason: "x".into(),
            expires: None,
        },
    );
    let other = send(
        gw.addr,
        "GET",
        "/shop",
        &[("x-forwarded-for", "192.0.2.61"), ("cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(
        other.status,
        StatusCode::FORBIDDEN,
        "stolen cookie doesn't work from another IP"
    );
    // forged solution is rejected
    let bad = send(
        gw.addr,
        "GET",
        &verify.replace(&format!("s={s}"), "s=00ff"),
        &[xff],
        "",
    )
    .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
}

/// A browser form POST that meets a challenge can continue: same-origin forms are sent
/// again after the proof of work, cross-site ones never are (that would defeat CSRF
/// protection), and API clients keep the JSON answer.
#[tokio::test]
async fn challenged_form_posts_can_continue() {
    let gw = start_gateway(
        r#"
[[rules]]
name = "challenge logins"
path = "/signin"
methods = ["POST"]
action = "challenge"
"#,
    )
    .await;
    let xff = ("x-forwarded-for", "203.0.113.77");
    let html = ("accept", "text/html");
    let form = ("content-type", "application/x-www-form-urlencoded");
    let body = "user=anna&pass=p%40ss&note=Tom+%26+Jerry+%3C3";

    let page = send(
        gw.addr,
        "POST",
        "/signin?ok=1",
        &[xff, html, form, ("sec-fetch-site", "same-origin")],
        body,
    )
    .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.body.contains("id=\"pg-resubmit\""), "{}", page.body);
    assert!(page.body.contains("name=\"user\" value=\"anna\""));
    assert!(
        page.body
            .contains("name=\"note\" value=\"Tom &amp; Jerry &lt;3\"")
    );

    // solve it the way the page does, then fetch the cookie with j=1
    let vars = &page.body[page.body.find("var N=").unwrap()..];
    let nonce = between(vars, "var N=\"", "\"");
    let e = between(vars, ",E=", ",");
    let d: u32 = between(vars, ",D=", ",").parse().unwrap();
    let s = between(vars, ",S=\"", "\"");
    let counter = (0u64..)
        .find(|c| {
            let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
            pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
        })
        .unwrap();
    let verify = format!("/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&j=1");
    let v = send(gw.addr, "GET", &verify, &[xff], "").await;
    assert_eq!(v.status, StatusCode::NO_CONTENT);
    assert!(v.headers.get("location").is_none());
    let cookie = v
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // the re-sent form now reaches the application
    let resent = send(
        gw.addr,
        "POST",
        "/signin?ok=1",
        &[xff, html, form, ("cookie", &cookie)],
        body,
    )
    .await;
    assert_eq!(resent.status, StatusCode::OK, "{}", resent.body);

    // a cross-site POST gets the page but nothing to re-send
    let cross = send(
        gw.addr,
        "POST",
        "/signin",
        &[
            ("x-forwarded-for", "203.0.113.78"),
            html,
            form,
            ("sec-fetch-site", "cross-site"),
        ],
        body,
    )
    .await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
    assert!(cross.body.contains("not a bot") && !cross.body.contains("id=\"pg-resubmit\""));

    // API clients keep the JSON answer
    let api = send(
        gw.addr,
        "POST",
        "/signin",
        &[("x-forwarded-for", "203.0.113.79"), form],
        body,
    )
    .await;
    assert!(api.body.contains("challenge_required"));
}

#[tokio::test]
async fn automated_browsers_fail_the_challenge() {
    for (extra, accepted_with_webdriver) in [
        ("", false),
        ("[challenge]\nreject_automation = false\n", true),
    ] {
        // start_gateway_for sets [challenge] difficulty; a second [challenge] table would
        // clash, so the key goes through the state's config instead
        let gw = if extra.is_empty() {
            start_gateway("").await
        } else {
            let up = start_upstream().await;
            let toml = format!(
                "upstream = \"http://{up}\"\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n{extra}difficulty = 8\n"
            );
            start_gateway_toml(&toml).await
        };
        gw.state.learned.intel.add(
            Cidr::parse("192.0.2.61").unwrap(),
            IntelEntry {
                action: IntelAction::Challenge,
                source: "test".into(),
                reason: "suspicious".into(),
                expires: None,
            },
        );
        let xff = ("x-forwarded-for", "192.0.2.61");
        let page = send(gw.addr, "GET", "/shop", &[xff, ("accept", "text/html")], "").await;
        assert!(
            page.body.contains("navigator.webdriver"),
            "the page reports it"
        );
        let vars = &page.body[page.body.find("var N=").unwrap()..];
        let nonce = between(vars, "var N=\"", "\"");
        let e = between(vars, ",E=", ",");
        let d: u32 = between(vars, ",D=", ",").parse().unwrap();
        let s = between(vars, ",S=\"", "\"");
        let counter = (0u64..)
            .find(|c| {
                let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
                pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
            })
            .unwrap();
        let verify = |w: &str| {
            format!(
                "/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&w={w}&r=%2Fshop"
            )
        };
        // a valid solution from a browser that says it is automated
        let r = send(gw.addr, "GET", &verify("1"), &[xff], "").await;
        if accepted_with_webdriver {
            assert_eq!(r.status, StatusCode::FOUND, "reject_automation = false");
        } else {
            assert_eq!(r.status, StatusCode::FORBIDDEN);
            assert!(r.headers.get("set-cookie").is_none());
            let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
            assert!(
                m.contains("pattern_guard_challenges_automation_total 1"),
                "{m}"
            );
            // the same solution without it passes
            let r = send(gw.addr, "GET", &verify("0"), &[xff], "").await;
            assert_eq!(r.status, StatusCode::FOUND);
        }
    }
}
