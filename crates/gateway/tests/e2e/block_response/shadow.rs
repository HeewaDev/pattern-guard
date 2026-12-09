//! `shadow` mode: blocked requests answered by a sandbox, without credentials or the
//! origin secret, capped and timed out.

use std::time::Duration;

use hyper::StatusCode;

use super::XSS;
use super::sandbox::start_sandbox;
use crate::harness::{send, start_gateway};

#[tokio::test]
async fn shadow_mode_sends_blocks_to_the_sandbox() {
    let sandbox = start_sandbox().await;
    let identities = "[[operations]]\nname = \"api\"\npath = \"/api/\"\naccount = \"header:x-api-token\"\n[[operations]]\nname = \"keys\"\npath = \"/keys/\"\naccount = \"query:api_key\"\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n";
    let gw = start_gateway(&format!(
        "{identities}[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\n"
    ))
    .await;
    let r = send(gw.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.starts_with("sandbox GET /s?q="), "{}", r.body);
    // no cache may keep the honeypot's page, and its session cookie never replaces the
    // real one of a person blocked by mistake
    assert_eq!(r.headers["cache-control"], "no-store");
    for h in [
        "expires",
        "etag",
        "last-modified",
        "surrogate-control",
        "cdn-cache-control",
        "vary",
        "set-cookie",
    ] {
        assert!(!r.headers.contains_key(h), "{h}: {:?}", r.headers);
    }
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    // someone blocked by mistake doesn't hand their session or keys to the honeypot
    let creds = [
        ("x-forwarded-for", "198.51.100.41"),
        ("cookie", "session=real"),
        ("authorization", "Bearer real-token"),
        ("x-api-token", "real-key"),
        ("x-auth-token", "real-auth"),
    ];
    let target = format!("/s{XSS}&api_key=real-query-key&x=1");
    let r = send(gw.addr, "GET", &target, &creds, "").await;
    assert!(
        r.body
            .ends_with("&x=1 cookie=- authorization=- x-api-token=- x-auth-token=-"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("real-query-key"), "{}", r.body);
    // a blocked login never reaches it: its body holds the password
    let form = [
        ("x-forwarded-for", "198.51.100.42"),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let login = "username=bob&password=%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let r = send(gw.addr, "POST", "/login", &form, login).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    // shadow_forward_credentials = true: all of it goes, and the sandbox's cookie comes back
    let forwarding = start_gateway(&format!(
        "{identities}[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\nshadow_forward_credentials = true\n"
    ))
    .await;
    let r = send(forwarding.addr, "GET", &target, &creds, "").await;
    assert!(
        r.body.ends_with(
            "api_key=real-query-key&x=1 cookie=session=real authorization=Bearer real-token x-api-token=real-key x-auth-token=real-auth"
        ),
        "{}",
        r.body
    );
    assert!(r.headers.contains_key("set-cookie"));
    assert_eq!(r.headers["cache-control"], "no-store");
    let r = send(forwarding.addr, "POST", "/login", &form, login).await;
    assert!(r.body.starts_with("sandbox POST /login"), "{}", r.body);
    let r = send(
        gw.addr,
        "GET",
        "/fine",
        &[("x-forwarded-for", "198.51.100.40")],
        "",
    )
    .await;
    assert!(
        r.body.starts_with("upstream GET /fine"),
        "clean traffic goes to the app"
    );
    // no sandbox, or one that is down: fake_success
    let down = start_gateway(
        "[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://127.0.0.1:1\"\n",
    )
    .await;
    let r = send(down.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    let none = start_gateway("[block_response]\nmode = \"shadow\"\n").await;
    let r = send(none.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    let m = send(down.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"fake_success\"} 1"),
        "{m}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_block_responses_total{mode=\"shadow\"} 2",
        "pattern_guard_block_responses_total{mode=\"fake_success\"} 1",
        "pattern_guard_shadow_active 0",
    ] {
        assert!(m.contains(line), "{line}: {m}");
    }
}

#[tokio::test]
async fn the_origin_secret_never_reaches_the_shadow_sandbox() {
    let sandbox = start_sandbox().await;
    let secret = "0123456789abcdef0123456789abcdef";
    let gw = start_gateway(&format!(
        "[origin_auth]\nenabled = true\nsecret = \"{secret}\"\n[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\nshadow_forward_credentials = true\n"
    ))
    .await;
    // a blocked request goes to the sandbox without the secret, even when the client's
    // credentials are forwarded to it
    let r = send(gw.addr, "GET", &format!("/echo-origin{XSS}"), &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "sandbox origin=-");
    // an allowed one still gets it at the application
    let r = send(gw.addr, "GET", "/echo-origin", &[], "").await;
    assert_eq!(r.body, format!("origin={secret}"));
}

#[tokio::test]
async fn a_shadow_sandbox_is_capped_and_cannot_hold_a_request() {
    let sandbox = start_sandbox().await;
    let gw = start_gateway(&format!(
        "[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\nshadow_max = 1\nshadow_timeout_secs = 0.5\n"
    ))
    .await;
    let timed = |path: &'static str, ip: &'static str, wait_ms: u64| async move {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let started = std::time::Instant::now();
        let h = [("x-forwarded-for", ip), ("accept", "application/json")];
        let r = send(gw.addr, "GET", &format!("{path}{XSS}"), &h, "").await;
        (started.elapsed(), r.status, r.body)
    };
    let metric = |name: &'static str| async move {
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        let line = m.lines().find(|l| l.starts_with(name)).map(str::to_string);
        line.and_then(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    // a sandbox that never answers holds the only slot until the timeout: fake_success;
    // a block meanwhile gets fake_success at once (it keeps the deception, costs nothing)
    let (hung, over) = tokio::join!(
        timed("/hang", "198.51.100.60", 0),
        timed("/s", "198.51.100.61", 150)
    );
    assert!(hung.0 >= Duration::from_millis(450), "{hung:?}");
    assert!(hung.0 < Duration::from_secs(3), "bounded: {hung:?}");
    assert_eq!((hung.1, hung.2.as_str()), (StatusCode::OK, "{}"));
    assert!(over.0 < Duration::from_millis(300), "{over:?}");
    assert_eq!((over.1, over.2.as_str()), (StatusCode::OK, "{}"));
    // the slot is given back
    let again = timed("/s", "198.51.100.62", 0).await;
    assert!(again.2.starts_with("sandbox GET /s?q="), "{}", again.2);
    // a sandbox that hangs halfway through its body, with a length or chunked, or sends
    // too much: the client never sees a page cut short, it gets fake_success
    for (path, ip) in [
        ("/stall", "198.51.100.63"),
        ("/stall-chunked", "198.51.100.64"),
        ("/huge", "198.51.100.65"),
    ] {
        let (took, status, body) = timed(path, ip, 0).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "{}"), "{path}");
        assert!(took < Duration::from_secs(3), "{path}: {took:?}");
    }
    let (_, status, body) = timed("/big", "198.51.100.66", 0).await;
    assert_eq!((status, body.len()), (StatusCode::OK, 400 * 1024));
    // a client that stops reading a large answer doesn't keep the slot
    let shadowed = metric("pattern_guard_block_responses_total{mode=\"shadow\"}").await;
    let mut slow = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let request = format!(
        "GET /big{XSS} HTTP/1.1\r\nhost: x\r\nx-forwarded-for: 198.51.100.67\r\naccept: application/json\r\n\r\n"
    );
    tokio::io::AsyncWriteExt::write_all(&mut slow, request.as_bytes())
        .await
        .unwrap();
    let mut answered = false;
    for _ in 0..300 {
        if metric("pattern_guard_block_responses_total{mode=\"shadow\"}").await > shadowed {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(answered, "the slow reader's request was answered");
    assert_eq!(metric("pattern_guard_shadow_active").await, 0);
    let next = timed("/s", "198.51.100.68", 0).await;
    assert!(next.2.starts_with("sandbox GET /s?q="), "{}", next.2);
    drop(slow);
    assert_eq!(
        metric("pattern_guard_block_responses_total{mode=\"fake_success\"}").await,
        5
    );
    assert_eq!(
        metric("pattern_guard_block_responses_total{mode=\"standard\"}").await,
        0
    );
}
