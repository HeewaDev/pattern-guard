//! `[waf.near_duplicate]`: a client iterating on a blocked payload, a person editing
//! a false positive or typing in a search box, and detect mode.

use hyper::StatusCode;

use crate::harness::{form_value, send, start_gateway};

#[tokio::test]
async fn near_duplicates_of_a_blocked_payload_block_and_ban_the_iterating_client() {
    let gw = start_gateway("").await; // [waf.near_duplicate] is on by default
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let post = |ip: &'static str, host: &str| {
        let body = format!("host={}", form_value(host));
        async move {
            send(
                gw.addr,
                "POST",
                "/tools/ping",
                &[form[0], ("x-forwarded-for", ip)],
                &body,
            )
            .await
            .status
        }
    };
    let attacker = "203.0.113.60";
    assert_eq!(post(attacker, "127.0.0.1; id").await, StatusCode::FORBIDDEN);
    // the payload with its trigger hidden still looks like command injection (score 5,
    // below block_score): blocked for this client only, as a near-duplicate (with an
    // argument: `127.0.0.1; i\d` alone is a whole command line, blocked by itself)
    assert_eq!(
        post("203.0.113.62", "127.0.0.1; i\\d x").await,
        StatusCode::OK,
        "a client without a block is not affected"
    );
    assert_eq!(
        post(attacker, "127.0.0.1; i\\d x").await,
        StatusCode::FORBIDDEN
    );
    // edits that hide it completely (score 0) are counted; the fifth bans the client
    for n in [9, 8, 7, 6, 5] {
        post(attacker, &format!("127.0.0.1; i${n}d")).await;
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains(attacker) && bans.contains("near-duplicates of a blocked payload"),
        "{bans}"
    );
    let shop = |ip: &'static str| async move {
        send(gw.addr, "GET", "/shop", &[("x-forwarded-for", ip)], "")
            .await
            .status
    };
    assert_eq!(shop(attacker).await, StatusCode::FORBIDDEN, "banned");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_near_duplicates_total{result=\"block\"} 1")
            && m.contains("pattern_guard_near_duplicates_total{result=\"ban\"} 1"),
        "{m}"
    );

    // A person whose message was blocked by mistake edits out the trigger, sends the
    // edit several times and edits it once more: never blocked, never banned. After a
    // block the behavioural engine challenges the client, which a browser solves: the
    // person holds a clearance cookie, which lifts challenges and delays, never a block.
    let person = "203.0.113.61";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(person.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let message = |text: &str| {
        let body = format!("message={}", form_value(text));
        let cookie = cookie.clone();
        async move {
            let headers = [form[0], ("x-forwarded-for", person), ("cookie", &cookie)];
            send(gw.addr, "POST", "/support", &headers, &body)
                .await
                .status
        }
    };
    assert_eq!(
        message("Hi, my script calls /usr/bin/id and fails. Can you help? Thanks, O'Brien").await,
        StatusCode::FORBIDDEN,
        "the false positive this test starts from"
    );
    for _ in 0..6 {
        assert_eq!(
            message("Hi, my script calls the id command and fails. Can you help? Thanks, O'Brien")
                .await,
            StatusCode::OK
        );
    }
    assert_eq!(
        message("Hi, my script runs the id command and it fails. Can you help? Thanks, O'Brien")
            .await,
        StatusCode::OK
    );
    let headers = [("x-forwarded-for", person), ("cookie", cookie.as_str())];
    let r = send(gw.addr, "GET", "/shop", &headers, "").await;
    assert_eq!(r.status, StatusCode::OK);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains(person), "{bans}");
    // the attacker's 5 edits were counted; the person's 2 distinct ones are counted
    // when MinHash estimates them similar enough (its key is random per process, and
    // these edits sit near `similarity`), but never blocked: still the one block
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    let metric = |result: &str| -> u64 {
        let name = format!("pattern_guard_near_duplicates_total{{result=\"{result}\"}} ");
        (m.lines())
            .find_map(|l| l.strip_prefix(name.as_str()))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("{name} missing: {m}"))
    };
    assert!((5..=7).contains(&metric("count")), "{m}");
    assert_eq!((metric("block"), metric("ban")), (1, 1), "{m}");
}

/// A search box that sends every keystroke: after a false positive, the person's typing
/// makes many near-duplicates of the blocked value, and none of them may ban.
#[tokio::test]
async fn near_duplicates_never_ban_a_person_typing_in_a_search_box() {
    let gw = start_gateway("").await;
    let person = "203.0.113.63";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(person.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let search = |q: String| {
        let cookie = cookie.clone();
        async move {
            let path = format!("/search?q={}&page=1", form_value(&q));
            let headers = [("x-forwarded-for", person), ("cookie", cookie.as_str())];
            send(gw.addr, "GET", &path, &headers, "").await.status
        }
    };
    let blocked = "error when my script calls /usr/bin/id on the build server";
    assert_eq!(
        search(blocked.into()).await,
        StatusCode::FORBIDDEN,
        "the false positive this test starts from"
    );
    // the path selected and deleted, a word typed in its place one key at a time, a typo
    // fixed, more typed at the end and some of it deleted again
    let mut q = "error when my script calls  on the build server".to_string();
    let mut sent = vec![q.clone()];
    let at = q.find("  on").unwrap() + 1;
    for (i, ch) in "the id tool".chars().enumerate() {
        q.insert(at + i, ch);
        sent.push(q.clone());
    }
    q.insert(at + 3, 'x');
    sent.push(q.clone());
    q.remove(at + 3);
    sent.push(q.clone());
    for ch in " today please".chars() {
        q.push(ch);
        sent.push(q.clone());
    }
    for _ in 0..8 {
        q.pop();
        sent.push(q.clone());
    }
    for q in sent {
        assert_eq!(search(q.clone()).await, StatusCode::OK, "{q}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains(person), "{bans}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_near_duplicates_total{result=\"count\"} 1")
            && m.contains("pattern_guard_near_duplicates_total{result=\"ban\"} 0"),
        "only deleting the path counted: {m}"
    );
}

#[tokio::test]
async fn near_duplicates_in_detect_mode_are_logged_not_enforced() {
    let gw = start_gateway("mode = \"detect\"").await;
    let body = |host: &str| format!("host={}", form_value(host));
    let hdrs = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("x-forwarded-for", "203.0.113.70"),
    ];
    for host in ["127.0.0.1; id", "127.0.0.1; i\\d x", "127.0.0.1; i$9d"] {
        let r = send(gw.addr, "POST", "/tools/ping", &hdrs, &body(host)).await;
        assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    }
    for n in [8, 7, 6, 5] {
        send(
            gw.addr,
            "POST",
            "/tools/ping",
            &hdrs,
            &body(&format!("127.0.0.1; i${n}d")),
        )
        .await;
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_near_duplicates_total{result=\"block\"} 1")
            && m.contains("pattern_guard_near_duplicates_total{result=\"ban\"} 1"),
        "{m}"
    );
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        !bans.contains("203.0.113.70"),
        "no ban in detect mode: {bans}"
    );
}
