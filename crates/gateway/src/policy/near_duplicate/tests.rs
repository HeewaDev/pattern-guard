use std::time::Duration;

use pattern_guard::waf::ValueView;

use super::matcher::typing_edit;
use crate::config::NearDuplicateConfig;

use super::*;

fn cfg(toml: &str) -> NearDuplicateConfig {
    let c = crate::config::GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n[waf.near_duplicate]\n{toml}"
    ))
    .unwrap();
    c.waf.near_duplicate
}

fn view<'a>(location: &'a str, v: &'a str, top: Option<(AttackClass, f64)>) -> ValueView<'a> {
    ValueView {
        location,
        normalised: v,
        top,
    }
}

fn sim(a: &str, b: &str) -> f64 {
    let k = RandomState::new();
    Fingerprint::of(&k, a)
        .unwrap()
        .similarity(&Fingerprint::of(&k, b).unwrap())
}

#[test]
fn similarity_of_edits_and_unrelated_values() {
    assert_eq!(sim("127.0.0.1; id", "127.0.0.1; id"), 1.0);
    // small edits of a payload: the retry loop
    for (a, b) in [
        ("127.0.0.1; id", "127.0.0.1; i\\d"),
        ("127.0.0.1; id", "127.0.0.1; i\"\"d"),
        ("../../../etc/passwd", "./../.././../etc//passwd"),
        (
            "<img src=x onerror=alert(1)>",
            "<img/src=x onerror=alert(1)>",
        ),
        ("1 or 1=1", "1 or 1=1-- -"),
    ] {
        assert!(sim(a, b) >= 0.5, "{a} / {b}: {}", sim(a, b));
    }
    // different values
    for (a, b) in [
        ("1 or 1=1", "<script>alert(1)</script>"),
        ("red shoes size 42", "blue jacket, large"),
        ("O'Brien, Cork", "Smith-Jones, Leeds"),
        ("../../../etc/passwd", "/download/report.pdf"),
    ] {
        assert!(sim(a, b) < 0.5, "{a} / {b}: {}", sim(a, b));
    }
    // the estimate on long values stays close to the exact Jaccard
    let long = "lorem ipsum dolor sit amet, consectetur adipiscing elit ".repeat(4);
    let edited = long.replacen("dolor", "dolxr", 1);
    let s = sim(&long, &edited);
    assert!((0.7..=1.0).contains(&s), "{s}");
    assert!(Fingerprint::of(&RandomState::new(), "short").is_none());
}

#[test]
fn suspicious_near_duplicate_of_a_blocked_payload_is_blocked() {
    let nd = NearDuplicates::default();
    let c = cfg("");
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let t0 = Instant::now();
    let cmdi = AttackClass::CommandInjection;
    // a client without blocks: nothing is remembered
    let mut m = nd.matcher(&c, 7.0, ip, t0);
    m.observe(&view("body:host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
    assert!(m.hit().is_none());
    assert_eq!(nd.settle(m, ip, t0), Settled::default());
    assert!(nd.is_empty());
    // blocked once
    let mut m = nd.matcher(&c, 7.0, ip, t0);
    m.observe(&view("body:host", "127.0.0.1; id", Some((cmdi, 10.0))));
    assert!(m.hit().is_none(), "the WAF blocks it already");
    nd.settle(m, ip, t0);
    // the edited payload, still suspicious in the same class: blocked
    let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(1));
    m.observe(&view("json.host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
    let h = m.hit().unwrap();
    assert_eq!((h.location.as_str(), h.class), ("json.host", cmdi));
    // suspicious, but in another class: not this payload
    let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(2));
    m.observe(&view(
        "body:host",
        "127.0.0.1; i\\d",
        Some((AttackClass::SqlInjection, 5.0)),
    ));
    assert!(m.hit().is_none());
    // another client, or after the window: nothing
    let other: IpAddr = "203.0.113.8".parse().unwrap();
    let mut m = nd.matcher(&c, 7.0, other, t0);
    m.observe(&view("body:host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
    assert!(m.hit().is_none());
    let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(601));
    m.observe(&view("body:host", "127.0.0.1; i\\d", Some((cmdi, 5.0))));
    assert!(m.hit().is_none(), "forgotten after window_secs");
}

#[test]
fn distinct_clean_variants_ban_resubmissions_do_not() {
    let nd = NearDuplicates::default();
    let c = cfg("ban_after = 3");
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let t0 = Instant::now();
    let sqli = AttackClass::SqlInjection;
    let mut m = nd.matcher(&c, 7.0, ip, t0);
    m.observe(&view("query:id", "1 or 1=1 -- comment", Some((sqli, 9.0))));
    nd.settle(m, ip, t0);
    let send = |v: &str, loc: &str, at: u64| {
        let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(at));
        m.observe(&view(loc, v, None));
        nd.settle(m, ip, t0 + Duration::from_secs(at))
    };
    // the same clean variant again and again counts once
    for at in 1..10 {
        assert!(!send("1 or 1=1 -- commenx", "query:id", at).ban);
    }
    // in the path or a header it never counts
    assert_eq!(send("1 or 1=1 -- commeny", "path", 10).counted, 0);
    assert_eq!(send("1 or 1=1 -- commenz", "header:referer", 10).counted, 0);
    // a weakly suspicious variant (below min_score) counts like a clean one
    let mut m = nd.matcher(&c, 7.0, ip, t0 + Duration::from_secs(11));
    m.observe(&view("query:id", "1 or 1=1 -- commenq", Some((sqli, 3.0))));
    assert!(m.hit().is_none());
    assert_eq!(nd.settle(m, ip, t0 + Duration::from_secs(11)).counted, 1);
    // the third distinct variant bans, then counting starts again
    let s = send("1 or 1=1 -- commenw", "json.id", 12);
    assert!(s.ban, "{s:?}");
    assert!(!send("1 or 1=1 -- commenv", "query:id", 13).ban);
    // counted variants expire with the window
    let nd2 = NearDuplicates::default();
    let mut m = nd2.matcher(&c, 7.0, ip, t0);
    m.observe(&view("query:id", "1 or 1=1 -- comment", Some((sqli, 9.0))));
    nd2.settle(m, ip, t0);
    for (i, at) in [1u64, 400, 900].into_iter().enumerate() {
        let mut m = nd2.matcher(&c, 7.0, ip, t0 + Duration::from_secs(at));
        // the blocked payload is re-sent (blocked again: remembered anew) …
        m.observe(&view("query:id", "1 or 1=1 -- comment", Some((sqli, 9.0))));
        // … with a clean variant
        m.observe(&view("query:x", &format!("1 or 1=1 -- comme{i}t"), None));
        assert!(!nd2.settle(m, ip, t0 + Duration::from_secs(at)).ban);
    }
}

#[test]
fn typing_edits() {
    for (prev, cur) in [
        ("where is the id tool", "where is the id tool o"), // typed at the end
        ("where is the id tool", "where is the id to"),     // backspace
        ("where is the id tool", "where is the d tool"),    // one deleted, mid-text
        ("where is the id tool", ""),                       // all of it
        ("where is the tool", "where iis the tool"),        // one inserted
        ("café crème brûlée", "café crèmes brûlée"),
        ("same", "same"),
    ] {
        assert!(typing_edit(prev, cur), "{prev:?} -> {cur:?}");
    }
    for (prev, cur) in [
        ("127.0.0.1; i$9d", "127.0.0.1; i$8d"), // a replaced character
        ("127.0.0.1; id", "127.0.0.1; i\\\\d"), // two inserted
        ("127.0.0.1; id", "127.0.0.1;${ifs}id"),
        ("1 or 1=1 -- comment", "1 or 1=1 -- commenx"),
        ("café crème", "cafe crème"),
    ] {
        assert!(!typing_edit(prev, cur), "{prev:?} -> {cur:?}");
    }
}

#[test]
fn a_person_typing_after_a_false_positive_is_not_banned() {
    let nd = NearDuplicates::default();
    let c = cfg("ban_after = 3");
    let ip: IpAddr = "203.0.113.20".parse().unwrap();
    let t0 = Instant::now();
    let cmdi = AttackClass::CommandInjection;
    let send = |v: &str, top: Option<(AttackClass, f64)>, at: u64| {
        let now = t0 + Duration::from_secs(at);
        let mut m = nd.matcher(&c, 7.0, ip, now);
        m.observe(&view("query:q", v, top));
        m.observe(&view("query:page", "1", None));
        nd.settle(m, ip, now)
    };
    // a search box that sends every keystroke: blocked by mistake …
    let blocked = "error when my script calls /usr/bin/id on the build server";
    send(blocked, Some((cmdi, 9.0)), 0);
    // … the person selects the path and deletes it (one edit, counted) …
    let mut q = "error when my script calls  on the build server".to_string();
    assert_eq!(send(&q, None, 1).counted, 1);
    // … types a word in its place, one key at a time, fixes a typo, adds more at
    // the end and deletes some again: typing, never counted
    let at = q.find("  on").unwrap() + 1;
    for (i, ch) in "the id tool".chars().enumerate() {
        q.insert(at + i, ch);
        assert_eq!(send(&q, None, 2 + i as u64).counted, 0, "{q}");
    }
    q.insert(at + 3, 'x');
    assert_eq!(send(&q, None, 20).counted, 0, "{q}");
    q.remove(at + 3);
    assert_eq!(send(&q, None, 21).counted, 0, "{q}");
    for (i, ch) in " today please".chars().enumerate() {
        q.push(ch);
        assert!(!send(&q, None, 30 + i as u64).ban, "{q}");
    }
    for i in 0..8 {
        q.pop();
        assert!(!send(&q, None, 50 + i).ban, "{q}");
    }
    // an attacker's variants of a payload replace characters: they count, and ban
    let other: IpAddr = "203.0.113.21".parse().unwrap();
    let send = |v: &str, top: Option<(AttackClass, f64)>, at: u64| {
        let now = t0 + Duration::from_secs(at);
        let mut m = nd.matcher(&c, 7.0, other, now);
        m.observe(&view("body:host", v, top));
        nd.settle(m, other, now)
    };
    send("127.0.0.1; id", Some((cmdi, 10.0)), 0);
    assert_eq!(send("127.0.0.1; i$9d", None, 1).counted, 1);
    assert_eq!(send("127.0.0.1; i$8d", None, 2).counted, 1);
    assert!(send("127.0.0.1; i$7d", None, 3).ban);
}

#[test]
fn cookies_dont_push_the_typed_field_out() {
    let nd = NearDuplicates::default();
    let c = cfg("ban_after = 2");
    let ip: IpAddr = "203.0.113.22".parse().unwrap();
    let t0 = Instant::now();
    let cmdi = AttackClass::CommandInjection;
    let send = |q: &str, top, at: u64| {
        let now = t0 + Duration::from_secs(at);
        let mut m = nd.matcher(&c, 7.0, ip, now);
        m.observe(&view("query:q", q, top));
        // every request also carries a session cookie, its name and its value
        m.observe(&view("cookie-name", "session_token", None));
        m.observe(&view("cookie:session_token", "a1b2c3d4e5f6a7b8", None));
        nd.settle(m, ip, now)
    };
    send("where is /usr/bin/id on the server", Some((cmdi, 9.0)), 0);
    let mut q = "where is  on the server".to_string();
    assert_eq!(send(&q, None, 1).counted, 1);
    for (i, ch) in "the id tool".chars().enumerate() {
        q.insert(9 + i, ch);
        assert!(!send(&q, None, 2 + i as u64).ban, "{q}");
    }
}

#[test]
fn bounded_per_client_and_in_clients() {
    let nd = NearDuplicates::default();
    let c = cfg("remember = 2\nmax_clients = 3");
    let t0 = Instant::now();
    let xss = AttackClass::CrossSiteScripting;
    for i in 0..10u8 {
        let ip = IpAddr::from([198, 51, 100, i]);
        for j in 0..5 {
            let mut m = nd.matcher(&c, 7.0, ip, t0);
            m.observe(&view(
                "query:q",
                &format!("<script>alert({j})</script>"),
                Some((xss, 9.0)),
            ));
            nd.settle(m, ip, t0);
        }
    }
    assert_eq!(nd.len(), 3);
    let g = nd.lock(3);
    assert!(g.iter().all(|(_, c)| c.blocked.len() == 2));
}
