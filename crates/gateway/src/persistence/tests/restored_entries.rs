//! The restored entries: never more time than they had left, only of the sources and
//! kinds the config produces, malformed ones dropped.

use super::*;

#[test]
fn a_clock_behind_never_stretches_an_expiry() {
    let d = dir("clock");
    let path = d.join("state.json");
    let a = state("[bans]\nmax_ban_secs = 7200\n");
    let (c, e) = ban("203.0.113.7", Some(3600));
    a.learned.intel.add(c, e);
    save(&a, &path).unwrap();
    // the clock was a year ahead at the save (or is a year behind now)
    let mut v = json(&path);
    let year = 365 * 86_400;
    v["saved_at"] = Value::from(v["saved_at"].as_u64().unwrap() + year);
    v["intel"][0]["expires"] = Value::from(v["intel"][0]["expires"].as_u64().unwrap() + year);
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let b = state("[bans]\nmax_ban_secs = 7200\n");
    restore(&b, &path);
    let l = left(&b, "203.0.113.7").unwrap();
    assert!(
        (3599..=3600).contains(&l),
        "the hour that was left, not a year: {l}"
    );

    // half an hour passed since the save (the state built first: building it compiles
    // the WAF, which takes seconds on a slow machine; and a few seconds of slack)
    let b = state("[bans]\nmax_ban_secs = 7200\n");
    let mut v = json(&path);
    v["saved_at"] = Value::from(now_secs() - 1800);
    v["intel"][0]["expires"] = Value::from(now_secs() + 1800);
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    restore(&b, &path);
    let l = left(&b, "203.0.113.7").unwrap();
    assert!((1790..=1800).contains(&l), "{l}");

    // a crafted expiry is cut to what the source can give
    let mut v = json(&path);
    v["saved_at"] = Value::from(now_secs());
    v["intel"][0]["expires"] = Value::from(now_secs() + 10 * year);
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let b = state("[bans]\nmax_ban_secs = 7200\n");
    restore(&b, &path);
    assert!(left(&b, "203.0.113.7").unwrap() <= 7200);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn only_sources_the_config_produces_are_restored() {
    let d = dir("sources");
    let path = d.join("state.json");
    let on = "[crowdsec]\nenabled = true\napi_key = \"k\"\n[[feeds]]\nkind = \"suricata\"\npath = \"/nonexistent/eve.json\"\nblock_secs = 600\n";
    let a = state(on);
    for (target, source, secs) in [
        ("192.0.2.1", bans::SOURCE, Some(600)),
        ("192.0.2.2", "crowdsec:CAPI", None),
        ("192.0.2.3", "suricata", Some(3600)),
        ("192.0.2.4", "wazuh", Some(600)),
        ("192.0.2.5", "something-else", Some(600)),
    ] {
        a.learned
            .intel
            .add(Cidr::parse(target).unwrap(), entry(source, secs));
    }
    save(&a, &path).unwrap();
    let b = state(on);
    restore(&b, &path);
    let has = |s: &State, a: &str| s.learned.intel.lookup(ip(a)).is_some();
    assert!(has(&b, "192.0.2.1") && has(&b, "192.0.2.2") && has(&b, "192.0.2.3"));
    assert!(
        !has(&b, "192.0.2.4") && !has(&b, "192.0.2.5"),
        "no wazuh feed, unknown source"
    );
    assert!(
        left(&b, "192.0.2.3").unwrap() <= 600,
        "the feed's block_secs"
    );
    assert!(
        !sibling(&path, ".bad").exists(),
        "dropping them is not a problem"
    );
    // CrowdSec and the feed switched off: only the gateway's own ban comes back
    let c = state("");
    restore(&c, &path);
    assert_eq!(c.learned.intel.len(), 1);
    assert!(has(&c, "192.0.2.1"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn malformed_entries_are_dropped() {
    let d = dir("malformed");
    let path = d.join("state.json");
    let a = state("");
    let (c, e) = ban("203.0.113.7", Some(600));
    a.learned.intel.add(c, e);
    save(&a, &path).unwrap();
    let mut v = json(&path);
    let good = v["intel"][0].clone();
    let with = |k: &str, x: Value| {
        let mut e = good.clone();
        e[k] = x;
        e
    };
    v["intel"] = Value::from(vec![
        with("target", Value::from("0.0.0.0/0")),
        with("target", Value::from("10.0.0.0/8")),
        with("target", Value::from("not an address")),
        with("expires", Value::Null), // a gateway ban that never ends
        with("reason", Value::from("é".repeat(5000))),
    ]);
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let b = state("");
    restore(&b, &path);
    assert_eq!(b.learned.intel.len(), 1, "only the last one");
    let e = b.learned.intel.lookup(ip("203.0.113.7")).unwrap();
    assert!(e.reason.len() <= MAX_REASON_BYTES && e.reason.starts_with('é'));
    assert!(b.learned.intel.lookup(ip("10.1.2.3")).is_none());
    assert!(sibling(&path, ".bad").exists());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn decoys_and_their_marks_survive_a_restart() {
    let d = dir("deception");
    let path = d.join("state.json");
    // no deception.secret and challenges off: the decoys come from the generated key
    let with = |deception: &str| {
        format!(
            "[challenge]\nenabled = false\n[bans]\nmax_ban_secs = 7200\n[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:x-api-token\"\n[deception]\nenabled = true\n{deception}"
        )
    };
    let on = &with("");
    let link = |s: &State| {
        let c = s.compiled();
        (c.deception.as_ref().unwrap().decoys(&c.challenger).link).clone()
    };
    let marks = |s: &State| {
        let mut m: Vec<(MarkKind, String, IpAddr)> = (s.learned.decoy_marks)
            .export(Instant::now())
            .into_iter()
            .map(|m| (m.kind, m.target, m.by))
            .collect();
        m.sort_by(|a, b| a.1.cmp(&b.1));
        m
    };
    let a = state(on);
    let touch = hyper::Request::get(link(&a))
        .header("x-api-token", "raw-session-token-1234")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let client = ip("203.0.113.7");
    let c = a.compiled();
    let hit = crate::policy::deception::check(&c, &a.learned, client, client, &touch, b"", true);
    assert!(hit.touch.is_some());
    let before = marks(&a);
    assert_eq!(before.len(), 2, "subnet and account: {before:?}");
    save(&a, &path).unwrap();
    let file = String::from_utf8(fs::read(&path).unwrap()).unwrap();
    assert!(!file.contains("raw-session-token"), "hashes only");

    let b = state(on);
    restore(&b, &path);
    assert_eq!(link(&b), link(&a), "the same decoys after the restart");
    assert_eq!(marks(&b), before);
    assert!(b.learned.intel.lookup(client).is_some(), "and the IP ban");
    // a mark lasts no longer than a gateway ban can
    let until = (b.learned.decoy_marks.export(Instant::now()).iter())
        .map(|m| m.until)
        .max()
        .unwrap();
    assert!(until <= Instant::now() + Duration::from_secs(3600));

    // only the kinds [deception] uses now
    let b = state(&with("challenge_subnet = false\n"));
    restore(&b, &path);
    assert_eq!(marks(&b).len(), 1);
    assert_eq!(marks(&b)[0].0, MarkKind::Account);
    let b = state("[challenge]\nenabled = false\n");
    restore(&b, &path);
    assert!(b.learned.decoy_marks.is_empty());

    // crafted entries: dropped, or cut to what a ban can last
    let mut v = json(&path);
    let far = now_secs() + 10 * 365 * 86_400;
    v["decoy_marks"][0]["expires"] = Value::from(far);
    v["decoy_marks"][1]["target"] = Value::from("10.0.0.0/8");
    let mut bad = v["decoy_marks"][1].clone();
    bad["by"] = Value::from("not an address");
    v["decoy_marks"].as_array_mut().unwrap().push(bad);
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let b = state(on);
    restore(&b, &path);
    let left = b.learned.decoy_marks.export(Instant::now());
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].until <= Instant::now() + Duration::from_secs(7200));
    assert!(sibling(&path, ".bad").exists());
    let _ = fs::remove_dir_all(&d);
}
