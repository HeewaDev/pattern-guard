use super::*;

#[test]
fn go_durations() {
    assert_eq!(parse_go_duration("1h"), Some(3600.0));
    assert!((parse_go_duration("3h59m5.5s").unwrap() - 14345.5).abs() < 1e-9);
    assert_eq!(parse_go_duration("500ms"), Some(0.5));
    assert_eq!(parse_go_duration("bogus"), None);
    assert_eq!(parse_go_duration("10"), None);
}

#[test]
fn alerts_carry_a_ban_decision() {
    let at = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let ban = |ip: &str, secs| PushedBan {
        ip: ip.parse().unwrap(),
        secs,
        reason: "trap /wp-login.php".into(),
        at,
    };
    let bans = [ban("2001:db8::7", 600), ban("192.0.2.1", 60)];
    // pushed 100 s late: 500 s left of the first, the second is over
    let all = alerts(&bans, at + Duration::from_secs(100));
    assert_eq!(all.as_array().unwrap().len(), 1);
    let a = &all[0];
    assert_eq!(a["scenario"], SCENARIO);
    assert_eq!(a["source"]["scope"], "Ip");
    assert_eq!(a["source"]["value"], "2001:db8::7");
    assert_eq!(a["start_at"], "2027-01-15T08:00:00.000Z");
    assert!(
        a["message"]
            .as_str()
            .unwrap()
            .contains("trap /wp-login.php")
    );
    let d = &a["decisions"][0];
    assert_eq!(d["type"], "ban");
    assert_eq!(d["duration"], "500s");
    assert_eq!(d["origin"], "pattern-guard");
}

#[test]
fn push_queue_only_when_pushing() {
    let store = IntelStore::default();
    let ban = |n: u8| PushedBan {
        ip: std::net::IpAddr::from([192, 0, 2, n]),
        secs: 60,
        reason: String::new(),
        at: std::time::UNIX_EPOCH,
    };
    store.queue_push(ban(1)); // not pushing (detect mode, or no push)
    assert!(store.take_push(10).is_empty());
    store.set_push(true);
    for n in 1..=3 {
        store.queue_push(ban(n));
    }
    let first = store.take_push(2);
    assert_eq!(first, vec![ban(1), ban(2)]);
    store.requeue_push(first); // a failed push: back in front, in order
    assert_eq!(store.take_push(10), vec![ban(1), ban(2), ban(3)]);
    store.queue_push(ban(4));
    store.set_push(false); // turned off: the queue is dropped
    assert!(store.take_push(10).is_empty());
}

#[test]
fn push_password_from_config_or_environment() {
    let mut c = CrowdSecConfig::default();
    assert_eq!(push_password(&c), Ok(None));
    c.push = true;
    assert!(push_password(&c).is_err());
    c.password = Some("pw".into());
    assert_eq!(push_password(&c), Ok(Some("pw".into())));
    c.password_env = Some("PG_PUSH_TEST_UNSET".into());
    assert!(
        push_password(&c)
            .unwrap_err()
            .contains("PG_PUSH_TEST_UNSET")
    );
}

#[test]
fn stream_updates_store() {
    let store = IntelStore::default();
    let startup = br#"{"new":[
            {"scope":"Ip","value":"192.0.2.10","type":"ban","origin":"CAPI","scenario":"crowdsecurity/http-bf","duration":"4h"},
            {"scope":"Range","value":"198.51.100.0/24","type":"captcha","origin":"cscli","scenario":"manual","duration":"1h"},
            {"scope":"Country","value":"XX","type":"ban","origin":"cscli","scenario":"x","duration":"1h"}
        ],"deleted":null}"#;
    assert_eq!(apply_stream(startup, &store, true).unwrap(), (2, 0));
    let e = store.lookup("192.0.2.10".parse().unwrap()).unwrap();
    assert_eq!(e.action, IntelAction::Ban);
    assert_eq!(e.source, "crowdsec:CAPI");
    assert_eq!(
        store
            .lookup("198.51.100.9".parse().unwrap())
            .unwrap()
            .action,
        IntelAction::Challenge
    );
    let delta = br#"{"new":null,"deleted":[{"scope":"Ip","value":"192.0.2.10","type":"ban","duration":"0s"}]}"#;
    assert_eq!(apply_stream(delta, &store, false).unwrap(), (0, 1));
    assert!(store.lookup("192.0.2.10".parse().unwrap()).is_none());
}
