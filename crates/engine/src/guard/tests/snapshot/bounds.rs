//! What a restore refuses (another version or layout, a clock ahead, garbage) and what it
//! bounds (times after the clock, the caps).

use super::*;

#[test]
fn version_and_layout_mismatch_are_refused() {
    let g = Guard::from_toml_str(CONFIG).unwrap();
    traffic(&g, 0..500, 0.0);
    let snap = g.snapshot();
    assert_eq!(snap.version(), FORMAT_VERSION);
    assert!(snap.actors() > 0);

    let mut v = json(&snap);
    v["format"] = Value::from(FORMAT_VERSION + 1);
    // another format's body isn't even parsed
    v["state"] = Value::from("whatever format 2 looks like");
    assert!(matches!(
        restored(&v),
        Err(Error::SnapshotVersion { found, expected }) if found == FORMAT_VERSION + 1 && expected == FORMAT_VERSION
    ));

    let mut v = json(&snap);
    v["layout"] = Value::from(v["layout"].as_u64().unwrap() ^ 1);
    assert!(matches!(restored(&v), Err(Error::SnapshotLayout)));

    // a refused snapshot leaves the guard as it was
    let before = learned(&g.snapshot());
    let mut v = json(&snap);
    v["format"] = Value::from(0);
    let bad = Snapshot::from_json(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(g.restore(bad).is_err());
    assert_eq!(learned(&g.snapshot()), before);

    // another time source
    let sys = Guard::from_toml_str("[guard]\ntime_source = \"system\"\n").unwrap();
    assert!(matches!(
        sys.restore(snap.clone()),
        Err(Error::SnapshotIncompatible(_))
    ));
}

#[test]
fn a_clock_ahead_of_the_system_clock_is_refused() {
    let g = Guard::from_toml_str(CONFIG).unwrap();
    let now = SystemTime::now();
    g.assess(&Event::new(
        "a",
        "GET",
        "/",
        now + Duration::from_secs(3600),
    ));
    let copy = Guard::from_toml_str(CONFIG).unwrap();
    assert!(matches!(
        copy.restore_at(g.snapshot(), now),
        Err(Error::SnapshotIncompatible(_))
    ));
    assert!(
        copy.restore_at(g.snapshot(), now + Duration::from_secs(3600))
            .is_ok()
    );
}

#[test]
fn restored_times_are_clamped_to_the_clock() {
    let g = Guard::from_toml_str(CONFIG).unwrap();
    traffic(&g, 0..3000, 0.0);
    let mut v = json(&g.snapshot());
    let clock = f64::from_bits(v["state"]["clock"].as_u64().unwrap());
    let bits = |x: f64| Value::from(x.to_bits());
    // a cooldown for a year, a counter from the future, a negative counter, a window
    // entry and a route baseline from the future
    let cooldowns = v["state"]["cooldowns"].as_array_mut().unwrap();
    assert!(!cooldowns.is_empty());
    for c in cooldowns.iter_mut() {
        c[1]["until"] = bits(clock + 365.0 * 86_400.0);
    }
    let actor = &mut v["state"]["features"]["actors"][0][1];
    actor[4][0] = Value::from(vec![bits(-5.0), bits(clock + 1e6)]); // burst [v, t]
    actor[2] = bits(clock + 1e6); // last_seen
    v["state"]["rules"]["actors"][0][1][0][0][0] = bits(clock + 1e6); // entry ts
    v["state"]["features"]["routes"][0][1][0] = bits(clock + 1e6); // first_seen
    let copy = Guard::from_toml_str(CONFIG).unwrap();
    copy.restore(Snapshot::from_json(&serde_json::to_vec(&v).unwrap()).unwrap())
        .unwrap();
    let s = json(&copy.snapshot());
    let f = |v: &Value| f64::from_bits(v.as_u64().unwrap());
    for c in s["state"]["cooldowns"].as_array().unwrap() {
        assert!(
            f(&c[1]["until"]) <= clock + 120.0,
            "at most cooldown_secs ahead"
        );
    }
    let actors = s["state"]["features"]["actors"].as_array().unwrap();
    let restored = actors
        .iter()
        .find(|a| a[0] == v["state"]["features"]["actors"][0][0]);
    let a = &restored.unwrap()[1];
    assert_eq!((f(&a[4][0][0]), f(&a[4][0][1])), (0.0, clock));
    assert_eq!(f(&a[2]), clock);
    assert!(f(&s["state"]["features"]["routes"][0][1][0]) <= clock);
    for w in s["state"]["rules"]["actors"].as_array().unwrap() {
        for e in w[1][0].as_array().unwrap() {
            assert!(f(&e[0]) <= clock);
        }
    }
    // and the guard keeps deciding with finite numbers
    assert!(
        traffic(&copy, 3000..3100, 0.0)
            .iter()
            .all(|a| a.risk.is_finite())
    );
}

#[test]
fn restore_reapplies_the_caps() {
    let big = Guard::from_toml_str("[guard]\nmax_actors = 1000\n").unwrap();
    for i in 0..500 {
        big.assess(&Event::new(
            format!("ip:10.0.{}.{}", i / 250, i % 250),
            "GET",
            "/",
            at(i as f64),
        ));
    }
    let mut v = json(&big.snapshot());
    // a hand-made entry far over the per-actor list sizes, and a bad ring position
    let actors = v["state"]["features"]["actors"].as_array_mut().unwrap();
    let newest = &mut actors.last_mut().unwrap()[1];
    newest[5][0] = Value::from(
        (0..500u64)
            .map(|k| Value::from(vec![Value::from(k), Value::from(vec![0u64, 0])]))
            .collect::<Vec<_>>(),
    );
    let ids: Vec<Value> = (0..40u64).map(|i| serde_json::json!([i, i])).collect();
    newest[6] = serde_json::json!([ids, 12345]);
    let small = Guard::from_toml_str("[guard]\nmax_actors = 10\n").unwrap();
    small
        .restore(Snapshot::from_json(&serde_json::to_vec(&v).unwrap()).unwrap())
        .unwrap();
    let s = json(&small.snapshot());
    let actors = s["state"]["features"]["actors"].as_array().unwrap();
    assert_eq!(actors.len(), 10, "the 10 most recent actors");
    assert_eq!(
        actors.last().unwrap()[0],
        v["state"]["features"]["actors"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()[0]
    );
    let newest = &actors.last().unwrap()[1];
    assert_eq!(newest[5][0].as_array().unwrap().len(), 16);
    assert_eq!(newest[6][0].as_array().unwrap().len(), 32);
    assert!(newest[6][1].as_u64().unwrap() < 32);
    // the clamped ring position works
    for id in 0..100 {
        small.assess(&Event::new(
            "ip:10.0.1.249",
            "GET",
            format!("/o/{id}"),
            at(600.0),
        ));
    }
}

#[test]
fn truncated_or_garbage_input_is_refused_without_a_panic() {
    let g = Guard::from_toml_str(CONFIG).unwrap();
    traffic(&g, 0..400, 0.0);
    let bytes = g.snapshot().to_json();
    for cut in (0..bytes.len()).step_by(97) {
        assert!(Snapshot::from_json(&bytes[..cut]).is_err(), "cut at {cut}");
    }
    let load = |b: &[u8]| {
        let copy = Guard::from_toml_str(CONFIG).unwrap();
        Snapshot::from_json(b).and_then(|s| copy.restore(s))
    };
    for garbage in [
        &b""[..],
        b"\x00\xff garbage",
        b"null",
        b"{}",
        b"{\"format\": 1}",
        b"{\"format\": 1, \"layout\": 2, \"state\": {}}",
        b"[1, 2, 3]",
        b"[1]",
    ] {
        assert!(
            load(garbage).is_err(),
            "{}",
            String::from_utf8_lossy(garbage)
        );
    }
    // NaN and infinities are refused
    let mut v: Value = serde_json::from_slice(&bytes).unwrap();
    v["state"]["clock"] = Value::from(f64::INFINITY.to_bits());
    assert!(Snapshot::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
    // flipped bytes anywhere: an error or a usable guard, never a panic
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..300 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut b = bytes.clone();
        let pos = state as usize % b.len();
        b[pos] = b"0123456789[]{},\":-e9"[(state >> 32) as usize % 20];
        let copy = Guard::from_toml_str(CONFIG).unwrap();
        if let Ok(s) = Snapshot::from_json(&b) {
            if copy.restore(s).is_ok() {
                traffic(&copy, 400..420, 200.0);
            }
        }
    }
}
