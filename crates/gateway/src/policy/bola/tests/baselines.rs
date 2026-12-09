use super::*;

#[test]
fn many_distinct_objects_against_the_endpoints_normal_level() {
    let t = T::new(&format!(
        "unowned = 0\nsequential = 0\ndistinct = 8\n{ORDERS}"
    ));
    let ids: Vec<String> = (0..60).map(|i| (i * 1000 + 7).to_string()).collect();
    let r: Vec<&str> = ids.iter().map(String::as_str).collect();
    // her own objects never count, however many
    t.own(ALICE, &r);
    for id in &r {
        assert_eq!(t.get(ALICE, id, 200, T0), None, "{id}");
    }
    assert_eq!(t.window(ALICE).distinct, 0);
    // other objects do (shared ones too: `unowned` is off here)
    let hits: Vec<_> = r[..8]
        .iter()
        .map(|id| T::signals(&t.get(MALLORY, id, 200, T0)))
        .collect();
    assert_eq!(hits[7], ["distinct"]);
    assert!(hits[..7].iter().all(Vec::is_empty));
    // where users normally open up to 7 objects per window (under the threshold, so
    // their windows are folded), the threshold rises to 3 × 8
    let t = T::new(&format!(
        "unowned = 0\nsequential = 0\ndistinct = 8\n{ORDERS}"
    ));
    for user in 0..40 {
        for i in 0..7 {
            assert_eq!(
                t.get(100 + user, &format!("{}", user * 100 + i * 3), 200, T0),
                None
            );
        }
        // the window closes when the user comes back after window_secs
        t.get(100 + user, "1", 200, T0 + 900);
    }
    assert_eq!(t.level().map(|l| l.1), Some(8));
    for i in 0..23 {
        assert_eq!(t.get(ALICE, &(50_000 + i * 7).to_string(), 200, T0), None);
    }
    let hit = t.get(ALICE, "60000", 200, T0).expect("3 × 8 reached");
    assert_eq!(hit.signals, ["distinct"]);
    assert_eq!(hit.counts[1], (24, 24));
}

#[test]
fn baselines_raise_the_unowned_threshold_where_ownership_is_not_learned() {
    // an endpoint whose objects never appear in responses: everyone looks foreign
    let t = T::new(&format!("sequential = 0\n{ORDERS}"));
    for user in 0..40u64 {
        for i in 0..4 {
            assert_eq!(
                t.get(1000 + user, &(user * 977 + i * 31).to_string(), 200, T0),
                None
            );
        }
        t.get(1000 + user, "1", 200, T0 + 1000);
    }
    // p95 = 4 → threshold max(5, 3 × 4) = 12
    for i in 0..11 {
        assert_eq!(
            t.get(MALLORY, &(i * 4099).to_string(), 200, T0 + 1000),
            None,
            "{i}"
        );
    }
    let hit = t.get(MALLORY, "999999", 200, T0 + 1000).unwrap();
    assert_eq!(hit.counts[0], (12, 12));
}

#[test]
fn shared_and_public_objects_are_nobodys_foreign_object() {
    let t = T::new(&format!("unowned = 2\nsequential = 0\n{ORDERS}"));
    // a public document three users opened is shared
    for u in [1, 2, 3] {
        t.get(u, "doc-7", 200, T0);
    }
    t.get(MALLORY, "doc-7", 200, T0);
    assert_eq!(
        t.get(MALLORY, "x-1", 200, T0),
        None,
        "only one unowned so far"
    );
    assert_eq!(T::signals(&t.get(MALLORY, "x-2", 200, T0)), ["unowned"]);
    // a refused access doesn't make an object shared
    let t = T::new(&format!(
        "unowned = 2\nsequential = 0\nshared_after = 2\n{ORDERS}"
    ));
    t.get(1, "doc-9", 404, T0);
    t.get(2, "doc-9", 403, T0);
    t.get(MALLORY, "doc-9", 200, T0);
    assert_eq!(T::signals(&t.get(MALLORY, "doc-10", 200, T0)), ["unowned"]);
    // neither its owner's reads nor reads that raised a signal make an object shared
    let t = T::new(&format!(
        "unowned = 2\nsequential = 0\nshared_after = 2\n{ORDERS}"
    ));
    let ep = t.state.compiled().bola.endpoints[0].id;
    let mine = crate::policy::hash("bola-object", "doc-1");
    let shared = || t.state.learned.bola.lock().shared(ep, mine, 2);
    t.own(ALICE, &["doc-1"]);
    t.get(ALICE, "doc-1", 200, T0);
    t.get(1, "doc-1", 200, T0);
    assert!(!shared(), "one sharer: user 1");
    t.get(MALLORY, "doc-2", 200, T0);
    assert!(t.get(MALLORY, "doc-1", 200, T0).is_some());
    assert!(!shared(), "mallory was flagged");
    t.get(2, "doc-1", 200, T0);
    assert!(shared());
}

#[test]
fn flagged_and_refused_windows_stay_out_of_the_baseline() {
    // the poisoning attempt: accounts reading 70 spread-out foreign orders per window
    let t = T::new(&format!("sequential = 0\n{ORDERS}"));
    for round in 0..3u64 {
        let now = T0 + round * 900;
        for user in 0..40u64 {
            for i in 0..70u64 {
                t.get(
                    5000 + user,
                    &(round * 1_000_000 + user * 10_000 + i * 97).to_string(),
                    200,
                    now,
                );
            }
        }
    }
    // ... folded as they rolled over: none was clean
    t.get(1, "1", 200, T0 + 10_000);
    assert_eq!(t.level(), None, "no baseline from flagged windows");
    // clean windows form it; a window with a refused request doesn't count
    let t = T::new(&format!("sequential = 0\n{ORDERS}"));
    let c = t.state.compiled();
    for u in 0..40u64 {
        for i in 0..4u64 {
            let (_, mut ticket) = c.bola.check(
                &t.state.learned.bola,
                &t.state.runtime.metrics,
                user(100 + u),
                &parts("GET", &format!("/api/orders/{}", u * 1000 + i * 31), None),
                b"",
                T0,
            );
            if u < 30 && i == 3 {
                ticket.refused(&t.state.learned.bola, false);
            }
        }
        t.get(100 + u, "1", 200, T0 + 1000);
    }
    let ep = c.bola.endpoints[0].id;
    let folded = t
        .state
        .learned
        .bola
        .lock()
        .baselines
        .peek(&ep)
        .map(|b| b.folded);
    assert_eq!(folded, Some(10), "only the 10 windows without a refusal");
    assert_eq!(t.level(), None, "fewer than 30");
}

#[test]
fn the_threshold_climbs_at_most_one_bucket_per_hour() {
    // normal windows hold 4 unowned objects: threshold 12; windows of 11 (under it) can
    // only lift it one bucket an hour, not straight to their own level
    let t = T::new(&format!("sequential = 0\n{ORDERS}"));
    let mut next = 0u64;
    let mut windows = |t: &T, n: u64, per: u64, start: u64| {
        for _ in 0..n {
            next += 1;
            for i in 0..per {
                assert_eq!(
                    t.get(next, &(next * 100_000 + i * 97).to_string(), 200, start),
                    None
                );
            }
            t.get(next, "1", 200, start + 900);
        }
    };
    windows(&t, 40, 4, T0);
    assert_eq!(t.level().map(|l| l.0), Some(4));
    windows(&t, 200, 11, T0 + 60);
    assert_eq!(t.level().map(|l| l.0), Some(4), "within the hour");
    windows(&t, 1, 11, T0 + 3600);
    assert_eq!(t.level().map(|l| l.0), Some(8), "one bucket");
    // threshold 24: 23 foreign objects in a window pass, the 24th doesn't
    for i in 0..23u64 {
        assert_eq!(
            t.get(MALLORY, &(i * 4099).to_string(), 200, T0 + 4600),
            None,
            "{i}"
        );
    }
    assert_eq!(
        T::signals(&t.get(MALLORY, "999999", 200, T0 + 4600)),
        ["unowned"]
    );
}

#[test]
fn the_baseline_lifts_a_threshold_at_most_eightfold() {
    let t = T::new(&format!("sequential = 0\n{ORDERS}"));
    let ep = t.state.compiled().bola.endpoints[0].id;
    {
        let mut g = t.state.learned.bola.lock();
        let b = g.baselines.get_or_insert_mut(ep, store::Baseline::default);
        b.folded = 1_000;
        b.level = [128, 384];
    }
    let mut last = None;
    for i in 0..60u64 {
        if let Some(h) = t.get(MALLORY, &(5000 + i * 97).to_string(), 200, T0) {
            last = Some(h);
            break;
        }
    }
    let hit = last.expect("flagged within the cap");
    assert_eq!(hit.counts[0], (40, 40), "unowned 5 × 8, not 128 × 3");
}
