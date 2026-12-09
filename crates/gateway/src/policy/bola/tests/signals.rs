use super::*;

#[test]
fn foreign_objects_raise_unowned_and_own_ones_never_do() {
    let t = T::new(&format!("sequential = 0\n{ORDERS}"));
    t.own(ALICE, &["17", "905", "4411", "12000", "31337", "777777"]);
    // alice opens her own orders, again and again: nothing
    for _ in 0..3 {
        for id in ["17", "905", "4411", "12000", "31337", "777777"] {
            assert_eq!(t.get(ALICE, id, 200, T0), None);
        }
    }
    // mallory opens five of them: the fifth unowned one is flagged
    let ids = ["17", "905", "4411", "12000", "31337"];
    for (i, id) in ids.iter().enumerate() {
        let hit = t.get(MALLORY, id, 200, T0 + i as u64);
        if i < 4 {
            assert_eq!(hit, None, "{id}");
        } else {
            let hit = hit.unwrap();
            assert_eq!(hit.signals, ["unowned"]);
            assert_eq!(hit.counts[0], (5, 5));
            assert!(
                hit.reason().starts_with("bola:orders:unowned user="),
                "{}",
                hit.reason()
            );
        }
    }
    // ... and every unowned access after that, never her own
    t.own(MALLORY, &["1002"]);
    assert_eq!(
        T::signals(&t.get(MALLORY, "777777", 200, T0 + 9)),
        ["unowned"]
    );
    assert_eq!(
        T::signals(&t.get(MALLORY, "17", 200, T0 + 9)),
        ["unowned"],
        "re-reads too"
    );
    assert_eq!(t.get(MALLORY, "1002", 200, T0 + 9), None, "her own order");
    // a new window starts over
    assert_eq!(t.get(MALLORY, "4", 200, T0 + 900), None);
    let m = t.state.runtime.metrics.render_with(0, (0, 0, 0));
    assert!(
        m.contains("pattern_guard_bola_signals_total{signal=\"unowned\"} 3"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_bola_flagged_requests_total 3"),
        "{m}"
    );
}

#[test]
fn sequential_ids_are_enumeration() {
    let t = T::new(&format!("unowned = 0\n{ORDERS}"));
    t.own(MALLORY, &["1002"]);
    // outwards from her own order, the way the red-team attacker walks
    let walk = ["1003", "1001", "1004", "1000", "1005"];
    let hits: Vec<Vec<&str>> = walk
        .iter()
        .map(|id| T::signals(&t.get(MALLORY, id, 200, T0)))
        .collect();
    assert_eq!(hits[..4].concat(), Vec::<&str>::new());
    assert_eq!(hits[4], ["sequential"]);
    // ids far apart are not
    let t = T::new(&format!("unowned = 0\n{ORDERS}"));
    for id in ["3", "100", "7000", "41", "999", "123456", "88"] {
        assert_eq!(t.get(MALLORY, id, 200, T0), None, "{id}");
    }
    // a block boundary doesn't hide a run (two grids)
    let t = T::new(&format!("unowned = 0\n{ORDERS}"));
    let hits: Vec<_> = ["13", "14", "15", "16", "17"]
        .iter()
        .map(|id| T::signals(&t.get(MALLORY, id, 200, T0)))
        .collect();
    assert_eq!(hits[4], ["sequential"]);
    // reading ids far apart first doesn't stop the count (the old table of 32 blocks
    // stopped counting once full)
    let t = T::new(&format!("unowned = 0\n{ORDERS}"));
    for i in 0..40u64 {
        assert_eq!(
            t.get(MALLORY, &(100_000 + i * 1000).to_string(), 200, T0),
            None
        );
    }
    let hits: Vec<_> = (2000..2005)
        .map(|id| T::signals(&t.get(MALLORY, &id.to_string(), 200, T0)))
        .collect();
    assert_eq!(hits[4], ["sequential"]);
    // a user's own consecutive orders are not
    let t = T::new(&format!("unowned = 0\n{ORDERS}"));
    t.own(ALICE, &["500", "501", "502", "503", "504", "505"]);
    for id in ["500", "501", "502", "503", "504", "505"] {
        assert_eq!(t.get(ALICE, id, 200, T0), None);
    }
}

#[test]
fn many_not_found_answers_are_probing() {
    let t = T::new(&format!(
        "unowned = 0\nsequential = 0\nnot_found = 4\n{ORDERS}"
    ));
    let mut fired = None;
    for i in 0..8u64 {
        let hit = t.get(MALLORY, &(i * 1000).to_string(), 404, T0);
        if hit.is_some() && fired.is_none() {
            fired = Some(i);
        }
    }
    assert_eq!(fired, Some(4), "the 5th request, once 4 answers were 404");
    // mostly successful answers: no
    let t = T::new(&format!(
        "unowned = 0\nsequential = 0\nnot_found = 4\n{ORDERS}"
    ));
    t.own(ALICE, &["1"]);
    for i in 0..10u64 {
        t.get(ALICE, "1", 200, T0);
        assert_eq!(
            t.get(
                ALICE,
                &(i * 1000 + 5).to_string(),
                if i < 5 { 404 } else { 200 },
                T0
            ),
            None
        );
    }
}

#[test]
fn parameter_pollution() {
    let t = T::new(ORDERS);
    t.own(MALLORY, &["1002"]);
    let p = |m: &str, uri: &str, body: &str| T::signals(&t.req(MALLORY, m, uri, body, T0));
    assert_eq!(p("GET", "/api/orders/1002?id=1003", ""), ["pollution"]);
    assert_eq!(
        p("GET", "/api/orders/1002?id=1002&id=1003", ""),
        ["pollution"]
    );
    assert_eq!(
        p("GET", "/api/orders/1002?%69d=1003", ""),
        ["pollution"],
        "decoded"
    );
    assert_eq!(
        p("PUT", "/api/orders/1002", r#"{"id":1003,"note":"x"}"#),
        ["pollution"]
    );
    assert_eq!(
        p("PATCH", "/api/orders/1002", "note=x&id=1003"),
        ["pollution"],
        "a form body"
    );
    // as lenient frameworks bind: any case (ASP.NET), `;` as a separator (older Go and
    // Python), PHP's `.` and space for `_`
    for uri in [
        "/api/orders/1002?ID=1003",
        "/api/orders/1002?x=1;id=1003",
        "/api/orders/1002?Id=1003",
    ] {
        assert_eq!(p("GET", uri, ""), ["pollution"], "{uri}");
    }
    let t2 = T::new("[[bola.endpoints]]\npath = \"/api/orders/{order_id}\"\n");
    t2.own(MALLORY, &["1002"]);
    for uri in [
        "/api/orders/1002?order.id=1003",
        "/api/orders/1002?order%20id=1003",
    ] {
        assert_eq!(
            T::signals(&t2.req(MALLORY, "GET", uri, "", T0)),
            ["pollution"],
            "{uri}"
        );
    }
    // a number written as a float is the same id
    assert!(p("PUT", "/api/orders/1002", r#"{"id":1002.0}"#).is_empty());
    // the same value twice, other parameters (even repeated), nested ids: no
    assert!(p("GET", "/api/orders/1002?id=1002&id=01002", "").is_empty());
    assert!(p("GET", "/api/orders/1002?tag=a&tag=b&customer_id=5", "").is_empty());
    assert!(p("GET", "/api/orders/1002?item_id=1&item_id=2&itemId=3", "").is_empty());
    assert!(p("GET", "/api/orders/1002?id", "").is_empty());
    assert!(
        p(
            "PUT",
            "/api/orders/1002",
            r#"{"id":"1002","items":[{"id":9}]}"#
        )
        .is_empty()
    );
    assert!(
        p("GET", "/api/orders/1002", r#"{"id":5}"#).is_empty(),
        "GET bodies are ignored"
    );
    // padding: empty pairs are skipped, and the whole query is read
    let padded = format!("/api/orders/1002?{}id=1003", "&".repeat(600));
    assert_eq!(p("GET", &padded, ""), ["pollution"]);
    let filler = (0..600)
        .map(|i| format!("f{i}=1&"))
        .collect::<Vec<_>>()
        .concat();
    assert_eq!(
        p("GET", &format!("/api/orders/1002?{filler}id=1003"), ""),
        ["pollution"]
    );
    // every value of a repeated parameter, whichever the application reads
    assert_eq!(
        p("GET", "/api/orders/1002?id=1003&id=1002", ""),
        ["pollution"]
    );
    assert_eq!(
        p("PATCH", "/api/orders/1002", "id=1002&id=1003"),
        ["pollution"]
    );
    assert_eq!(
        p("PATCH", "/api/orders/1002", "id=1003&id=1002"),
        ["pollution"]
    );
    assert_eq!(
        p(
            "PATCH",
            "/api/orders/1002",
            &format!("{}id=1002&note=x&id=1003", "&".repeat(300))
        ),
        ["pollution"]
    );
    assert_eq!(
        p(
            "PUT",
            "/api/orders/1002",
            r#"{"id":1002,"note":"x","id":1003}"#
        ),
        ["pollution"],
        "duplicate JSON keys"
    );
    let multipart = |a: &str, b: &str| {
        format!(
            "--XX\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n{a}\r\n--XX\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n{b}\r\n--XX--\r\n"
        )
    };
    let mp = Some("multipart/form-data; boundary=XX");
    let hit = t.req_as(
        MALLORY,
        "PUT",
        "/api/orders/1002",
        mp,
        &multipart("1002", "1003"),
        T0,
    );
    assert_eq!(T::signals(&hit), ["pollution"], "multipart");
    let hit = t.req_as(
        MALLORY,
        "PUT",
        "/api/orders/1002",
        mp,
        &multipart("1002", "1002"),
        T0,
    );
    assert_eq!(hit, None);
    // the declared type lies: JSON sent as a form, a form sent as JSON
    let form = Some("application/x-www-form-urlencoded");
    let hit = t.req_as(
        MALLORY,
        "PUT",
        "/api/orders/1002",
        form,
        r#"{"id":1003}"#,
        T0,
    );
    assert_eq!(T::signals(&hit), ["pollution"]);
    let json = Some("application/json");
    let hit = t.req_as(
        MALLORY,
        "PUT",
        "/api/orders/1002",
        json,
        "note=x&id=1003",
        T0,
    );
    assert_eq!(T::signals(&hit), ["pollution"]);
    // a JSON body is not also read as a form: `&id=` inside a string is text
    assert!(
        p(
            "PUT",
            "/api/orders/1002",
            r#"{"note":"see a&id=1003 b","id":1002}"#
        )
        .is_empty()
    );
    assert!(p("PUT", "/api/orders/1002", r#"{"note":"a&id=1003"}"#).is_empty());
    assert!(p("PATCH", "/api/orders/1002", "id=1002&id=1002&note=a").is_empty());
    let off = T::new(&format!("pollution = false\n{ORDERS}"));
    off.own(MALLORY, &["1002"]);
    assert_eq!(
        off.req(MALLORY, "GET", "/api/orders/1002?id=1003", "", T0),
        None
    );
}

#[test]
fn own_objects_are_never_refused_however_many() {
    // the defaults, action = "block": a customer opening 60 of her orders, twice, after
    // listing them in pages of 20
    let t = T::new(&format!("action = \"block\"\n{ORDERS}"));
    for page in 0..3u64 {
        let items: Vec<String> = (0..20)
            .map(|i| format!("{{\"id\":{}}}", 4000 + page * 20 + i))
            .collect();
        let body = format!("{{\"orders\":[{}]}}", items.join(","));
        t.answer(
            ALICE,
            "GET",
            &format!("/api/orders?page={page}"),
            200,
            &[],
            &body,
            T0,
        );
    }
    for _ in 0..2 {
        for id in 4000..4060 {
            assert_eq!(t.get(ALICE, &id.to_string(), 200, T0 + 1), None, "{id}");
        }
    }
    let w = t.window(ALICE);
    assert_eq!((w.distinct, w.unowned, w.flagged), (0, 0, false));
}

#[test]
fn padded_and_suffixed_ids_are_judged() {
    let t = T::new(&format!("unowned = 1\nsequential = 0\n{ORDERS}"));
    let padded = format!("{}1077", "0".repeat(300));
    let hit = t.answer(
        MALLORY,
        "GET",
        &format!("/api/orders/{padded}"),
        200,
        &[("content-type", "application/json")],
        r#"{"id": 1077}"#,
        T0,
    );
    assert_eq!(
        T::signals(&hit),
        ["unowned"],
        "zeros are stripped before the length cap"
    );
    assert!(!t.owns(MALLORY, "1077"), "and its answer teaches nothing");
    // a value too long to be an id is an opaque object, judged
    let long = "a1".repeat(200);
    assert_eq!(T::signals(&t.get(MALLORY, &long, 200, T0)), ["unowned"]);
    // matrix parameters are stripped, as servlet containers do
    t.own(ALICE, &["42"]);
    assert_eq!(
        T::signals(&t.get(ALICE, "42;jsessionid=x", 200, T0)),
        Vec::<&str>::new()
    );
    assert_eq!(learn::normalize("5.0").as_deref(), Some("5"));
    assert_eq!(learn::normalize("5.5").as_deref(), Some("5.5"));
}

#[test]
fn objects_numbered_per_parent_are_scoped() {
    let t = T::new(
        "unowned = 1\nsequential = 0\n[[bola.endpoints]]\npath = \"/t/{tenant}/invoices/{id}\"\n",
    );
    let json = [("content-type", "application/json")];
    t.answer(
        ALICE,
        "GET",
        "/t/acme/invoices",
        200,
        &json,
        r#"{"invoices": [{"id": 5}]}"#,
        T0,
    );
    let get = |tenant: &str| {
        t.answer(
            ALICE,
            "GET",
            &format!("/t/{tenant}/invoices/5"),
            200,
            &[],
            "",
            T0 + 1,
        )
    };
    assert!(get("acme").is_none(), "her own tenant's invoice 5");
    assert_eq!(
        T::signals(&get("globex")),
        ["unowned"],
        "another tenant's invoice 5"
    );
    // a create's Location is scoped the same way
    t.answer(
        ALICE,
        "POST",
        "/t/acme/invoices",
        201,
        &[("location", "/t/acme/invoices/9")],
        "",
        T0,
    );
    let get9 = |tenant: &str| {
        t.answer(
            ALICE,
            "GET",
            &format!("/t/{tenant}/invoices/9"),
            200,
            &[],
            "",
            T0 + 2,
        )
    };
    assert!(get9("acme").is_none());
    assert_eq!(T::signals(&get9("initech")), ["unowned"]);
}
