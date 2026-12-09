use super::*;

#[test]
fn location_and_bodies_teach_ownership() {
    let t = T::new(&format!("unowned = 1\nsequential = 0\n{ORDERS}"));
    let c = t.state.compiled();
    let b = &c.bola;
    assert_eq!(
        b.location_keys("https://shop.example/api/orders/0042?x=1"),
        [t.key("42")]
    );
    assert_eq!(
        b.location_keys("/v1/orders/9f1c0d6e2b7a4c3d"),
        [t.key("9f1c0d6e2b7a4c3d")]
    );
    assert!(
        b.location_keys("/v1/orders/9f1c0d6e2b7a4c3d/items/12")
            .is_empty(),
        "only the last segment: the order is what the item was added to"
    );
    assert!(b.location_keys("/v1/carts/9f1c0d6e2b7a4c3d").is_empty());
    assert!(b.location_keys("/api/orders/new").is_empty(), "a word");
    assert!(b.location_keys("/thanks").is_empty());

    // a create answered 201 + Location, then a list answered with JSON
    let created = [("location", "/api/orders/7001")];
    assert_eq!(
        t.answer(ALICE, "POST", "/api/orders", 201, &created, "", T0),
        None
    );
    let list = r#"{"orders":[{"id":7002},{"id":7003}],"next":3}"#;
    t.answer(ALICE, "GET", "/api/orders?page=2", 200, &[], list, T0);
    for id in ["7001", "7002", "7003"] {
        assert_eq!(t.get(ALICE, id, 200, T0), None, "{id}");
    }
    assert!(
        t.get(ALICE, "7004", 200, T0).is_some(),
        "never returned to her"
    );
    assert!(
        t.get(MALLORY, "7002", 200, T0).is_some(),
        "alice's, not mallory's"
    );
    // a redirect's Location, or one on another status, names nothing created
    for (status, id) in [(302, "8001"), (303, "8002"), (200, "8003"), (204, "8004")] {
        let loc = format!("/api/orders/{id}");
        t.answer(
            MALLORY,
            "POST",
            "/api/login?return_to=x",
            status,
            &[("location", &loc)],
            "",
            T0,
        );
        assert!(!t.owns(MALLORY, id), "{status}");
    }
    // a bare id in an answer to the endpoint's own routes, a keyed one anywhere
    t.answer(
        ALICE,
        "GET",
        "/api/orders/recent",
        200,
        &[],
        r#"[{"id":7010}]"#,
        T0,
    );
    t.answer(
        ALICE,
        "GET",
        "/api/me/dashboard",
        200,
        &[],
        r#"{"last":{"order_id":7011}}"#,
        T0,
    );
    t.answer(
        ALICE,
        "GET",
        "/api/me/dashboard",
        200,
        &[],
        r#"{"data":[{"id":7012}]}"#,
        T0,
    );
    assert!(t.owns(ALICE, "7010") && t.owns(ALICE, "7011"));
    assert!(!t.owns(ALICE, "7012"), "a bare id of another route");
}

#[test]
fn ids_of_other_resources_never_own_an_endpoints_objects() {
    // the attack: list the product catalog (ids 1–1000), then read orders 1–1000
    let t = T::new(ORDERS);
    let catalog: Vec<String> = (1..=1000).map(|i| format!("{{\"id\":{i}}}")).collect();
    for body in [
        format!("{{\"products\":[{}]}}", catalog.join(",")),
        format!("{{\"data\":[{}]}}", catalog.join(",")),
        format!("[{}]", catalog.join(",")),
    ] {
        t.answer(MALLORY, "GET", "/api/products?page=1", 200, &[], &body, T0);
    }
    t.answer(
        MALLORY,
        "GET",
        "/api/orders",
        200,
        &[],
        r#"{"products":[{"id":1}]}"#,
        T0,
    );
    assert!(!t.owns(MALLORY, "100"));
    let hits: Vec<_> = (100..105)
        .map(|id| T::signals(&t.get(MALLORY, &id.to_string(), 200, T0)))
        .collect();
    assert!(hits[..4].iter().all(Vec::is_empty));
    assert_eq!(
        hits[4],
        ["unowned", "sequential"],
        "the fifth foreign order"
    );
    assert_eq!(
        t.state.learned.bola.learned_ids.load(Relaxed),
        0,
        "nothing kept"
    );
}

#[test]
fn a_large_answer_never_pushes_out_the_users_own_objects() {
    // alice lists her orders, then loads a 2 000-id catalog and a 2 000-order export
    let t = T::new(&format!("unowned = 3\n{ORDERS}"));
    t.answer(
        ALICE,
        "GET",
        "/api/orders",
        200,
        &[],
        r#"{"orders":[{"id":100},{"id":101},{"id":102},{"id":103}]}"#,
        T0,
    );
    let many = |key: &str, from: u64| {
        let v: Vec<String> = (from..from + 2000)
            .map(|i| format!("{{\"id\":{i}}}"))
            .collect();
        format!("{{\"{key}\":[{}]}}", v.join(","))
    };
    t.answer(
        ALICE,
        "GET",
        "/api/products",
        200,
        &[],
        &many("products", 1),
        T0,
    );
    t.answer(
        ALICE,
        "GET",
        "/api/orders/export",
        200,
        &[],
        &many("orders", 50_000),
        T0,
    );
    // (one answer adds at most half of max_ids_per_user)
    assert!(t.owns(ALICE, "50255") && !t.owns(ALICE, "50256"));
    for id in ["100", "101", "102", "103"] {
        assert!(t.owns(ALICE, id), "{id}");
        assert_eq!(t.get(ALICE, id, 200, T0), None, "{id}");
    }
}

#[test]
fn answers_that_name_the_user_as_owner_take_the_access_back() {
    let t = T::new(&format!("unowned = 2\n{ORDERS}"));
    let open = |name: &str, hash: u64, id: u64, owner: &str| {
        let who = User {
            hash,
            claim: Some(crate::identity::Claim::new("", name)),
        };
        let body = format!(r#"{{"id":{id},"owner":{{"id":"{owner}"}},"total":"9.50"}}"#);
        let hit = t.answer_as(
            Some(who),
            "GET",
            &format!("/api/orders/{id}"),
            200,
            &[],
            &body,
            T0,
        );
        T::signals(&hit)
    };
    // alice opens her orders without having listed them (a cached list): each answer
    // names her, so none counts, sequential as they are
    for id in 500..508 {
        assert!(open("alice", ALICE, id, "alice").is_empty(), "{id}");
    }
    assert_eq!((t.window(ALICE).unowned, t.window(ALICE).distinct), (0, 0));
    // mallory opens alice's: the answers name alice, not her
    assert!(open("mallory", MALLORY, 500, "alice").is_empty());
    assert_eq!(open("mallory", MALLORY, 501, "alice"), ["unowned"]);
    // her own order is judged before its answer; the answer takes it back, and it is hers
    // from then on
    assert_eq!(open("mallory", MALLORY, 9000, "mallory"), ["unowned"]);
    assert_eq!(t.window(MALLORY).unowned, 2);
    assert!(open("mallory", MALLORY, 9000, "mallory").is_empty());
    assert_eq!(open("mallory", MALLORY, 502, "alice"), ["unowned"]);
    assert_eq!(t.window(MALLORY).unowned, 3);
    // without a claim (tokens of several issuers), an answer naming her vouches for nothing
    let hit = t.answer(
        0xb0b,
        "GET",
        "/api/orders/600",
        200,
        &[],
        r#"{"id":600,"owner":"bob"}"#,
        T0,
    );
    assert_eq!(hit, None);
    assert_eq!(t.window(0xb0b).unowned, 1);
}

#[test]
fn response_reading_has_a_global_budget() {
    let t = T::new(&format!("unowned = 1\n{ORDERS}"));
    let bola = &t.state.learned.bola;
    let list = r#"{"orders":[{"id":7002},{"id":7003}]}"#;
    // all readers together already hold the budget: this answer isn't read
    bola.teed.store(store::MAX_TEED_BYTES - 10, Relaxed);
    t.answer(ALICE, "GET", "/api/orders", 200, &[], list, T0);
    assert!(!t.owns(ALICE, "7002"));
    assert_eq!(bola.unread.load(Relaxed), 1);
    assert_eq!(
        bola.teed.load(Relaxed),
        store::MAX_TEED_BYTES - 10,
        "nothing held"
    );
    // room again: read, and everything it held is given back
    bola.teed.store(0, Relaxed);
    t.answer(ALICE, "GET", "/api/orders", 200, &[], list, T0);
    assert!(t.owns(ALICE, "7002") && t.owns(ALICE, "7003"));
    assert_eq!(bola.teed.load(Relaxed), 0);
    let m = t.state.runtime.metrics.render_with(0, (0, 0, 1));
    assert!(
        m.contains("pattern_guard_bola_unread_responses_total 1"),
        "{m}"
    );
}

#[test]
fn requests_that_name_an_object_never_teach_it() {
    let t = T::new(&format!("unowned = 1\nsequential = 0\n{ORDERS}"));
    let json = [("content-type", "application/json")];
    // a sub-route, a filter echo, an error echo of a sent field, a method that isn't judged
    t.answer(
        MALLORY,
        "GET",
        "/api/orders/1077/items",
        200,
        &json,
        r#"{"order_id": 1077, "items": []}"#,
        T0,
    );
    t.answer(
        MALLORY,
        "GET",
        "/api/shipments?order_id=1078",
        200,
        &json,
        r#"{"filters": {"order_id": "1078"}, "data": []}"#,
        T0,
    );
    t.exchange(
        user(MALLORY),
        "POST",
        "/api/search",
        r#"{"order_id": 1079}"#,
        200,
        &json,
        r#"{"success": false, "order_id": 1079}"#,
        T0,
    );
    t.answer(
        MALLORY,
        "POST",
        "/api/orders/1080",
        200,
        &json,
        r#"{"id": 1080}"#,
        T0,
    );
    // the parents of a created object's Location
    t.answer(
        MALLORY,
        "POST",
        "/api/orders/1081/items",
        201,
        &[("location", "/api/orders/1081/items/5")],
        "",
        T0,
    );
    for id in ["1077", "1078", "1079", "1080", "1081"] {
        assert!(!t.owns(MALLORY, id), "{id}");
        assert_eq!(
            T::signals(&t.get(MALLORY, id, 200, T0 + 1)),
            ["unowned"],
            "{id}"
        );
    }
    // what the user didn't name still teaches: a list of their own orders
    t.answer(
        ALICE,
        "GET",
        "/api/orders?status=open",
        200,
        &json,
        r#"{"orders": [{"id": 5}, {"id": 6}]}"#,
        T0,
    );
    assert!(t.owns(ALICE, "5") && t.owns(ALICE, "6"));
    // a refused request's answer (forwarded in detect mode) teaches nothing
    let c = t.state.compiled();
    let (_, mut ticket) = c.bola.check(
        &t.state.learned.bola,
        &t.state.runtime.metrics,
        user(MALLORY),
        &parts("GET", "/api/orders?q=1%27%20OR%201=1", None),
        b"",
        T0,
    );
    ticket.refused(&t.state.learned.bola, true);
    let resp = Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(crate::proxy::full(Bytes::from(
            r#"{"orders": [{"id": 1090}]}"#,
        )))
        .unwrap();
    let resp = ticket.settle(&t.state, &Method::GET, 200, resp);
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(resp.into_body().collect())
        .unwrap();
    assert!(!t.owns(MALLORY, "1090"));
}

#[test]
fn objects_created_at_their_own_url_are_the_users() {
    let t = T::new(&format!("sequential = 0\n{ORDERS}\naction = \"block\"\n"));
    // an offline-first client creating orders under ids it chose
    for i in 0..8 {
        let id = format!("9f1c0d6e-2b7a-4c3d-8e9f-00000000000{i}");
        let hit = t.answer(
            ALICE,
            "PUT",
            &format!("/api/orders/{id}"),
            201,
            &[("location", &format!("/api/orders/{id}"))],
            "",
            T0 + i,
        );
        assert!(hit.is_none(), "create {i}");
        assert!(t.owns(ALICE, &id));
        assert!(t.get(ALICE, &id, 200, T0 + 10).is_none());
    }
    assert_eq!(t.window(ALICE).unowned, 0, "every create was taken back");
}

#[test]
fn compound_keys_and_envelopes_teach() {
    let t = T::new(&format!("unowned = 1\nsequential = 0\n{ORDERS}"));
    let json = [("content-type", "application/json")];
    t.answer(
        ALICE,
        "GET",
        "/api/orders",
        200,
        &json,
        r#"{"myOrders": [{"id": 1}]}"#,
        T0,
    );
    t.answer(
        ALICE,
        "GET",
        "/api/me",
        200,
        &json,
        r#"{"recentOrders": [{"id": 2}], "order_history": [{"id": 3}], "orderList": [{"id": 4}]}"#,
        T0,
    );
    t.answer(
        ALICE,
        "GET",
        "/api/orders",
        200,
        &json,
        r#"{"id": "req-1", "data": [{"id": 5}, {"id": 6}]}"#,
        T0,
    );
    for id in ["1", "2", "3", "4", "5", "6"] {
        assert!(t.owns(ALICE, id), "{id}");
    }
    // an order's line items stay items
    t.answer(
        ALICE,
        "GET",
        "/api/orders/7",
        200,
        &json,
        r#"{"id": 7, "items": [{"id": 70}]}"#,
        T0,
    );
    assert!(!t.owns(ALICE, "70"));
    // other resources under compound keys stay out
    t.answer(
        ALICE,
        "GET",
        "/api/me",
        200,
        &json,
        r#"{"customerAddresses": [{"id": 8}]}"#,
        T0,
    );
    assert!(!t.owns(ALICE, "8"));
}
