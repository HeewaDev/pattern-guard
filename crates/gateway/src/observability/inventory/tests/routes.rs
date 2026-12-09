use super::super::testing::LEARN_FOR_TEST;
use super::*;
use crate::hardening::classify::Class;
use crate::observability::apispec::ApiSpec;

#[test]
fn shadow_and_zombie_against_a_spec() {
    let spec = ApiSpec::from_json_str(
        r#"{"openapi": "3.0.0", "paths": {
                "/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
                "/legacy": {"get": {}}}}"#,
    )
    .unwrap();
    let inv = Inventory::default();
    let day = 86_400;
    // documented, evidence: confirmed at once, no alert, the operation is used
    assert!(against(&inv, &mut obs("GET", "/orders/{n}", 200), &spec, ONE).is_empty());
    assert_eq!(inv.len(), 1);
    // no evidence (a 404, a 401, a request that isn't clean) is never a shadow API
    for (status, evidence) in [(404, false), (401, false), (200, false)] {
        let mut o = obs("GET", "/admin/export", status);
        o.evidence = evidence;
        o.served = status != 404;
        assert!(against(&inv, &mut o, &spec, ONE).is_empty());
    }
    assert_eq!(
        (inv.len(), inv.probation_len()),
        (1, 0),
        "no evidence, no route"
    );
    let a = against(&inv, &mut obs("GET", "/admin/export", 200), &spec, ONE);
    assert_eq!(a.len(), 1);
    assert_eq!(
        (a[0].kind, a[0].route.as_str()),
        (AlertKind::Shadow, "GET /admin/export")
    );
    assert!(against(&inv, &mut obs("GET", "/admin/export", 200), &spec, ONE).is_empty());
    let (_, r) = inv
        .snapshot()
        .into_iter()
        .find(|(k, _)| k == "GET /admin/export")
        .unwrap();
    assert_eq!(
        (r.confirmed, r.stats.requests),
        (true, 2),
        "counted from its first evidence"
    );
    // without a spec, nothing is a shadow
    assert!(
        inv.observe(&obs("GET", "/other", 200), None, ONE)
            .is_empty()
    );

    // zombies: counted from first sight in a spec, or the last use
    let legacy = |z: Vec<Alert>| -> Vec<Alert> {
        z.into_iter().filter(|a| a.route == "GET /legacy").collect()
    };
    let t0 = 1_000_000;
    assert!(inv.zombies(&spec, t0, 30 * day).is_empty());
    let z = legacy(inv.zombies(&spec, t0 + 30 * day, 30 * day));
    assert_eq!(z.len(), 1);
    assert_eq!((z[0].unused_days, z[0].last_used), (30, None));
    assert_eq!(z[0].kind, AlertKind::Zombie);
    assert!(
        legacy(inv.zombies(&spec, t0 + 60 * day, 30 * day)).is_empty(),
        "once"
    );
    // traffic that isn't clean (an attack) doesn't count as a use
    let mut attack = obs("GET", "/legacy", 200);
    attack.now = t0 + 61 * day;
    (attack.evidence, attack.used) = (false, false);
    against(&inv, &mut attack, &spec, ONE);
    assert!(inv.operations()["GET /legacy"].last_used.is_none());
    // a use clears it; 30 days later it is reported again
    let mut used = obs("GET", "/legacy", 200);
    used.now = t0 + 61 * day;
    against(&inv, &mut used, &spec, ONE);
    assert!(legacy(inv.zombies(&spec, t0 + 62 * day, 30 * day)).is_empty());
    let z = legacy(inv.zombies(&spec, t0 + 91 * day, 30 * day));
    assert_eq!(z.len(), 1);
    assert_eq!(z[0].last_used, Some(t0 + 61 * day));
    // a trusted request (the allow list) marks the operation as used, nothing else
    let routes = inv.len() + inv.probation_len();
    let op = spec
        .operations()
        .iter()
        .find(|o| o.path == "/legacy")
        .unwrap();
    inv.mark_used(op, t0 + 92 * day);
    assert_eq!(
        inv.operations()["GET /legacy"].last_used,
        Some(t0 + 92 * day)
    );
    assert_eq!(inv.len() + inv.probation_len(), routes);
    // operations that left the spec are forgotten
    let other =
        ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {"/new": {"get": {}}}}"#).unwrap();
    inv.zombies(&other, t0 + 92 * day, 30 * day);
    assert_eq!(inv.operations().len(), 1);
}

#[test]
fn undocumented_routes_need_evidence_from_enough_clients() {
    let spec = ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {}}"#).unwrap();
    let inv = Inventory::default();
    let p = vec![("query:page".to_string(), ValueType::Integer)];
    let mut o = obs("GET", "/admin/export", 200);
    o.params = Some((&p, 0));
    // one client, however often: on probation, no alert, nothing learned
    for _ in 0..10 {
        assert!(against(&inv, &mut o, &spec, LEARN_FOR_TEST).is_empty());
    }
    o.client = 2;
    assert!(against(&inv, &mut o, &spec, LEARN_FOR_TEST).is_empty());
    let (_, r) = &inv.snapshot()[0];
    assert!(!r.confirmed && r.params.is_empty() && r.sampled == 0);
    assert!(
        inv.export().routes.is_empty(),
        "probation is never persisted"
    );
    assert!(draft(&inv).is_empty(), "nor exported");
    // the third distinct client confirms it: a shadow API, and it learns
    o.client = 3;
    let a = against(&inv, &mut o, &spec, LEARN_FOR_TEST);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].kind, AlertKind::Shadow);
    let (_, r) = &inv.snapshot()[0];
    assert!(r.confirmed && r.params.contains_key("query:page"));
    assert_eq!(r.stats.requests, 12);
    assert_eq!(inv.export().routes.len(), 1);
    assert_eq!(draft(&inv), ["/admin/export"]);
    // one client is enough when it comes back on three different days (an admin)
    let inv = Inventory::default();
    let mut o = obs("GET", "/internal/debug", 200);
    for day in 0..3 {
        o.now = 1_000_000 + day * 86_400;
        let a = against(&inv, &mut o, &spec, LEARN_FOR_TEST);
        assert_eq!(a.len(), (day == 2) as usize, "day {day}");
    }
    // but not on one day, however often
    let inv = Inventory::default();
    let mut o = obs("GET", "/internal/debug", 200);
    for i in 0..100 {
        o.now = 1_000_000 + i * 60;
        assert!(against(&inv, &mut o, &spec, LEARN_FOR_TEST).is_empty());
    }
}

#[test]
fn junk_routes_never_keep_new_routes_out() {
    let inv = Inventory::default();
    // a route waiting for its second and third client
    let mut waiting = obs("GET", "/api/partner/sync", 200);
    from_clients(&inv, &mut waiting, 1, None);
    // a scanner: far more probes than probation holds, none of them evidence, and
    // requests to the waiting route that are no evidence either
    for i in 0..(MAX_PROBATION + MAX_ROUTES) {
        let t = format!("/probe{i}");
        let mut o = obs("GET", &t, 404);
        (o.evidence, o.used, o.served) = (false, false, false);
        inv.observe(&o, None, LEARN_FOR_TEST);
        let mut o = obs("GET", "/api/partner/sync", 401);
        (o.evidence, o.used) = (false, false);
        inv.observe(&o, None, LEARN_FOR_TEST);
    }
    assert_eq!(
        (inv.len(), inv.probation_len()),
        (0, 1),
        "junk adds no route and evicts none"
    );
    // the waiting route keeps its progress: two more clients confirm it
    waiting.client = 7;
    inv.observe(&waiting, None, LEARN_FOR_TEST);
    waiting.client = 8;
    inv.observe(&waiting, None, LEARN_FOR_TEST);
    assert_eq!(inv.len(), 1);
    // a new real route is still confirmed, learns and gets labels
    let p = vec![("query:q".to_string(), ValueType::String)];
    let mut o = obs("GET", "/api/search", 200);
    o.params = Some((&p, 0));
    from_clients(&inv, &mut o, 3, None);
    inv.label("GET /api/search", Class::Email.bit());
    assert_eq!(inv.len(), 2);
    assert_eq!(inv.sensitivity("GET /api/search"), Some(Class::Email));
    let snap = inv.snapshot();
    let (_, r) = snap.iter().find(|(k, _)| k == "GET /api/search").unwrap();
    assert!(r.confirmed && r.params.contains_key("query:q"));
    assert!(snap.len() <= MAX_ROUTES + MAX_PROBATION);
    // confirmed routes are bounded too: the least recently seen one makes room
    let inv = Inventory::default();
    let params = vec![("query:a".to_string(), ValueType::Integer)];
    let route = |i: usize| format!("/a{}/b{}/c{}", i / 4096, (i / 64) % 64, i % 64);
    for i in 0..(MAX_ROUTES + 5) {
        let t = route(i);
        let mut o = obs("GET", &t, 200);
        o.params = Some((&params, 0));
        inv.observe(&o, None, ONE);
    }
    assert_eq!(inv.len(), MAX_ROUTES);
    assert_eq!(
        inv.lock().params,
        MAX_ROUTES,
        "evicted routes give their parameters back"
    );
    let first = format!("GET {}", route(0));
    assert!(!inv.snapshot().iter().any(|(k, _)| *k == first));
}

#[test]
fn changes_against_the_spec() {
    let spec = ApiSpec::from_json_str(
        r#"{"openapi": "3.0.0", "paths": {"/orders": {
                "get": {"parameters": [{"name": "page", "in": "query"}]},
                "post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"sku": {"type": "string"}, "extra": {"type": "object"}}}}}}}}}}"#,
    )
    .unwrap();
    let inv = Inventory::default();
    let send = |method: &str, p: &[(&str, ValueType)]| {
        let p: Vec<_> = p.iter().map(|(k, t)| (k.to_string(), *t)).collect();
        let mut o = obs(method, "/orders", 200);
        o.params = Some((&p, 0));
        against(&inv, &mut o, &spec, learn(1000))
    };
    // the spec is the baseline: an undeclared parameter is reported at once
    assert!(send("GET", &[("query:page", ValueType::Integer)]).is_empty());
    let a = send(
        "GET",
        &[
            ("query:page", ValueType::Integer),
            ("query:admin", ValueType::Boolean),
        ],
    );
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].param.as_ref().unwrap().0, "query:admin");
    assert_eq!(a[0].spec_path.as_deref(), Some("/orders"));
    let a = send(
        "POST",
        &[
            ("json:sku", ValueType::String),
            ("json:role", ValueType::String),
            ("json:extra.x", ValueType::Integer),
        ],
    );
    assert_eq!(a.len(), 1, "a free-form object's fields are fine: {a:?}");
    assert_eq!(a[0].param.as_ref().unwrap().0, "json:role");
}

#[test]
fn labels_and_sensitivity() {
    let inv = Inventory::default();
    assert_eq!(inv.sensitivity_of("GET", "/api/cards/7", None), None);
    // a label never adds a route (sampled 404 pages can't fill probation); one that
    // arrives before its request is recorded applies when evidence adds the route
    inv.label("GET /api/cards/{n}", Class::Email.bit());
    assert_eq!((inv.len(), inv.probation_len()), (0, 0));
    assert_eq!(inv.sensitivity("GET /api/cards/{n}"), None);
    for i in 0..2 * MAX_PENDING_LABELS {
        inv.label(&format!("GET /missing/{i}"), Class::Card.bit());
    }
    assert_eq!(inv.lock().pending.len(), MAX_PENDING_LABELS, "bounded");
    inv.label("GET /api/cards/{n}", Class::Email.bit());
    inv.observe(&obs("GET", "/api/cards/{n}", 200), None, LEARN_FOR_TEST);
    assert_eq!(inv.sensitivity("GET /api/cards/{n}"), Some(Class::Email));
    inv.label("GET /api/cards/{n}", Class::Card.bit());
    inv.label("GET /api/cards/{n}", 0);
    assert_eq!(
        inv.sensitivity_of("GET", "/api/cards/7?x=1", None),
        Some(Class::Card),
        "sticky, most sensitive"
    );
    assert_eq!(
        inv.sensitivity_of("POST", "/api/cards/7", None),
        None,
        "per method"
    );
    let (_, r) = &inv.snapshot()[0];
    assert_eq!((r.responses_classified, r.stats.requests), (3, 1));
    assert_eq!((inv.len(), inv.probation_len()), (0, 1));
    // labels move with the route when it is confirmed
    let mut o = obs("GET", "/api/cards/{n}", 200);
    from_clients(&inv, &mut o, 3, None);
    assert_eq!((inv.len(), inv.probation_len()), (1, 0));
    assert_eq!(
        inv.sensitivity_of("GET", "/api/cards/8", None),
        Some(Class::Card)
    );
    // the route of a request uses the same templates as discovery
    assert_eq!(
        inv.route_of("GET", "/s/V1StGXR8_Z5jdHi6B-myT?x=1", None),
        "GET /s/{token}"
    );
}

#[test]
fn documented_routes_are_templated_from_their_operation() {
    use crate::observability::template::MAX_CHILDREN;
    let spec = ApiSpec::from_json_str(
        r#"{"openapi": "3.0.0", "paths": {
                "/users/{username}": {"get": {}},
                "/users/search": {"get": {}},
                "/files/{name}.json": {"get": {}},
                "/api/getS3PresignedURL": {"post": {}},
                "/api/listEC2InstancesByID": {"post": {}}}}"#,
    )
    .unwrap();
    let op = |i: Option<usize>| i.map(|i| spec.operation(i).unwrap().path.clone());
    let inv = Inventory::default();
    // a documented parameter never keeps the value, and one request confirms the
    // route, not the value
    for i in 0..=MAX_CHILDREN {
        let (t, o) = inv.prepare("GET", &format!("/users/user-{i}"), Some(&spec));
        assert_eq!(t, "/users/{param}");
        assert_eq!(op(o).as_deref(), Some("/users/{username}"));
        let mut ob = obs("GET", &t, 200);
        ob.op = o;
        inv.observe(&ob, Some(&spec), LEARN_FOR_TEST);
    }
    assert_eq!(inv.len(), 1, "one route for every profile");
    // a documented literal next to it stays itself: no false zombie, no change alert
    let (t, o) = inv.prepare("GET", "/users/search?q=x", Some(&spec));
    assert_eq!(t, "/users/search");
    assert_eq!(op(o).as_deref(), Some("/users/search"));
    // mixed segments keep their text
    assert_eq!(
        inv.prepare("GET", "/files/report-2026.json", Some(&spec)).0,
        "/files/{param}.json"
    );
    // operation names that look generated are matched before they could be taken for
    // a token, so two documented operations stay two
    let (a, oa) = inv.prepare("POST", "/api/getS3PresignedURL", Some(&spec));
    let (b, ob) = inv.prepare("POST", "/api/listEC2InstancesByID", Some(&spec));
    assert_eq!(
        (a.as_str(), b.as_str()),
        ("/api/getS3PresignedURL", "/api/listEC2InstancesByID")
    );
    assert_ne!(oa, ob);
    // without a spec they are values
    assert_eq!(
        inv.prepare("POST", "/api/getS3PresignedURL", None).0,
        "/api/{token}"
    );
    // the match is cached per path
    assert!(inv.lock().matches.len() >= 3);
}

#[test]
fn many_literal_children_share_one_route() {
    use crate::observability::template::MAX_CHILDREN;
    let name = |i: usize| -> String {
        (0..3)
            .map(|k| (b'a' + ((i / 26usize.pow(k)) % 26) as u8) as char)
            .collect()
    };
    // popular profiles: each confirmed by three clients, until the parent is full
    let inv = Inventory::default();
    for i in 0..=MAX_CHILDREN {
        let (t, _) = inv.prepare("GET", &format!("/users/{}", name(i)), None);
        assert_eq!(t, format!("/users/{}", name(i)));
        from_clients(&inv, &mut obs("GET", &t, 200), 3, None);
    }
    let (t, _) = inv.prepare("GET", "/users/newcomer", None);
    assert_eq!(t, "/users/{param}");
    assert_eq!(
        inv.prepare("GET", "/users/aaa", None).0,
        "/users/aaa",
        "kept"
    );
    // a scanner's probes stay on probation and teach nothing
    let inv = Inventory::default();
    for i in 0..200 {
        let (t, _) = inv.prepare("GET", &format!("/p/{}", name(i)), None);
        inv.observe(&obs("GET", &t, 200), None, LEARN_FOR_TEST);
    }
    assert_eq!(inv.prepare("GET", "/p/real", None).0, "/p/real");
    // a restored inventory keeps the collapsed shape
    let inv = Inventory::default();
    inv.confirm_for_test("GET", "/users/{param}");
    let saved = inv.export();
    let back = Inventory::default();
    back.restore(saved);
    assert_eq!(
        back.route_of("GET", "/users/bob", None),
        "GET /users/{param}"
    );
}
