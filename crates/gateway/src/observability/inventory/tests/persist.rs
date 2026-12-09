use super::*;
use crate::hardening::classify::Class;

#[test]
fn a_restart_keeps_the_kept_children_and_the_lru_order() {
    use crate::observability::template::MAX_CHILDREN;
    let inv = Inventory::default();
    let mut o = obs("GET", "/users/search", 200);
    o.now = 1_000;
    from_clients(&inv, &mut o, 3, None);
    // more users than the parent keeps, all used after `search`
    for i in 0..=MAX_CHILDREN {
        let t = format!("/users/u-{}", "x".repeat(i + 1));
        let mut o = obs("GET", &t, 200);
        o.now = 2_000 + i as u64;
        from_clients(&inv, &mut o, 3, None);
    }
    assert_eq!(inv.prepare("GET", "/users/search", None).0, "/users/search");
    // the child that filled the parent is stored collapsed, not under its name
    let keys: Vec<String> = inv.snapshot().into_iter().map(|(k, _)| k).collect();
    assert!(keys.contains(&"GET /users/{param}".to_string()), "{keys:?}");
    assert!(
        !keys
            .iter()
            .any(|k| k.ends_with(&"x".repeat(MAX_CHILDREN + 1)))
    );
    let back = Inventory::default();
    back.restore(inv.export());
    // `search` was kept first, so it is kept after the restart too
    assert_eq!(
        back.prepare("GET", "/users/search", None).0,
        "/users/search"
    );
    assert_eq!(back.prepare("GET", "/users/zed", None).0, "/users/{param}");
    // and the most recently seen route is still the most recently seen
    let first = |i: &Inventory| i.snapshot().into_iter().next().map(|(k, _)| k);
    assert_eq!(first(&back), first(&inv));
}

#[test]
fn export_and_restore() {
    let inv = Inventory::default();
    let p = vec![("json:user.email".to_string(), ValueType::Email)];
    let mut o = obs("POST", "/users", 201);
    o.params = Some((&p, auth::BASIC));
    inv.observe(&o, None, ONE);
    inv.label("POST /users", Class::Email.bit() | Class::Card.bit());
    let saved = serde_json::to_string(&inv.export()).unwrap();
    let back = Inventory::default();
    let parsed: Persisted = serde_json::from_str(&saved).unwrap();
    assert_eq!(back.restore(parsed), (1, 1));
    let (k, r) = &back.snapshot()[0];
    assert_eq!(k, "POST /users");
    assert_eq!(r.params["json:user.email"].main_type(), ValueType::Email);
    assert_eq!(r.auth_schemes, auth::BASIC);
    assert_eq!(back.len(), 1);
    assert_eq!(back.sensitivity("POST /users"), Some(Class::Card));
    assert_eq!(r.responses_classified, 1);

    // caps are applied again to what a file holds, and junk is dropped
    let mut v: serde_json::Value = serde_json::from_str(&saved).unwrap();
    let route = v["routes"][0].clone();
    let mut many = Vec::new();
    for i in 0..(MAX_ROUTES + 50) {
        let mut r = route.clone();
        r["route"] = format!("GET /r{i}").into();
        many.push(r);
    }
    many.push(serde_json::json!({"route": "no-space"}));
    v["routes"] = many.into();
    v["routes"][0]["params"][0]["key"] = format!("json:{}", "x".repeat(500)).into();
    v["routes"][1]["params"][0]["types"] =
        serde_json::json!([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
    let parsed: Persisted = serde_json::from_value(v).unwrap();
    let back = Inventory::default();
    let (routes, _) = back.restore(parsed);
    assert_eq!(routes, MAX_ROUTES);
    let snap = back.snapshot();
    let r0 = snap.iter().find(|(k, _)| k == "GET /r0").unwrap();
    assert!(r0.1.params.is_empty(), "a key over the cap");
    let r1 = snap.iter().find(|(k, _)| k == "GET /r1").unwrap();
    assert_eq!(r1.1.params.values().next().unwrap().types[10], 11);
}
