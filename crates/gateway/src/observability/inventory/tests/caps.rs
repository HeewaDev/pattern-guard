use super::*;
use crate::observability::apispec::ApiSpec;

#[test]
fn templates_are_capped() {
    let inv = Inventory::default();
    let long = format!("/{}", "{n}a/".repeat(10_000));
    let longer = format!("{long}x");
    inv.observe(&obs("GET", &long, 200), None, ONE);
    inv.observe(&obs("GET", &longer, 200), None, ONE);
    inv.observe(&obs("GET", "/api/items/{n}", 200), None, ONE);
    let mut blocked = obs("GET", "/api/items/{n}", 403);
    (blocked.blocked, blocked.evidence, blocked.used) = (true, false, false);
    inv.observe(&blocked, None, ONE);
    let v: serde_json::Value = serde_json::from_str(&inv.to_json()).unwrap();
    assert_eq!(v["count"], 2, "both long paths share one capped entry");
    let routes = v["routes"].as_array().unwrap();
    for r in routes {
        assert!(r["route"].as_str().unwrap().len() <= 4 + MAX_TEMPLATE + 3);
    }
    let items = routes
        .iter()
        .find(|r| r["route"] == "GET /api/items/{n}")
        .unwrap();
    assert_eq!(items["stats"]["requests"], 2);
    assert_eq!(items["stats"]["blocked"], 1);
    let long = routes
        .iter()
        .find(|r| r["route"].as_str().unwrap().ends_with('…'))
        .unwrap();
    assert_eq!(long["stats"]["requests"], 2);
}

#[test]
fn parameters_are_capped_per_route_and_in_all() {
    let inv = Inventory::default();
    let params: Vec<(String, ValueType)> = (0..100)
        .map(|i| (format!("query:p{i}"), ValueType::Integer))
        .collect();
    let mut o = obs("GET", "/a", 200);
    o.params = Some((&params, 0));
    inv.observe(&o, None, learn(10));
    let snap = inv.snapshot();
    assert_eq!(snap[0].1.params.len(), MAX_PARAMS_PER_ROUTE);
    // a key that is too long is not learned
    let long = vec![(format!("query:{}", "k".repeat(200)), ValueType::String)];
    let mut o = obs("GET", "/b", 200);
    o.params = Some((&long, 0));
    inv.observe(&o, None, learn(10));
    let b = inv
        .snapshot()
        .into_iter()
        .find(|(k, _)| k == "GET /b")
        .unwrap();
    assert!(b.1.params.is_empty());
    assert_eq!(b.1.sampled, 1);
    // the global cap
    let inv = Inventory::default();
    let routes = MAX_PARAMS / MAX_PARAMS_PER_ROUTE + 10;
    for i in 0..routes {
        // under parents of at most 64 children, so none is collapsed
        let t = format!("/a{}/b{}", i / 64, i % 64);
        let mut o = obs("GET", &t, 200);
        o.params = Some((&params, 0));
        inv.observe(&o, None, learn(10));
    }
    assert_eq!(inv.lock().params, MAX_PARAMS);
    let total: usize = inv.snapshot().iter().map(|(_, r)| r.params.len()).sum();
    assert_eq!(total, MAX_PARAMS);
}

#[test]
fn types_auth_and_learning() {
    let inv = Inventory::default();
    let req = |page: ValueType, extra: bool, auth: u8| {
        let mut p = vec![("query:page".to_string(), page)];
        if extra {
            p.push(("query:debug".to_string(), ValueType::Boolean));
        }
        let mut o = obs("GET", "/items", 200);
        o.params = Some((&p, auth));
        inv.observe(&o, None, learn(3))
    };
    assert!(req(ValueType::Integer, false, auth::BEARER).is_empty());
    assert!(req(ValueType::Integer, false, 0).is_empty());
    assert!(req(ValueType::String, false, auth::BEARER).is_empty());
    // the 4th clean request is past the learning period: a new parameter is a change
    let a = req(ValueType::Integer, true, 0);
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].kind, AlertKind::Change);
    assert_eq!(a[0].param, Some(("query:debug".into(), ValueType::Boolean)));
    assert!(a[0].logged);
    assert!(
        req(ValueType::Integer, true, 0).is_empty(),
        "once per parameter"
    );
    let (_, r) = &inv.snapshot()[0];
    assert_eq!(
        (r.sampled, r.auth_with, r.auth_schemes),
        (5, 2, auth::BEARER)
    );
    let page = &r.params["query:page"];
    assert_eq!(page.seen, 5);
    assert_eq!(page.main_type(), ValueType::Integer);
    assert_eq!(page.types[ValueType::String.index()], 1);
}

#[test]
fn alert_lines_are_budgeted() {
    let inv = Inventory::default();
    let spec = ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {}}"#).unwrap();
    let mut logged = 0;
    for i in 0..200 {
        let t = format!("/s{}/x{}", i / 50, i % 50);
        let a = against(&inv, &mut obs("GET", &t, 200), &spec, ONE);
        assert_eq!(a.len(), 1);
        logged += a[0].logged as usize;
    }
    assert_eq!(logged, ALERT_LINES_PER_MIN as usize);
    let mut later = obs("GET", "/later", 200);
    later.now += 60;
    assert!(against(&inv, &mut later, &spec, ONE)[0].logged, "refilled");
}

/// The inventory at its caps with the longest keys: 10 000 routes of 512-byte
/// templates and 100 000 parameters of 128-byte keys.
/// `cargo test --release -p pattern-guard-gateway --lib -- --ignored inventory_at_full_caps --nocapture`
#[test]
#[ignore]
#[cfg(target_os = "linux")]
fn measure_inventory_at_full_caps() {
    let rss = || -> f64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let kb: f64 = s
            .lines()
            .find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap();
        kb / 1024.0
    };
    let before = rss();
    let inv = Inventory::default();
    let per_route = MAX_PARAMS / MAX_ROUTES;
    for i in 0..MAX_ROUTES {
        let t = format!("/{i:06}{}", "r".repeat(MAX_TEMPLATE));
        let params: Vec<(String, ValueType)> = (0..per_route)
            .map(|j| {
                (
                    format!("query:{j:04}{}", "k".repeat(MAX_PARAM_KEY - 12)),
                    ValueType::String,
                )
            })
            .collect();
        let mut o = obs("GET", &t, 200);
        for s in 0..MAX_STATUSES as u16 {
            o.status = 200 + s;
            inv.observe(&o, None, learn(10));
        }
        o.params = Some((&params, auth::BEARER));
        inv.observe(&o, None, learn(10));
    }
    assert_eq!(inv.len(), MAX_ROUTES);
    assert_eq!(inv.lock().params, MAX_PARAMS);
    let grown = rss() - before;
    let t = std::time::Instant::now();
    let saved = serde_json::to_vec(&inv.export()).unwrap();
    println!(
        "inventory at full caps: RSS +{grown:.1} MiB, state file {:.1} MB, export {:.0?}",
        saved.len() as f64 / 1e6,
        t.elapsed()
    );
}
