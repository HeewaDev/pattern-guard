use super::*;

#[test]
fn endpoints_capture_the_object_parameter() {
    let c = cfg(
        "[[bola.endpoints]]\npath = \"/api/users/{user}/orders/{order}\"\n[[bola.endpoints]]\npath = \"/docs/{doc}/v/{ver}\"\nparam = \"doc\"\nmethods = [\"get\"]\n",
    );
    let b = Bola::compile(&c.bola, true).unwrap();
    let parts = |m: &str, p: &str| {
        Request::builder()
            .method(m)
            .uri(p)
            .body(())
            .unwrap()
            .into_parts()
            .0
    };
    let full = |m: &str, p: &str| b.endpoints.iter().find_map(|e| e.object(&parts(m, p)));
    let obj = |m: &str, p: &str| full(m, p).map(|(v, _)| v);
    assert_eq!(
        full("GET", "/api/users/7/orders/1077"),
        Some(("1077".to_string(), "7".to_string())),
        "the object and its scope: the other parameters"
    );
    assert_eq!(
        obj("DELETE", "/API/Users/7/Orders/1077/").as_deref(),
        Some("1077")
    );
    assert_eq!(obj("GET", "/api/users/7/orders/1077/items"), None);
    assert_eq!(obj("GET", "/api/users/7/orders"), None);
    // every method is captured; `methods` decides what is judged
    assert_eq!(obj("PUT", "/docs/1/v/2").as_deref(), Some("1"));
    assert!(!b.endpoints[1].allows("PUT") && b.endpoints[1].allows("GET"));
    assert!(
        b.endpoints[0].allows("DELETE") && !b.endpoints[0].allows("POST"),
        "the default methods"
    );
    // the canonical view: encoded, dot segments, doubled slashes
    assert_eq!(
        obj("GET", "/api/users/7/./orders//10%37%37").as_deref(),
        Some("1077")
    );
    assert_eq!(
        obj("GET", "/api/x/../users/7/orders/9").as_deref(),
        Some("9")
    );
    assert_eq!(
        obj("GET", "/docs/a%2Fb/v/2").as_deref(),
        Some("a/b"),
        "decoded value"
    );
    assert_eq!(obj("GET", "/docs/a+b/v/2").as_deref(), Some("a+b"));
    // the resource namespaces: the collection segment and the parameter's name
    let ns = |i: usize| -> Vec<&str> {
        (b.endpoints[i].ns.iter())
            .map(|&n| b.names.name(n))
            .collect()
    };
    assert_eq!(ns(0), ["order"]);
    assert_eq!(ns(1), ["doc"]);
    assert_eq!(
        b.endpoints[0].collection("/api/users/7/orders").as_deref(),
        Some("7")
    );
    assert_eq!(b.endpoints[0].collection("/api/users/7/orders/9"), None);
    assert_eq!(b.endpoints[0].collection("/api/users/7/carts"), None);
    let c = cfg(
        "[[bola.endpoints]]\npath = \"/api/purchases/{order_id}\"\n[[bola.endpoints]]\npath = \"/t/{tenant}/{invoice}\"\n[[bola.endpoints]]\npath = \"/v2/orders/{uuid}\"\n",
    );
    let b = Bola::compile(&c.bola, true).unwrap();
    let ns = |i: usize| -> Vec<&str> {
        (b.endpoints[i].ns.iter())
            .map(|&n| b.names.name(n))
            .collect()
    };
    assert_eq!(ns(0), ["purcha", "order"], "either name");
    assert_eq!(ns(1), ["invoic"], "the parameter's name");
    assert_eq!(ns(2), ["order"], "shared with no one else's namespace list");
    assert_eq!(
        b.endpoints[0].ns[1], b.endpoints[2].ns[0],
        "one namespace, two endpoints"
    );
    for bad in [
        "orders/{id}",
        "/orders/{}",
        "/orders/{id}/{id}",
        "/orders/x{id}",
        "/orders/*",
        "/orders",
        "/{id}",
        "/{tenant}/{uuid}",
    ] {
        let c = cfg(&format!("[[bola.endpoints]]\npath = \"{bad}\"\n"));
        assert!(Bola::compile(&c.bola, true).is_err(), "{bad}");
    }
    let c = cfg("[[bola.endpoints]]\npath = \"/o/{id}\"\nparam = \"nope\"\n");
    assert!(Bola::compile(&c.bola, true).is_err());
}

#[test]
fn sensitivity_and_overrides() {
    let c = cfg(
        "[[bola.endpoints]]\npath = \"/a/{id}\"\n[[bola.endpoints]]\npath = \"/b/{id}\"\nsensitivity = \"high\"\nunowned = 1\n",
    );
    let b = Bola::compile(&c.bola, true).unwrap();
    let normal = Thresholds {
        unowned: 5,
        distinct: 50,
        sequential: 5,
        not_found: 10,
    };
    assert_eq!(b.endpoints[0].thresholds(None), normal);
    let high = Thresholds {
        unowned: 3,
        distinct: 25,
        sequential: 3,
        not_found: 5,
    };
    assert_eq!(
        b.endpoints[0].thresholds(Some(Sensitivity::High)),
        high,
        "the label hook"
    );
    assert_eq!(
        b.endpoints[1].thresholds(None),
        Thresholds { unowned: 1, ..high },
        "explicit thresholds win"
    );
    assert_eq!(
        b.endpoints[1]
            .thresholds(Some(Sensitivity::Normal))
            .distinct,
        25,
        "the configured sensitivity wins over a label"
    );
    // the inventory's data labels: personal data rarer than an e-mail address is High
    use crate::hardening::classify::Class;
    assert_eq!(classification_label(None), None);
    assert_eq!(classification_label(Some(Class::Email)), None);
    for c in [
        Class::Phone,
        Class::Iban,
        Class::Secret,
        Class::NationalId,
        Class::Card,
    ] {
        assert_eq!(
            classification_label(Some(c)),
            Some(Sensitivity::High),
            "{c:?}"
        );
    }
}

#[test]
fn only_verified_users_on_configured_endpoints_are_judged() {
    let t = T::new(&format!("unowned = 1\n{ORDERS}"));
    let c = t.state.compiled();
    let parts = Request::get("/api/orders/5")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let (hit, ticket) = c.bola.check(
        &t.state.learned.bola,
        &t.state.runtime.metrics,
        None,
        &parts,
        b"",
        T0,
    );
    assert!(hit.is_none() && ticket.user.is_none());
    let other = Request::get("/api/products/5")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let (hit, ticket) = c.bola.check(
        &t.state.learned.bola,
        &t.state.runtime.metrics,
        user(1),
        &other,
        b"",
        T0,
    );
    assert!(
        hit.is_none() && ticket.access.is_none() && ticket.user == Some(1),
        "learns only"
    );
    // words name routes (`/api/orders/recent`), not objects
    let recent = Request::get("/api/orders/recent")
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let (hit, ticket) = c.bola.check(
        &t.state.learned.bola,
        &t.state.runtime.metrics,
        user(1),
        &recent,
        b"",
        T0,
    );
    assert!(hit.is_none() && ticket.access.is_none());
    // disabled, or without endpoints: nothing at all
    for extra in [
        "enabled = false\n[[bola.endpoints]]\npath = \"/api/orders/{id}\"\n",
        "",
    ] {
        let t = T::new(&format!("unowned = 1\n{extra}"));
        assert!(!t.state.compiled().bola.active());
        assert_eq!(t.get(MALLORY, "5", 200, T0), None);
    }
}

#[test]
fn config_is_validated() {
    let bad = |s: &str| {
        GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n[identity]\nhs256_secret = \"{SECRET}\"\n[bola]\n{s}\n"
        ))
        .is_err()
    };
    assert!(!bad(ORDERS));
    assert!(bad("window_secs = 10"));
    assert!(bad("unowned = 5000"));
    assert!(bad("sequential = 17"), "more than a block holds");
    assert!(!bad("sequential = 16"));
    assert!(Bola::compile(&cfg(&format!("{ORDERS}sequential = 17\n")).bola, true).is_err());
    assert!(bad("factor = 0.5"));
    assert!(bad("shared_after = 9"));
    assert!(bad("max_users = 0"));
    assert!(bad("max_ids_per_user = 1"));
    assert!(bad("max_ids_per_user = 5000"));
    assert!(bad("max_response_bytes = 20000000"));
    assert!(bad("factor = nan"));
    assert!(bad("action = \"delay\""));
    assert!(bad("typo = 1"));
    assert!(bad(&format!("{ORDERS}sensitivity = \"secret\"\n")));
    assert!(
        bad(&format!("{ORDERS}unowned = 5000\n")) || {
            let c = cfg(&format!("{ORDERS}unowned = 5000\n"));
            Bola::compile(&c.bola, true).is_err()
        }
    );
    // endpoints need [identity]
    let no_identity = GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n[bola]\n{ORDERS}"
    ));
    assert!(no_identity.unwrap_err().contains("[identity]"));
    // the defaults
    let c = GatewayConfig::from_toml_str("upstream = \"http://127.0.0.1:1\"\n").unwrap();
    assert_eq!(c.bola.action, BolaAction::Log);
    assert_eq!(
        (
            c.bola.unowned,
            c.bola.distinct,
            c.bola.sequential,
            c.bola.not_found
        ),
        (5, 50, 5, 10)
    );
}
