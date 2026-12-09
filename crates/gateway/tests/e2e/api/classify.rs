//! Sensitive responses label their routes; the decision log is masked.

use hyper::StatusCode;

use super::upstream::{inventory_route, start_api_gateway};
use crate::harness::{log_lines_where, send, test_dir, wait_for};

#[tokio::test]
async fn sensitive_responses_label_routes_and_the_log_is_masked() {
    use pattern_guard_gateway::hardening::classify::Class;
    // streamed (no response inspection) and buffered (response inspection on)
    for (name, extra) in [
        ("classify-streamed", "[api]\nclassify_one_in = 1\n"),
        (
            "classify-buffered",
            "[api]\nclassify_one_in = 1\n[response_inspection]\nenabled = true\naction = \"log\"\n",
        ),
    ] {
        let dir = test_dir(name);
        let (gw, log) = start_api_gateway(&dir, extra).await;
        let client = ("x-forwarded-for", "198.51.100.30");
        let r = send(gw.addr, "GET", "/api/cards/7", &[client], "").await;
        assert_eq!(r.status, StatusCode::OK, "{name}");
        assert!(
            r.body.contains("4111 1111 1111 1111"),
            "the response itself is untouched"
        );
        // two more clients confirm the route, so the draft lists it
        for ip in ["198.51.100.31", "198.51.100.32"] {
            send(
                gw.addr,
                "GET",
                "/api/cards/8",
                &[("x-forwarded-for", ip)],
                "",
            )
            .await;
        }
        send(gw.addr, "GET", "/api/orders/5", &[client], "").await;
        let inv = &gw.state.learned.inventory;
        wait_for("the card label", || {
            inv.sensitivity("GET /api/cards/{n}") == Some(Class::Card)
        })
        .await;
        let c = gw.state.compiled();
        assert_eq!(
            inv.sensitivity_of("GET", "/api/cards/9?x=1", c.api_spec.as_deref()),
            Some(Class::Card)
        );
        // an order number that passes Luhn and a request UUID are not sensitive
        let doc = || -> serde_json::Value {
            let routes = inv.snapshot();
            let r = routes.iter().find(|(k, _)| k == "GET /api/orders/{n}");
            serde_json::json!(r.map(|(_, r)| (r.responses_classified, r.data_classes)))
        };
        wait_for("the orders response classified", || doc()[0] == 1).await;
        assert_eq!(doc()[1], 0, "{name}");
        assert_eq!(inv.sensitivity("GET /api/orders/{n}"), None);
        let classified = || {
            inv.snapshot()
                .iter()
                .find(|(k, _)| k == "GET /api/cards/{n}")
                .map_or(0, |(_, r)| r.responses_classified)
        };
        wait_for("the three card responses classified", || classified() == 3).await;

        let v: serde_json::Value =
            serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
        let cards = inventory_route(&v, "GET /api/cards/{n}");
        assert_eq!(cards["data"]["sensitivity"], "card");
        assert_eq!(cards["data"]["classified"], 3);
        assert!(inventory_route(&v, "GET /api/orders/{n}")["data"]["sensitivity"].is_null());
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        assert!(
            m.contains("pattern_guard_responses_classified_total 4"),
            "{m}"
        );
        assert!(
            m.contains("pattern_guard_sensitive_responses_total{class=\"card\"} 3"),
            "{m}"
        );
        let draft = send(gw.admin, "GET", "/inventory/openapi.json", &[], "")
            .await
            .body;
        let d: serde_json::Value = serde_json::from_str(&draft).unwrap();
        assert_eq!(
            d["paths"]["/api/cards/{n}"]["get"]["x-pattern-guard"]["data"]["sensitivity"],
            "card"
        );

        // a logged request: the card number in its query is masked, the attack is not
        let r = send(
            gw.addr,
            "GET",
            "/api/search?card=4111111111111111&q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[client],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "detect mode");
        let is_search = |v: &serde_json::Value| {
            v["http"]["url"]
                .as_str()
                .is_some_and(|u| u.starts_with("/api/search"))
        };
        let lines = log_lines_where(&log, 1, is_search).await;
        let line = lines.iter().find(|v| is_search(v)).unwrap();
        assert_eq!(
            line["http"]["url"],
            "/api/search?card=4111********1111&q=%3Cscript%3Ealert(1)%3C/script%3E"
        );
        assert_eq!(line["pattern_guard"]["waf"][0]["location"], "query:q");
        assert!(
            !std::fs::read_to_string(&log)
                .unwrap()
                .contains("4111111111111111"),
            "no raw card number anywhere in the log"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn masking_keeps_the_url_structure_and_accounts_are_labelled() {
    use pattern_guard_gateway::hardening::classify::Class;
    let dir = test_dir("mask-structure");
    let (gw, log) = start_api_gateway(&dir, "[api]\nclassify_one_in = 1\n").await;
    let client = ("x-forwarded-for", "198.51.100.60");
    // an IBAN in the path, a card under an account name, an encoded `&`, `=`, `#` and `/`
    // in a value with an e-mail address, and an attack so the request is logged
    let target = "/api/accounts/DE89370400440532013000/balance?account_number=4111111111111111&q=x%26role%3Dadmin%23top%2Fa%20jane@example.com&x=%3Cscript%3Ealert(1)%3C/script%3E";
    let r = send(gw.addr, "GET", target, &[client], "").await;
    assert_eq!(r.status, StatusCode::OK, "detect mode");
    let is_accounts = |v: &serde_json::Value| {
        v["http"]["url"]
            .as_str()
            .is_some_and(|u| u.starts_with("/api/accounts/"))
    };
    let lines = log_lines_where(&log, 1, is_accounts).await;
    let line = lines.iter().find(|v| is_accounts(v)).unwrap();
    let url = line["http"]["url"].as_str().unwrap();
    assert_eq!(
        url,
        "/api/accounts/DE89**************3000/balance?account_number=4111********1111&q=x%26role%3Dadmin%23top%2Fa+j***@example.com&x=%3Cscript%3Ealert(1)%3C/script%3E"
    );
    // the logged URL has the parameters and segments the client sent, no more
    let params: Vec<&str> = url
        .split_once('?')
        .unwrap()
        .1
        .split('&')
        .map(|p| p.split('=').next().unwrap())
        .collect();
    assert_eq!(params, ["account_number", "q", "x"]);
    assert!(!url.contains('#'));
    assert_eq!(url.split('?').next().unwrap().matches('/').count(), 4);
    let all = std::fs::read_to_string(&log).unwrap();
    for raw in [
        "DE89370400440532013000",
        "4111111111111111",
        "jane@example.com",
    ] {
        assert!(!all.contains(raw), "{raw} in the log");
    }
    // the response is labelled: a card under `primaryAccountNumber`, an IBAN under
    // `bank_account`. The attack is no evidence, so its label waits until a clean request
    // adds the route.
    let r = send(
        gw.addr,
        "GET",
        "/api/accounts/DE89370400440532013000/balance",
        &[client],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let inv = &gw.state.learned.inventory;
    let c = gw.state.compiled();
    let spec = c.api_spec.as_deref();
    wait_for("the account labels", || {
        inv.sensitivity_of("GET", "/api/accounts/DE89370400440532013000/balance", spec)
            == Some(Class::Card)
    })
    .await;
    let route = inv.route_of("GET", "/api/accounts/DE89370400440532013000/balance", spec);
    assert_eq!(route, "GET /api/accounts/{hex}/balance");
    let (_, r) = inv
        .snapshot()
        .into_iter()
        .find(|(k, _)| *k == route)
        .unwrap();
    assert_eq!(Class::in_bits(r.data_classes), [Class::Iban, Class::Card]);
    let _ = std::fs::remove_dir_all(&dir);
}
