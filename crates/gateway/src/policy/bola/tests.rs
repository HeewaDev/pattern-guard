use std::sync::Arc;

use http_body_util::BodyExt;
use hyper::Request;

use super::*;
use crate::config::GatewayConfig;

const SECRET: &str = "bola-test-secret-bola-test-secret-0001";
const T0: u64 = 1_800_000_000;

fn cfg(bola: &str) -> GatewayConfig {
    GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n[identity]\nhs256_secret = \"{SECRET}\"\n[bola]\n{bola}\n"
    ))
    .unwrap()
}

const ORDERS: &str = "[[bola.endpoints]]\npath = \"/api/orders/{id}\"\nname = \"orders\"\n";

struct T {
    state: Arc<State>,
}

impl T {
    fn new(bola: &str) -> Self {
        Self {
            state: crate::build_state(cfg(bola)).unwrap(),
        }
    }

    fn req(&self, user: u64, method: &str, uri: &str, body: &str, now: u64) -> Option<BolaHit> {
        let c = self.state.compiled();
        let parts = Request::builder()
            .method(method)
            .uri(uri)
            .header(
                "content-type",
                if body.starts_with('{') {
                    "application/json"
                } else {
                    "application/x-www-form-urlencoded"
                },
            )
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let (hit, _unsettled) = c.bola.check(
            &self.state.learned.bola,
            &self.state.runtime.metrics,
            Some(User {
                hash: user,
                claim: None,
            }),
            &parts,
            body.as_bytes(),
            now,
        );
        hit
    }

    /// An access and its answer.
    fn get(&self, user: u64, id: &str, status: u16, now: u64) -> Option<BolaHit> {
        let c = self.state.compiled();
        let parts = Request::get(format!("/api/orders/{id}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let (hit, ticket) = c.bola.check(
            &self.state.learned.bola,
            &self.state.runtime.metrics,
            Some(User {
                hash: user,
                claim: None,
            }),
            &parts,
            b"",
            now,
        );
        let resp = Response::builder()
            .status(status)
            .body(crate::proxy::full(Bytes::new()))
            .unwrap();
        drop(ticket.settle(&self.state, &Method::GET, status, resp));
        hit
    }

    fn own(&self, user: u64, ids: &[&str]) {
        let h: Vec<u64> = ids.iter().filter_map(|v| learn::object_hash(v)).collect();
        let lim = self.state.compiled().bola.limits;
        self.state.learned.bola.learn(user, &h, lim);
    }

    fn signals(hit: &Option<BolaHit>) -> Vec<&'static str> {
        hit.as_ref().map(|h| h.signals.clone()).unwrap_or_default()
    }
}

use bytes::Bytes;

const ALICE: u64 = 0xa11c3;
const MALLORY: u64 = 0x6a11;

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
    let obj = |m: &str, p: &str| b.endpoints.iter().find_map(|e| e.object(&parts(m, p)));
    assert_eq!(
        obj("GET", "/api/users/7/orders/1077").as_deref(),
        Some("1077")
    );
    assert_eq!(
        obj("DELETE", "/API/Users/7/Orders/1077/").as_deref(),
        Some("1077")
    );
    assert_eq!(obj("GET", "/api/users/7/orders/1077/items"), None);
    assert_eq!(obj("GET", "/api/users/7/orders"), None);
    assert_eq!(obj("POST", "/api/users/7/orders/1077"), None, "methods");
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
    assert_eq!(obj("PUT", "/docs/1/v/2"), None);
    for bad in [
        "orders/{id}",
        "/orders/{}",
        "/orders/{id}/{id}",
        "/orders/x{id}",
        "/orders/*",
        "/orders",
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
}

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
    let m = t.state.runtime.metrics.render_with(0, (0, 0));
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
    // a user's own consecutive orders are not
    let t = T::new(&format!("unowned = 0\n{ORDERS}"));
    t.own(ALICE, &["500", "501", "502", "503", "504", "505"]);
    for id in ["500", "501", "502", "503", "504", "505"] {
        assert_eq!(t.get(ALICE, id, 200, T0), None);
    }
}

#[test]
fn many_distinct_objects_against_the_endpoints_normal_level() {
    let t = T::new(&format!(
        "unowned = 0\nsequential = 0\ndistinct = 8\n{ORDERS}"
    ));
    let ids: Vec<String> = (0..8).map(|i| (i * 1000 + 7).to_string()).collect();
    let r: Vec<&str> = ids.iter().map(String::as_str).collect();
    t.own(ALICE, &r);
    let hits: Vec<_> = r
        .iter()
        .map(|id| T::signals(&t.get(ALICE, id, 200, T0)))
        .collect();
    assert_eq!(
        hits[7],
        ["distinct"],
        "volume counts even for owned objects"
    );
    assert!(hits[..7].iter().all(Vec::is_empty));
    // where users normally open ~16 objects per window, 8 is normal: the threshold rises
    let t = T::new(&format!(
        "unowned = 0\nsequential = 0\ndistinct = 8\n{ORDERS}"
    ));
    for user in 0..40 {
        for i in 0..12 {
            t.get(100 + user, &format!("{}", user * 100 + i * 3), 200, T0);
        }
        // the window closes when the user comes back after window_secs
        t.get(100 + user, "1", 200, T0 + 900);
    }
    let level = t
        .state
        .learned
        .bola
        .lock()
        .baseline(t.state.compiled().bola.endpoints[0].id);
    assert_eq!(level.map(|l| l.1), Some(16));
    for i in 0..47 {
        assert_eq!(t.get(ALICE, &(50_000 + i * 7).to_string(), 200, T0), None);
    }
    let hit = t.get(ALICE, "60000", 200, T0).expect("3 × 16 reached");
    assert_eq!(hit.signals, ["distinct"]);
    assert_eq!(hit.counts[1], (48, 48));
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
    let mine = learn::object_hash("doc-1").unwrap();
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
    let off = T::new(&format!("pollution = false\n{ORDERS}"));
    off.own(MALLORY, &["1002"]);
    assert_eq!(
        off.req(MALLORY, "GET", "/api/orders/1002?id=1003", "", T0),
        None
    );
}

#[test]
fn location_and_bodies_teach_ownership() {
    let t = T::new(&format!("unowned = 1\nsequential = 0\n{ORDERS}"));
    let c = t.state.compiled();
    let b = &c.bola;
    assert_eq!(
        b.location_ids("https://shop.example/api/orders/0042?x=1"),
        [learn::object_hash("42").unwrap()]
    );
    assert_eq!(
        b.location_ids("/v1/carts/9f1c0d6e2b7a4c3d/items/12"),
        [
            learn::object_hash("9f1c0d6e2b7a4c3d").unwrap(),
            learn::object_hash("12").unwrap()
        ]
    );
    assert!(b.location_ids("/thanks").is_empty());

    // a create answered 201 + Location, then a list answered with JSON
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(async {
        let parts = Request::post("/api/orders")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let (_, ticket) = b.check(
            &t.state.learned.bola,
            &t.state.runtime.metrics,
            Some(User {
                hash: ALICE,
                claim: None,
            }),
            &parts,
            b"",
            T0,
        );
        let resp = Response::builder()
            .status(201)
            .header("location", "/api/orders/7001")
            .body(crate::proxy::full(Bytes::new()))
            .unwrap();
        drop(ticket.settle(&t.state, &Method::POST, 201, resp));

        let parts = Request::get("/api/orders?page=2")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let (_, ticket) = b.check(
            &t.state.learned.bola,
            &t.state.runtime.metrics,
            Some(User {
                hash: ALICE,
                claim: None,
            }),
            &parts,
            b"",
            T0,
        );
        let resp = Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(crate::proxy::full(Bytes::from_static(
                br#"{"orders":[{"id":7002},{"id":7003}],"next":3}"#,
            )))
            .unwrap();
        let resp = ticket.settle(&t.state, &Method::GET, 200, resp);
        // the client reads the body; the ids are known by the time it has
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body.starts_with(b"{\"orders\""), "passed through unchanged");
    });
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
        Some(User {
            hash: 1,
            claim: None,
        }),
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
        Some(User {
            hash: 1,
            claim: None,
        }),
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

#[test]
fn answers_that_name_the_user_as_owner_take_the_access_back() {
    let t = T::new(&format!("unowned = 2\n{ORDERS}"));
    let c = t.state.compiled();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let open = |name: &str, user: u64, id: u64, owner: &str| {
        let parts = Request::get(format!("/api/orders/{id}"))
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let who = User {
            hash: user,
            claim: Some(crate::identity::Claim::new("", name)),
        };
        let (hit, ticket) = c.bola.check(
            &t.state.learned.bola,
            &t.state.runtime.metrics,
            Some(who),
            &parts,
            b"",
            T0,
        );
        let body = format!(r#"{{"id":{id},"owner":{{"id":"{owner}"}},"total":"9.50"}}"#);
        let resp = Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(crate::proxy::full(Bytes::from(body)))
            .unwrap();
        let resp = ticket.settle(&t.state, &Method::GET, 200, resp);
        rt.block_on(resp.into_body().collect()).unwrap();
        T::signals(&hit)
    };
    // alice opens her orders without having listed them (a cached list): each answer
    // names her, so none counts, sequential as they are
    for id in 500..508 {
        assert!(open("alice", ALICE, id, "alice").is_empty(), "{id}");
    }
    // mallory opens alice's: the answers name alice, not her
    assert!(open("mallory", MALLORY, 500, "alice").is_empty());
    assert_eq!(open("mallory", MALLORY, 501, "alice"), ["unowned"]);
    // her own order is judged before its answer; the answer takes it back, and it is hers
    // from then on
    assert_eq!(open("mallory", MALLORY, 9000, "mallory"), ["unowned"]);
    let ep = c.bola.endpoints[0].id;
    let unowned = || {
        t.state
            .learned
            .bola
            .lock()
            .windows
            .peek(&(ep, MALLORY))
            .unwrap()
            .unowned
    };
    assert_eq!(unowned(), 2);
    assert!(open("mallory", MALLORY, 9000, "mallory").is_empty());
    assert_eq!(open("mallory", MALLORY, 502, "alice"), ["unowned"]);
    assert_eq!(unowned(), 3);
}
