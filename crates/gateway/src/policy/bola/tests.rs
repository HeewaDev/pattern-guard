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

fn user(hash: u64) -> Option<User> {
    Some(User { hash, claim: None })
}

fn parts(method: &str, uri: &str, content_type: Option<&str>) -> Parts {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(ct) = content_type {
        b = b.header("content-type", ct);
    }
    b.body(()).unwrap().into_parts().0
}

impl T {
    fn new(bola: &str) -> Self {
        Self {
            state: crate::build_state(cfg(bola)).unwrap(),
        }
    }

    fn req(&self, user: u64, method: &str, uri: &str, body: &str, now: u64) -> Option<BolaHit> {
        let ct = if body.starts_with('{') {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        self.req_as(user, method, uri, Some(ct), body, now)
    }

    fn req_as(
        &self,
        who: u64,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        let c = self.state.compiled();
        let (hit, _unsettled) = c.bola.check(
            &self.state.learned.bola,
            &self.state.runtime.metrics,
            user(who),
            &parts(method, uri, content_type),
            body.as_bytes(),
            now,
        );
        hit
    }

    /// An access and its answer.
    fn get(&self, user: u64, id: &str, status: u16, now: u64) -> Option<BolaHit> {
        self.answer(
            user,
            "GET",
            &format!("/api/orders/{id}"),
            status,
            &[],
            "",
            now,
        )
    }

    /// A request of `who` and its answer (`headers`, and a JSON `body` read to the end).
    #[allow(clippy::too_many_arguments)]
    fn answer(
        &self,
        who: u64,
        method: &str,
        uri: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        self.answer_as(user(who), method, uri, status, headers, body, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_as(
        &self,
        who: Option<User>,
        method: &str,
        uri: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        self.exchange(who, method, uri, "", status, headers, body, now)
    }

    /// A request with a JSON body `sent` and its answer.
    #[allow(clippy::too_many_arguments)]
    fn exchange(
        &self,
        who: Option<User>,
        method: &str,
        uri: &str,
        sent: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        let c = self.state.compiled();
        let m = Method::from_bytes(method.as_bytes()).unwrap();
        let ct = (!sent.is_empty()).then_some("application/json");
        let (hit, ticket) = c.bola.check(
            &self.state.learned.bola,
            &self.state.runtime.metrics,
            who,
            &parts(method, uri, ct),
            sent.as_bytes(),
            now,
        );
        let mut resp = Response::builder().status(status);
        if !body.is_empty() {
            resp = resp.header("content-type", "application/json");
        }
        for (k, v) in headers {
            resp = resp.header(*k, *v);
        }
        let resp = resp
            .body(crate::proxy::full(Bytes::from(body.to_string())))
            .unwrap();
        let resp = ticket.settle(&self.state, &m, status, resp);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(resp.into_body().collect()).unwrap();
        hit
    }

    /// The owned-object key of order `id`.
    fn key(&self, id: &str) -> u64 {
        let c = self.state.compiled();
        c.bola.names.key(c.bola.endpoints[0].ns[0], id).unwrap()
    }

    fn own(&self, user: u64, ids: &[&str]) {
        let h: Vec<u64> = ids.iter().map(|v| self.key(v)).collect();
        let lim = self.state.compiled().bola.limits;
        for chunk in h.chunks(lim.per_response()) {
            self.state.learned.bola.learn(user, chunk, lim);
        }
    }

    fn owns(&self, user: u64, id: &str) -> bool {
        self.state.learned.bola.lock().owns(user, &[self.key(id)])
    }

    fn signals(hit: &Option<BolaHit>) -> Vec<&'static str> {
        hit.as_ref().map(|h| h.signals.clone()).unwrap_or_default()
    }

    fn window(&self, user: u64) -> store::Window {
        let ep = self.state.compiled().bola.endpoints[0].id;
        let g = self.state.learned.bola.lock();
        g.windows.peek(&(ep, user)).unwrap().clone()
    }

    fn level(&self) -> Option<(u32, u32)> {
        let ep = self.state.compiled().bola.endpoints[0].id;
        self.state.learned.bola.lock().baseline(ep)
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
