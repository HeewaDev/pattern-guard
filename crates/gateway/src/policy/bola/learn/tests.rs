use crate::identity::Claim;
use crate::policy::bola::names::{self, Namespaces};

use super::*;

/// The namespaces of `words`.
fn space(words: &[&str]) -> Namespaces {
    let mut n = Namespaces::default();
    for w in words {
        n.add(names::noun(w).unwrap());
    }
    n
}

/// The owned-object key of `v` in the namespace `word`.
fn k(ns: &Namespaces, word: &str, v: &str) -> u64 {
    ns.key(ns.of(word).unwrap(), v).unwrap()
}

fn ids(json: &str, ns: &Namespaces, route: &str) -> Vec<u64> {
    json_ids(json.as_bytes(), ns, ns.of(route))
}

#[test]
fn ids_are_normalised() {
    assert_eq!(normalize(" 0042 ").as_deref(), Some("42"));
    assert_eq!(normalize("000").as_deref(), Some("0"));
    assert_eq!(
        normalize("123E4567-E89B-12D3-A456-426614174000").as_deref(),
        Some("123e4567-e89b-12d3-a456-426614174000")
    );
    assert_eq!(
        normalize("AbC").as_deref(),
        Some("AbC"),
        "other ids keep case"
    );
    assert_eq!(normalize("  "), None);
    assert_eq!(normalize(&"x".repeat(300)), None);
    assert!(is_word("me") && is_word("featured") && is_word("summer-sale"));
    assert!(!is_word("1077") && !is_word("Xk9fQ2") && !is_word("aBcDeF") && !is_word("o-12"));
    assert!(id_like_segment("1077") && id_like_segment("deadbeefdeadbeef"));
    assert!(!id_like_segment("orders") && !id_like_segment(""));
    // the same id in two namespaces is two keys
    let ns = space(&["orders", "products"]);
    assert_ne!(k(&ns, "order", "7"), k(&ns, "product", "7"));
    assert_eq!(k(&ns, "orders", "007"), k(&ns, "order", "7"));
}

#[test]
fn id_fields_anywhere_in_their_namespace() {
    let ns = space(&["orders", "customers", "products", "users"]);
    let got = ids(
        r#"{"data":[{"id":1077,"total":"9.50","customer_id":"c-9","items":[{"productId":5}]},
               {"id":"1078","note":"id 99"}],"page":{"next_ids":[1079,"1080"],"count":2},
               "ID":7,"user-id":8,"orderID":9,"uuid":"123E4567-E89B-12D3-A456-426614174000",
               "valid":true,"identity":"nope","idle":3,"paid":4,"width":5,"_id":10}"#,
        &ns,
        "orders",
    );
    let want = [
        k(&ns, "order", "1077"),
        k(&ns, "customer", "c-9"),
        k(&ns, "product", "5"),
        k(&ns, "order", "1078"),
        k(&ns, "order", "7"),
        k(&ns, "user", "8"),
        k(&ns, "order", "9"),
        k(&ns, "order", "123e4567-e89b-12d3-a456-426614174000"),
        k(&ns, "order", "10"),
    ];
    assert_eq!(got, want);
    // floats that are integers, negative and fractional numbers, null, objects
    assert_eq!(
        ids(r#"{"id":1.0e3}"#, &ns, "order"),
        [k(&ns, "order", "1000")]
    );
    assert!(
        ids(
            r#"{"id":-3,"order_id":1.5,"user_id":null,"product_id":{"a":1}}"#,
            &ns,
            "order"
        )
        .is_empty()
    );
    // a top-level array of objects, and an id list's objects are walked too
    assert_eq!(
        ids(r#"[{"id":1},{"id":2}]"#, &ns, "orders"),
        [k(&ns, "order", "1"), k(&ns, "order", "2")]
    );
    assert_eq!(
        ids(r#"{"ids":[{"id":3}]}"#, &ns, "orders"),
        [k(&ns, "order", "3")]
    );
    assert_eq!(
        ids(r#"{"order_ids":[4,"5"],"parentOrderId":6}"#, &ns, "x"),
        [
            k(&ns, "order", "4"),
            k(&ns, "order", "5"),
            k(&ns, "order", "6")
        ]
    );
}

#[test]
fn ids_of_other_resources_are_not_kept() {
    let ns = space(&["orders"]);
    // a catalog, by its key or by its route
    let catalog = r#"{"products":[{"id":1},{"id":2}]}"#;
    assert!(ids(catalog, &ns, "products").is_empty());
    assert!(
        ids(catalog, &ns, "orders").is_empty(),
        "the key wins over the route"
    );
    assert!(ids(r#"{"data":[{"id":1},{"id":2}]}"#, &ns, "products").is_empty());
    assert!(
        ids(r#"[{"id":1}]"#, &ns, "x").is_empty(),
        "an unknown route"
    );
    assert_eq!(
        ids(
            r#"{"data":[{"id":1}],"meta":{"product_id":2}}"#,
            &ns,
            "orders"
        ),
        [k(&ns, "order", "1")]
    );
    // what an order wraps is its own (line items, chosen products), not orders
    assert_eq!(
        ids(
            r#"{"id":100,"items":[{"id":150},{"id":151}],"customer":{"id":9}}"#,
            &ns,
            "orders"
        ),
        [k(&ns, "order", "100")]
    );
    // ... unless it shows its id last: the wrapped objects fall to the route
    assert_eq!(
        ids(r#"{"items":[{"id":150}],"id":100}"#, &ns, "orders"),
        [k(&ns, "order", "150"), k(&ns, "order", "100")]
    );
    // envelopes of envelopes, as GraphQL answers
    assert_eq!(
        ids(
            r#"{"data":{"orders":{"edges":[{"node":{"id":"T3"}}]}}}"#,
            &ns,
            "graphql"
        ),
        [k(&ns, "order", "T3")]
    );
    assert!(
        ids(
            r#"{"data":{"viewer":{"edges":[{"node":{"id":"T3"}}]}}}"#,
            &ns,
            "orders"
        )
        .is_empty()
    );
}

#[test]
fn caps_and_broken_documents() {
    let ns = space(&["orders"]);
    let o = |v: &str| k(&ns, "order", v);
    // what precedes a cut or a syntax error counts
    assert_eq!(
        ids(r#"{"items":[{"id":1},{"id":2},{"id":"#, &ns, "orders"),
        [o("1"), o("2")]
    );
    assert!(ids("not json", &ns, "orders").is_empty());
    // deeper than 32 levels is skipped, not followed
    let deep = format!("{}{{\"id\":1}}{}", "[".repeat(40), "]".repeat(40));
    assert!(ids(&deep, &ns, "orders").is_empty());
    let shallow = format!("{}{{\"id\":1}}{}", "[".repeat(20), "]".repeat(20));
    assert_eq!(ids(&shallow, &ns, "orders"), [o("1")]);
    // at most 1 000 items per array, MAX_IDS_PER_RESPONSE per response
    let many: Vec<String> = (0..1500).map(|i| format!("{{\"id\":{i}}}")).collect();
    assert_eq!(
        ids(&format!("[{}]", many.join(",")), &ns, "orders").len(),
        1000
    );
    let lists: Vec<String> = (0..5)
        .map(|j| {
            let v: Vec<String> = (0..900).map(|i| (j * 1000 + i).to_string()).collect();
            format!("\"l{j}_order_ids\":[{}]", v.join(","))
        })
        .collect();
    assert_eq!(
        ids(&format!("{{{}}}", lists.join(",")), &ns, "x").len(),
        MAX_IDS_PER_RESPONSE
    );
}

#[test]
fn responses_that_name_the_user_as_owner() {
    let ns = space(&["orders"]);
    let alice = Claim::new("https://id.example", "alice");
    let n42 = Claim::new("https://id.example", "42");
    let names = |json: &str, claim: Option<Claim>| {
        scan(json.as_bytes(), &ns, ns.of("orders"), claim).names_user
    };
    assert!(names(r#"{"id":7,"owner":"alice"}"#, Some(alice)));
    assert!(names(r#"{"id":7,"user_id":42}"#, Some(n42)));
    assert!(names(r#"{"id":7,"customerId":"42"}"#, Some(n42)));
    assert!(names(
        r#"{"data":{"id":7,"created_by":"alice"}}"#,
        Some(alice)
    ));
    assert!(names(r#"{"id":7,"owner":{"id":42,"name":"x"}}"#, Some(n42)));
    assert!(names(
        r#"{"order":{"owner":{"email":"alice"}}}"#,
        Some(alice)
    ));
    // someone else, other fields, arrays, too deep, no claim, another issuer: no
    assert!(!names(r#"{"id":7,"owner":"bob"}"#, Some(alice)));
    assert!(!names(
        r#"{"id":42,"total":"alice","note":"alice"}"#,
        Some(n42)
    ));
    assert!(!names(r#"{"id":7,"name":"alice"}"#, Some(alice)));
    assert!(!names(
        r#"{"id":7,"comments":[{"author":"alice"}]}"#,
        Some(alice)
    ));
    assert!(!names(r#"[{"owner":"alice"}]"#, Some(alice)));
    assert!(!names(r#"{"a":{"b":{"owner":"alice"}}}"#, Some(alice)));
    assert!(!names(
        r#"{"owner":{"friend":{"id":"alice"}}}"#,
        Some(alice)
    ));
    assert!(!names(r#"{"owner":"alice"}"#, None));
    // an answer names no issuer, so a claim matches under its own; that is why
    // `[identity]` gives no claim when tokens may come from several issuers
    let elsewhere = Claim::new("https://other.example", "alice");
    assert_ne!(elsewhere, alice, "the claim is bound to its issuer");
    assert!(names(r#"{"owner":"alice"}"#, Some(elsewhere)));
    // the ids are the same with or without the claim
    let doc = r#"{"id":7,"owner_id":42,"items":[{"order_id":8}]}"#;
    let with = scan(doc.as_bytes(), &ns, ns.of("orders"), Some(n42)).ids;
    assert_eq!(with, ids(doc, &ns, "orders"));
    assert_eq!(with, [k(&ns, "order", "7"), k(&ns, "order", "8")]);
}

#[test]
fn only_plain_json_is_learnable() {
    let mut h = hyper::HeaderMap::new();
    h.insert("content-type", "application/vnd.api+json".parse().unwrap());
    assert!(learnable(&h));
    h.insert("content-encoding", "gzip".parse().unwrap());
    assert!(!learnable(&h));
    let mut h = hyper::HeaderMap::new();
    h.insert("content-type", "text/html".parse().unwrap());
    assert!(!learnable(&h));
}
