//! GraphQL variables called `$where`.

use crate::inspect::inert::graphql_where_variables;
use crate::inspect::{HttpRequest, Inspector};

/// A GraphQL variable called `$where` is not Mongo's `$where`; the operator as a key,
/// also next to such a document or inside one of its strings, still blocks.
#[test]
fn graphql_where_variables_are_not_mongo_where() {
    let w = Inspector::new();
    let run = |body: &str| {
        w.inspect(&HttpRequest {
            path_and_query: "/graphql?operationName=MemberOffers",
            headers: &[],
            content_type: Some("application/json"),
            body: body.as_bytes(),
        })
        .max_score()
    };
    // a made-up operation of the recorded shape
    let query = "query MemberOffers($memberId: MemberId!, $where: MemberOffersInput) {\n  member(memberId: $memberId) {\n    id\n    offers(where: $where) {\n      ...OfferFields\n      __typename\n    }\n  }\n}";
    for q in [
        query.to_string(),
        query.replace("MemberOffersInput", "MemberOffersInput!"),
        query.replace("$where: MemberOffersInput", "$where: OfferFilter = {}"),
        "query Rewards($where: RewardsInput) { rewards(where: $where) { id } }".to_string(),
    ] {
        let body = serde_json::json!({
            "operationName": "MemberOffers",
            "variables": {"memberId": "m-1", "where": {"status": "ACTIVE"}},
            "query": q,
        });
        assert!(run(&body.to_string()) < 7.0, "{q}");
    }
    for body in [
        // the operator in the variables, in a string of the document, after it
        serde_json::json!({"query": query, "variables": {"where": {"$where": "sleep(5000)"}}}),
        serde_json::json!({"query": "query { users(filter: \"{\\\"$where\\\": \\\"sleep(100)\\\"}\") { id } }"}),
        serde_json::json!({"query": format!("{query} {{$where: function() {{ return true }}}}")}),
        serde_json::json!({"query": "query q($where: X) { a(where: $where) } , $where: sleep(5000)"}),
        serde_json::json!({"filter": "', $where: '1 == 1"}),
    ] {
        assert!(run(&body.to_string()) >= 7.0, "{body}");
    }
    assert!(graphql_where_variables(&query.to_lowercase()));
    for v in [
        "{$where: function() { return true }}",
        "query q { a(where: \"$where\") }",
        "query q($where: sleep(5000)) { a }",
        "query q($a: Int) { b(c: [$where]) }",
    ] {
        assert!(!graphql_where_variables(v), "{v}");
    }
}
