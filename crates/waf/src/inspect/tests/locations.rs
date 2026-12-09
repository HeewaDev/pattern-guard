//! Where values are found: locations, body types, headers, and what the observer sees.

use crate::inspect::{HttpRequest, Inspection, Inspector};

#[test]
fn the_observer_sees_every_value_with_its_score() {
    let w = Inspector::new();
    let headers = vec![("User-Agent".to_string(), "Mozilla/5.0".to_string())];
    let req = HttpRequest {
        path_and_query: "/p?q=Blue+Jacket&id=1%20OR%201%3D1&n=a%2F*b*%2F",
        headers: &headers,
        content_type: Some("application/json"),
        body: br#"{"a": "same", "b": "same", "c": "<script>alert(1)</script>"}"#,
    };
    let mut seen: Vec<(String, String, Option<f64>)> = Vec::new();
    let observed = w.inspect_observed(&req, w.limits(), &mut |v| {
        seen.push((
            v.location.to_string(),
            v.normalised.to_string(),
            v.top.map(|t| t.1),
        ))
    });
    let plain = w.inspect(&req);
    let key = |i: &Inspection| {
        i.findings
            .iter()
            .map(|f| (f.location.clone(), f.score))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&observed), key(&plain), "observing changes nothing");
    let get = |loc: &str| seen.iter().find(|s| s.0 == loc).cloned();
    assert_eq!(
        get("query:q"),
        Some(("query:q".into(), "blue jacket".into(), None))
    );
    assert!(get("query:id").unwrap().2.unwrap() >= 7.0);
    // below `min_score` (no finding), the score is still reported
    let weak = get("query:n").unwrap().2.unwrap();
    assert!(weak > 0.0 && weak < w.min_score, "{weak}");
    assert!(plain.findings.iter().all(|f| f.location != "query:n"));
    assert!(get("path").is_some() && get("header:user-agent").is_some());
    assert!(get("json.c").unwrap().2.unwrap() >= 7.0);
    // a JSON string inspected clean once is not repeated
    assert_eq!(seen.iter().filter(|s| s.1 == "same").count(), 1);
}

#[test]
fn multibyte_shell_argument_does_not_panic() {
    // used to slice a `&str` inside 'é' (`a[1..2]`) and panic the connection's task
    let w = Inspector::new();
    for v in [";cat -é", "a;id -ü", "x|cat -€"] {
        let _ = w.inspect_value("query:x", v, true);
    }
    let headers = vec![("user-agent".to_string(), "Mozilla;cat -é".to_string())];
    let _ = w.inspect(&HttpRequest {
        path_and_query: "/search?q=%3Bcat%20-%C3%A9",
        headers: &headers,
        content_type: None,
        body: b"",
    });
}

#[test]
fn locations_and_body_types() {
    let w = Inspector::new();
    let headers = vec![
        ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
        (
            "X-Api-Version".to_string(),
            "${jndi:ldap://x/a}".to_string(),
        ),
        (
            "Cookie".to_string(),
            "sid=abc; pref=%27%20OR%20%271%27%3D%271".to_string(),
        ),
    ];
    let body = br#"{"user": {"name": "<script>alert(1)</script>", "$where": "1"}}"#;
    let r = w.inspect(&HttpRequest {
        path_and_query: "/search?q=shoes&id=1%20UNION%20SELECT%201,2--",
        headers: &headers,
        content_type: Some("application/json"),
        body,
    });
    let locs: Vec<(&str, &str)> = r
        .findings
        .iter()
        .filter(|f| f.score >= 7.0)
        .map(|f| (f.location.as_str(), f.class.as_str()))
        .collect();
    assert!(locs.contains(&("query:id", "sql_injection")), "{locs:?}");
    assert!(
        locs.contains(&("header:x-api-version", "jndi_injection")),
        "{locs:?}"
    );
    assert!(locs.contains(&("cookie:pref", "sql_injection")), "{locs:?}");
    assert!(locs.contains(&("json.user.name", "xss")), "{locs:?}");
    assert!(
        locs.contains(&("json.user-key", "nosql_injection")),
        "{locs:?}"
    );
    assert!(!locs.iter().any(|(l, _)| *l == "query:q"));
}

#[test]
fn other_headers_only_checked_for_jndi() {
    let w = Inspector::new();
    let headers = vec![(
        "Accept".to_string(),
        "text/html,*/*;q=0.8' or '1'='1".to_string(),
    )];
    let r = w.inspect(&HttpRequest {
        path_and_query: "/",
        headers: &headers,
        content_type: None,
        body: b"",
    });
    assert!(r.findings.is_empty());
    // except Shellshock: a CGI program gets every header as a variable
    let headers = vec![(
        "X-Anything".to_string(),
        "() { :; }; /bin/cat /etc/passwd".to_string(),
    )];
    let r = w.inspect(&HttpRequest {
        path_and_query: "/cgi-bin/status",
        headers: &headers,
        content_type: None,
        body: b"",
    });
    let top = r.top().expect("a finding");
    assert!(top.score >= 7.0, "{:?}", r.findings);
    assert_eq!(top.location, "header:x-anything");
    // a header that merely holds parentheses and braces is not one
    let headers = vec![(
        "X-Note".to_string(),
        "f() { return 1 } and (x) {y}".to_string(),
    )];
    let r = w.inspect(&HttpRequest {
        path_and_query: "/",
        headers: &headers,
        content_type: None,
        body: b"",
    });
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}
