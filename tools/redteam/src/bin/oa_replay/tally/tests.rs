use super::*;

#[test]
fn locations_generalise_as_causes_py_does() {
    assert_eq!(location("query:page2"), ("query".into(), "pageN".into()));
    assert_eq!(
        location("json.items[3].name"),
        ("json".into(), "items[N].name".into())
    );
    assert_eq!(
        location("json[0].query"),
        ("json".into(), "[N].query".into())
    );
    assert_eq!(
        location("param-name:sessionid"),
        ("param-name".into(), "sessionid".into())
    );
    assert_eq!(location("body"), ("body".into(), String::new()));
    assert_eq!(location("query-name"), ("query-name".into(), String::new()));
    assert_eq!(
        location("header:referer"),
        ("header".into(), "referer".into())
    );
    let long = location(&format!("cookie:{}", "a".repeat(50))).1;
    assert_eq!(long, format!("{}…", "a".repeat(40)));
    assert_eq!(location_key("path"), "path");
    assert_eq!(location_key("cookie:v12x3"), "cookie:vNxN");
    assert_eq!(
        digits_as_n("request target of 9001 bytes"),
        "request target of N bytes"
    );
}

#[test]
fn a_diff_names_new_false_positives() {
    let run = |blocked: &[(&str, u64, &str)]| {
        let mut t = Tally::default();
        for (f, i, c) in blocked {
            t.blocked += 1;
            t.answered += 1;
            add(&mut t.class, c, 1);
            (t.blocked_requests.entry(f.to_string()).or_default())
                .push((*i, format!("{c} | x | body")));
        }
        t.answered += 10;
        t.to_json(json!({"dataset": "d"}))
    };
    let old = run(&[("a.json", 1, "xss"), ("a.json", 2, "xss")]);
    let new = run(&[("a.json", 2, "xss"), ("b.json", 7, "ssrf")]);
    let d = diff(&old, &new, 10);
    assert!(
        d.contains("blocked now, not before (new false positives): 1"),
        "{d}"
    );
    assert!(d.contains("ssrf | x | body"), "{d}");
    assert!(d.contains("e.g. b.json#7"), "{d}");
    assert!(d.contains("blocked before, not now: 1"), "{d}");
    assert!(d.contains("0 ->       1 (+1)  NEW  ssrf"), "{d}");
    assert!(!d.contains("note:"), "{d}");
}
