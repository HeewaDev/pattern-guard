//! Exclusions: indicators left out at a location, a value's other indicators counted.

use crate::exclusion::Exclusion;
use crate::indicators::AttackClass;
use crate::inspect::{HttpRequest, Inspection, Inspector, ValueView};

#[test]
fn exclusions_leave_out_indicators_not_values() {
    let w = Inspector::new();
    let body = b"content=%3Cscript%3Ealert(1)%3C%2Fscript%3E+1%27+OR+%271%27%3D%271&title=%3Cscript%3Ealert(2)%3C%2Fscript%3E";
    let req = HttpRequest {
        path_and_query: "/wp-admin/post.php",
        headers: &[],
        content_type: Some("application/x-www-form-urlencoded"),
        body,
    };
    let plain = w.inspect_with(&req, w.limits());
    let at = |r: &Inspection, loc: &str| {
        r.findings
            .iter()
            .filter(|f| f.location == loc)
            .map(|f| (f.class, f.score))
            .collect::<Vec<_>>()
    };
    assert!(plain.findings.iter().any(|f| f.location == "body:content"));
    assert!(plain.excluded.is_empty());
    // XSS left out in `content` only: its SQL injection still counts, `title` is untouched
    let xss = Exclusion {
        locations: vec!["body:content".into()],
        classes: vec![AttackClass::CrossSiteScripting],
        ..Exclusion::default()
    };
    let unrelated = Exclusion {
        locations: vec!["query:nothing".into()],
        ..Exclusion::default()
    };
    let r = w.inspect_excluding(&req, w.limits(), &[&unrelated, &xss], None);
    let content = at(&r, "body:content");
    assert_eq!(content.len(), 1, "{:?}", r.findings);
    assert_eq!(content[0].0, AttackClass::SqlInjection);
    assert_eq!(at(&r, "body:title"), at(&plain, "body:title"));
    assert_eq!(
        r.excluded,
        vec![1],
        "only the exclusion that left something out"
    );
    // every indicator in `content`: nothing found there
    let all = Exclusion {
        locations: vec!["args:content".into()],
        ..Exclusion::default()
    };
    let r = w.inspect_excluding(&req, w.limits(), &[&all], None);
    assert!(at(&r, "body:content").is_empty());
    assert!(!at(&r, "body:title").is_empty());
    // by indicator name, observed values see the reduced score
    let named = Exclusion {
        indicators: vec!["script_tag".into()],
        locations: vec!["body:title".into()],
        ..Exclusion::default()
    };
    let mut tops = Vec::new();
    let r = w.inspect_excluding(
        &req,
        w.limits(),
        &[&named],
        Some(&mut |v: &ValueView<'_>| {
            if v.location == "body:title" {
                tops.push(v.top.map(|t| t.1));
            }
        }),
    );
    let title = at(&r, "body:title");
    let before = at(&plain, "body:title");
    assert!(
        title.is_empty() || title[0].1 < before[0].1,
        "{title:?} vs {before:?}"
    );
    assert_eq!(tops.len(), 1);
}
