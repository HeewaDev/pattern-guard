//! How many of the observed routes a draft documents, and the report.

use std::collections::BTreeSet;

use pattern_guard_gateway::observability::apispec::ApiSpec;
use pattern_guard_gateway::observability::discovery;

use super::traffic::Req;

pub(super) struct Coverage {
    requests: usize,
    pub(super) served_requests: usize,
    pub(super) covered_requests: usize,
    pub(super) routes: BTreeSet<(String, String)>,
    pub(super) covered: BTreeSet<(String, String)>,
    templates: BTreeSet<(String, String)>,
    covered_templates: BTreeSet<(String, String)>,
    operations: usize,
}

pub(super) fn coverage(reqs: &[Req], statuses: &[u16], draft: &ApiSpec) -> Coverage {
    let mut c = Coverage {
        requests: reqs.len(),
        served_requests: 0,
        covered_requests: 0,
        routes: BTreeSet::new(),
        covered: BTreeSet::new(),
        templates: BTreeSet::new(),
        covered_templates: BTreeSet::new(),
        operations: draft.operations().len(),
    };
    for (r, &status) in reqs.iter().zip(statuses) {
        if status == 0 || !discovery::evidence(status) {
            continue;
        }
        c.served_requests += 1;
        let path = r.target.split('?').next().unwrap_or("/").to_string();
        let route = (r.method.clone(), path.clone());
        let template = (r.method.clone(), discovery::template(&path));
        let hit = draft.find(&r.method, &path).is_some();
        if hit {
            c.covered_requests += 1;
            c.covered.insert(route.clone());
            c.covered_templates.insert(template.clone());
        }
        c.routes.insert(route);
        c.templates.insert(template);
    }
    c
}

pub(super) fn pct(a: usize, b: usize) -> f64 {
    if b == 0 {
        100.0
    } else {
        100.0 * a as f64 / b as f64
    }
}

pub(super) fn report(name: &str, c: &Coverage, took: f64) {
    println!("## {name}");
    println!(
        "- {} requests replayed in {took:.1} s, {} answered with evidence of a route",
        c.requests, c.served_requests
    );
    println!("- draft OpenAPI: {} operations", c.operations);
    println!(
        "- coverage by route (distinct METHOD path): {}/{} = {:.1} %",
        c.covered.len(),
        c.routes.len(),
        pct(c.covered.len(), c.routes.len())
    );
    println!(
        "- coverage by route template: {}/{} = {:.1} %",
        c.covered_templates.len(),
        c.templates.len(),
        pct(c.covered_templates.len(), c.templates.len())
    );
    println!(
        "- coverage by request: {}/{} = {:.2} %",
        c.covered_requests,
        c.served_requests,
        pct(c.covered_requests, c.served_requests)
    );
    let missing: Vec<String> = c
        .templates
        .difference(&c.covered_templates)
        .take(10)
        .map(|(m, t)| format!("{m} {t}"))
        .collect();
    if !missing.is_empty() {
        println!("- not covered (first 10 templates): {}", missing.join(", "));
    }
    println!();
}
