//! Unit tests: caps and learning, routes against the spec, persistence; the helpers they
//! share.

use super::testing::{LEARN_FOR_TEST, evidence_for_test};
use crate::observability::apispec::ApiSpec;

use super::*;

fn obs<'a>(method: &'a str, template: &'a str, status: u16) -> Observation<'a> {
    evidence_for_test(method, template, status)
}

/// One client is enough in most tests.
const ONE: Learning = Learning {
    requests: 100,
    clients: 1,
};

fn learn(requests: u64) -> Learning {
    Learning {
        requests,
        clients: 1,
    }
}

/// `o` from the `n` clients `0..n`.
fn from_clients(inv: &Inventory, o: &mut Observation<'_>, n: u64, spec: Option<&ApiSpec>) {
    for c in 0..n {
        o.client = c;
        inv.observe(o, spec, LEARN_FOR_TEST);
    }
}

/// `o` against `spec`, matched the way `discovery::record` does it.
fn against(
    inv: &Inventory,
    o: &mut Observation<'_>,
    spec: &ApiSpec,
    learn: Learning,
) -> Vec<Alert> {
    o.op = spec.find(o.method, o.template);
    inv.observe(o, Some(spec), learn)
}

fn draft(inv: &Inventory) -> Vec<String> {
    let d = crate::observability::discovery::draft_document(&inv.snapshot(), None, 0);
    d["paths"].as_object().unwrap().keys().cloned().collect()
}

mod caps;
mod persist;
mod routes;
