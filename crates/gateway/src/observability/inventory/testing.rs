//! Helpers for tests across the crate: an evidence request, the learning they use, and
//! confirming a route as enough clients would.

use super::observe::{Learning, Observation};
use super::{Inventory, MAX_CONFIRM_CLIENTS};
use crate::util::now_secs;

impl Inventory {
    /// Confirms `METHOD template` as evidence from enough clients would (tests).
    #[cfg(test)]
    pub(crate) fn confirm_for_test(&self, method: &str, template: &str) {
        let mut o = evidence_for_test(method, template, 200);
        o.now = now_secs();
        for client in 0..MAX_CONFIRM_CLIENTS as u64 {
            o.client = client;
            self.observe(&o, None, LEARN_FOR_TEST);
        }
    }
}

/// What tests learn with: 100 requests, 3 clients.
#[cfg(test)]
pub(crate) const LEARN_FOR_TEST: Learning = Learning {
    requests: 100,
    clients: 3,
};

/// An evidence request from client 1 (tests).
#[cfg(test)]
pub(crate) fn evidence_for_test<'a>(
    method: &'a str,
    template: &'a str,
    status: u16,
) -> Observation<'a> {
    Observation {
        method,
        template,
        status,
        blocked: false,
        served: true,
        evidence: true,
        used: true,
        client: 1,
        op: None,
        params: None,
        now: 1_000_000,
    }
}
