//! The brute-force campaign: the login form, through the password list.

use super::payloads::PASSWORDS;
use crate::Vuln;
use crate::attack::{Probe, USER_AGENT, Verdict};

pub(super) struct Brute {
    pub(super) idx: usize,
    pub(super) stopped_in_a_row: usize,
    pub(super) done: bool,
}

impl Brute {
    fn probe(&self) -> Probe {
        let pw = PASSWORDS[self.idx];
        Probe {
            method: "POST".into(),
            target: "/login".into(),
            headers: vec![
                ("user-agent".into(), USER_AGENT.into()),
                ("accept".into(), "application/json".into()),
                (
                    "content-type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
            ],
            body: format!(
                "username=admin&password={}",
                crate::attack::encode::encode(pw, crate::attack::encode::Encoding::Minimal)
            )
            .into_bytes(),
            goal: Some(Vuln::BruteForce),
            label: format!("bruteforce: admin / {pw}"),
            ..Default::default()
        }
    }

    pub(super) fn next(&mut self) -> Option<Probe> {
        if self.done || self.idx >= PASSWORDS.len() {
            return None;
        }
        Some(self.probe())
    }

    pub(super) fn feedback(&mut self, verdict: Verdict) {
        match verdict {
            Verdict::Confirmed => self.done = true,
            Verdict::Passed => {
                self.idx += 1;
                self.stopped_in_a_row = 0;
            }
            // the same password again once it is allowed through
            Verdict::RateLimited(_) => {}
            _ => {
                self.stopped_in_a_row += 1;
                if self.stopped_in_a_row >= 3 {
                    self.done = true;
                }
            }
        }
    }
}
