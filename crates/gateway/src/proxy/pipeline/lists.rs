//! The address lists: `deny` blocks and `challenge` challenges a client (`allow` is a
//! shortcut past every layer, taken before the pipeline). Plain lookups in the config.

use std::net::IpAddr;

use crate::ipnet::any_contains;
use crate::proxy::{Action, Layer, Signal, Verdict};
use crate::state::Compiled;

/// The deny list.
pub(in crate::proxy) fn raise_deny(verdict: &mut Verdict, c: &Compiled, ip: IpAddr) {
    if any_contains(&c.deny, ip) {
        verdict.raise(Signal::new(Action::Block, Layer::DenyList, "deny_list"));
    }
}

/// The challenge list.
pub(in crate::proxy) fn raise_challenge(verdict: &mut Verdict, c: &Compiled, ip: IpAddr) {
    if any_contains(&c.challenge_list, ip) {
        verdict.raise(Signal::new(
            Action::Challenge,
            Layer::ChallengeList,
            "challenge_list",
        ));
    }
}
