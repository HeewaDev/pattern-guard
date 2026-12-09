use hyper::StatusCode;

use super::sig;
use crate::proxy::verdict::{Action, Layer, Respond, Signal, Verdict};

#[test]
fn layer_names_are_the_public_contract() {
    let names: Vec<&str> = Layer::ALL.iter().map(|l| l.as_str()).collect();
    assert_eq!(
        names,
        [
            "deny_list",
            "protocol",
            "trap",
            "rule",
            "geo",
            "rate_limit",
            "operation",
            "challenge_list",
            "reputation",
            "waf",
            "behaviour",
            "data_leak",
            "bola",
            "exploit",
            "session",
            "crawler",
            "api"
        ]
    );
}

#[test]
fn which_blocks_count_towards_bans() {
    let counted: Vec<&str> = (Layer::ALL.iter())
        .filter(|l| l.counts_towards_bans())
        .map(|l| l.as_str())
        .collect();
    assert_eq!(
        counted,
        [
            "deny_list",
            "protocol",
            "rule",
            "geo",
            "rate_limit",
            "operation",
            "challenge_list",
            "waf",
            "behaviour",
            "data_leak",
            "exploit"
        ]
    );
}

#[test]
fn most_severe_wins_and_first_keeps_ties() {
    let mut v = Verdict::default();
    v.raise(sig(Action::Delay, Layer::RateLimit));
    v.raise(sig(Action::Block, Layer::Protocol));
    v.raise(sig(Action::Block, Layer::Waf));
    v.raise(sig(Action::Challenge, Layer::Behaviour));
    assert_eq!(v.action(), Action::Block);
    assert_eq!(v.layer(), Layer::Protocol);
    assert_eq!(
        v.reasons(),
        ["rate_limit", "protocol", "waf", "behaviour"].map(String::from)
    );
}

#[test]
fn allow_signals_only_add_reasons() {
    let mut v = Verdict::default();
    v.raise(Signal::new(Action::Allow, Layer::Rule, "rule-log:audit"));
    assert_eq!(v.action(), Action::Allow);
    assert_eq!(v.layer(), Layer::Behaviour);
    assert_eq!(v.respond(), &Respond::BlockPage);
    assert_eq!(v.reasons(), ["rule-log:audit".to_string()]);
}

#[test]
fn the_winner_decides_the_response() {
    let mut v = Verdict::default();
    v.raise(
        sig(Action::Block, Layer::RateLimit).respond(Respond::TooManyRequests { retry_after: 7 }),
    );
    v.raise(sig(Action::Block, Layer::Waf));
    assert_eq!(v.respond(), &Respond::TooManyRequests { retry_after: 7 });
    assert_eq!(v.respond().status(), StatusCode::TOO_MANY_REQUESTS);

    let mut v = Verdict::default();
    v.raise(
        sig(Action::Delay, Layer::RateLimit).respond(Respond::TooManyRequests { retry_after: 7 }),
    );
    v.raise(sig(Action::Block, Layer::Waf));
    assert_eq!(v.layer(), Layer::Waf);
    assert_eq!(v.respond(), &Respond::BlockPage);
}

#[test]
fn disabled_challenge_becomes_a_block_with_the_same_response() {
    let mut v = Verdict::default();
    v.raise(
        sig(Action::Challenge, Layer::RateLimit)
            .respond(Respond::TooManyRequests { retry_after: 3 }),
    );
    v.challenge_disabled();
    assert_eq!(v.action(), Action::Block);
    assert_eq!(v.layer(), Layer::RateLimit);
    assert_eq!(v.respond().status(), StatusCode::TOO_MANY_REQUESTS);
}

#[test]
fn clearance_lifts_challenge_and_delay_but_not_block() {
    for a in [Action::Challenge, Action::Delay] {
        let mut v = Verdict::default();
        v.raise(sig(a, Layer::Behaviour));
        assert!(v.clear());
        assert_eq!(v.action(), Action::Allow);
        assert_eq!(v.reasons().last().map(String::as_str), Some("clearance"));
    }
    let mut v = Verdict::default();
    v.raise(sig(Action::Block, Layer::Waf));
    assert!(!v.clear());
    assert_eq!(v.action(), Action::Block);
}

#[test]
fn bans_and_traps_do_not_escalate_bans() {
    assert!(!Layer::Reputation.counts_towards_bans());
    assert!(!Layer::Trap.counts_towards_bans());
    assert!(Layer::Waf.counts_towards_bans());
    assert!(Layer::RateLimit.counts_towards_bans());
}
