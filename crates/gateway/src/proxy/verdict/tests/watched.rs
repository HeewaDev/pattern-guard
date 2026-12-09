use hyper::StatusCode;

use super::sig;
use crate::config::ClientKind;
use crate::proxy::verdict::{
    Action, Decided, Layer, LayerSet, Respond, Signal, Unsure, Verdict, watched_note,
};

// ---- `detect_layers` ----

fn watching(layers: &[Layer]) -> Verdict {
    Verdict::watching(layers.iter().fold(LayerSet::default(), |s, l| s.with(*l)))
}

fn decided(action: Action, layer: Layer, enforced: bool) -> Decided {
    Decided {
        action,
        layer,
        enforced,
    }
}

#[test]
fn layer_names_parse_and_which_can_be_watched() {
    for l in Layer::ALL {
        assert_eq!(Layer::from_name(l.as_str()), Some(l));
    }
    assert_eq!(Layer::from_name("ratelimit"), None);
    assert_eq!(Layer::from_name("WAF"), None, "names are exact");
    let watchable: Vec<&str> = (Layer::ALL.iter())
        .filter(|l| l.unwatchable().is_none())
        .map(|l| l.as_str())
        .collect();
    assert_eq!(
        watchable,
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
            "bola"
        ]
    );
    // a set holds every layer apart
    assert!(Layer::ALL.len() <= 32);
    let all = Layer::ALL
        .iter()
        .fold(LayerSet::default(), |s, l| s.with(*l));
    assert_eq!(all.iter().collect::<Vec<_>>(), Layer::ALL);
    let one = LayerSet::default().with(Layer::Behaviour);
    assert!(one.contains(Layer::Behaviour) && !one.contains(Layer::Waf));
    assert!(LayerSet::default().is_empty() && !one.is_empty());
}

#[test]
fn a_watched_signal_alone_is_decided_as_detect_mode_decides_it() {
    let mut v = watching(&[Layer::Behaviour]);
    v.raise(Signal::new(Action::Allow, Layer::Rule, "rule-log:audit"));
    v.raise(sig(Action::Block, Layer::Behaviour));
    assert_eq!(v.action(), Action::Allow, "nothing enforced");
    assert_eq!(v.would(), (Action::Block, Layer::Behaviour));
    assert_eq!(
        v.decide(true),
        decided(Action::Block, Layer::Behaviour, false)
    );
    // no note: the line is the one detect mode writes
    assert_eq!(
        v.reasons(),
        ["rule-log:audit", "behaviour"].map(String::from)
    );
    // detect mode: the same line
    let mut d = Verdict::default();
    d.raise(Signal::new(Action::Allow, Layer::Rule, "rule-log:audit"));
    d.raise(sig(Action::Block, Layer::Behaviour));
    assert_eq!(
        d.decide(false),
        decided(Action::Block, Layer::Behaviour, false)
    );
    assert_eq!(d.reasons(), v.reasons());
    // an unsure engine, watched: the eased action, not enforced
    let mut v = watching(&[Layer::Behaviour]);
    v.raise_behaviour(Action::Challenge, "ml:x", || ClientKind::Browser, false);
    v.challenge_disabled();
    assert_eq!(
        v.decide(true),
        decided(Action::Delay, Layer::Behaviour, false)
    );
    assert_eq!(v.unsure(), Some(Unsure::Delayed));
}

#[test]
fn without_detect_layers_prevent_mode_decides_as_before() {
    for (a, l) in [
        (Action::Allow, Layer::Behaviour),
        (Action::Delay, Layer::RateLimit),
        (Action::Challenge, Layer::ChallengeList),
        (Action::Block, Layer::Waf),
    ] {
        let mut v = Verdict::default();
        v.raise(sig(a, l));
        let reasons = v.reasons().to_vec();
        assert_eq!(v.decide(true), decided(a, l, true));
        assert_eq!(v.decide(false), decided(a, l, false));
        assert_eq!(v.reasons(), reasons, "no note");
        assert_eq!(v.would(), (a, l));
    }
    // a layer listed but silent changes nothing
    let mut v = watching(&[Layer::Behaviour]);
    v.raise(sig(Action::Block, Layer::Waf).respond(Respond::BlockPage));
    assert_eq!(v.decide(true), decided(Action::Block, Layer::Waf, true));
    assert_eq!(v.reasons(), ["waf".to_string()]);
}

#[test]
fn watched_and_enforced_the_enforced_decide_and_the_watched_is_noted() {
    let note = |l: Layer, a: Action| watched_note(l, a);
    // the watched layer raised first, a tie: in prevent mode it would keep the
    // attribution; here the enforced one decides, with its own response
    let mut v = watching(&[Layer::Waf]);
    v.raise(sig(Action::Block, Layer::Waf));
    v.raise(
        sig(Action::Block, Layer::Protocol).respond(Respond::Status {
            status: StatusCode::URI_TOO_LONG,
            reason: "uri".into(),
        }),
    );
    assert_eq!(v.would(), (Action::Block, Layer::Waf));
    assert_eq!(
        v.decide(true),
        decided(Action::Block, Layer::Protocol, true)
    );
    assert_eq!(v.respond().status(), StatusCode::URI_TOO_LONG);
    assert_eq!(
        v.reasons(),
        [
            "waf".to_string(),
            "protocol".to_string(),
            note(Layer::Waf, Action::Block)
        ]
    );
    // the enforced layer raised first, a tie: the same decision
    let mut v = watching(&[Layer::Waf]);
    v.raise(sig(Action::Block, Layer::Protocol));
    v.raise(sig(Action::Block, Layer::Waf));
    assert_eq!(v.would(), (Action::Block, Layer::Protocol));
    assert_eq!(
        v.decide(true),
        decided(Action::Block, Layer::Protocol, true)
    );
    assert_eq!(v.reasons().last(), Some(&note(Layer::Waf, Action::Block)));
    // a more severe watched decision: the enforced, milder one is enforced, with its
    // response (429), whichever was raised first
    for watched_first in [true, false] {
        let mut v = watching(&[Layer::Behaviour]);
        let limit = sig(Action::Delay, Layer::RateLimit)
            .respond(Respond::TooManyRequests { retry_after: 4 });
        if watched_first {
            v.raise(sig(Action::Block, Layer::Behaviour));
            v.raise(limit);
        } else {
            v.raise(limit);
            v.raise(sig(Action::Block, Layer::Behaviour));
        }
        assert_eq!(v.would(), (Action::Block, Layer::Behaviour));
        let d = v.decide(true);
        assert_eq!(
            d,
            decided(Action::Delay, Layer::RateLimit, true),
            "{watched_first}"
        );
        assert_eq!(v.respond(), &Respond::TooManyRequests { retry_after: 4 });
        assert_eq!(
            v.reasons().last(),
            Some(&note(Layer::Behaviour, Action::Block))
        );
    }
    // a milder watched decision is noted too
    let mut v = watching(&[Layer::Behaviour]);
    v.raise(sig(Action::Block, Layer::Waf));
    v.raise(sig(Action::Challenge, Layer::Behaviour));
    assert_eq!(v.decide(true), decided(Action::Block, Layer::Waf, true));
    assert_eq!(
        v.reasons().last(),
        Some(&note(Layer::Behaviour, Action::Challenge))
    );
    // among several watched layers, their own fused decision is noted (most severe,
    // the first on a tie)
    let mut v = watching(&[Layer::Waf, Layer::Behaviour, Layer::Bola]);
    v.raise(sig(Action::Challenge, Layer::ChallengeList));
    v.raise(sig(Action::Block, Layer::Waf));
    v.raise(sig(Action::Block, Layer::Behaviour));
    v.raise(sig(Action::Challenge, Layer::Bola));
    assert_eq!(
        v.decide(true),
        decided(Action::Challenge, Layer::ChallengeList, true)
    );
    let notes = (v.reasons().iter()).filter(|r| r.starts_with("detect_layers:"));
    assert_eq!(
        notes.collect::<Vec<_>>(),
        [&note(Layer::Waf, Action::Block)]
    );
    // detect mode ignores the split: every layer's decision, not enforced
    assert_eq!(v.decide(false), decided(Action::Block, Layer::Waf, false));
}

#[test]
fn challenges_and_clearances_apply_to_both_parts() {
    // challenge disabled: a watched operator's challenge becomes a would-be block
    let mut v = watching(&[Layer::ChallengeList]);
    v.raise(sig(Action::Challenge, Layer::ChallengeList));
    v.challenge_disabled();
    assert_eq!(
        v.decide(true),
        decided(Action::Block, Layer::ChallengeList, false)
    );
    // a clearance lifts the enforced challenge; the watched block remains, watched
    let mut v = watching(&[Layer::Waf]);
    v.raise(sig(Action::Challenge, Layer::Geo));
    v.raise(sig(Action::Block, Layer::Waf));
    assert!(v.clearable());
    assert!(v.clear());
    assert_eq!(v.decide(true), decided(Action::Block, Layer::Waf, false));
    assert_eq!(v.reasons().last().map(String::as_str), Some("clearance"));
    // and a watched challenge, as in detect mode
    let mut v = watching(&[Layer::Behaviour]);
    v.raise(sig(Action::Challenge, Layer::Behaviour));
    assert!(v.clearable() && v.clear());
    assert_eq!(
        v.decide(true),
        decided(Action::Allow, Layer::Behaviour, true)
    );
    // an enforced block isn't clearable, whatever is watched
    let mut v = watching(&[Layer::Behaviour]);
    v.raise(sig(Action::Block, Layer::Waf));
    v.raise(sig(Action::Delay, Layer::Behaviour));
    assert!(!v.clearable());
}
