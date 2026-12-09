use hyper::StatusCode;

use super::sig;
use crate::config::ClientKind;
use crate::proxy::verdict::{Action, Layer, Respond, Unsure, Verdict};

/// `proxy::pipeline::decide`'s order: the engine's signal, then the disabled-challenge rule.
fn behaviour(v: &mut Verdict, action: Action, kind: ClientKind, enabled: bool) {
    v.raise_behaviour(action, "ml:client_new_actor_share", || kind, enabled);
    if !enabled {
        v.challenge_disabled();
    }
}

#[test]
fn an_unsure_verdict_never_blocks_whatever_the_route() {
    use ClientKind::{App, Browser, Server};
    let not_challenged = |k: &str| format!("unsure:not-challenged ({k} route)");
    for (kind, enabled, action, unsure, note) in [
        (Browser, true, Action::Challenge, Unsure::Challenged, None),
        (
            Browser,
            false,
            Action::Delay,
            Unsure::Delayed,
            Some("unsure:delayed (challenge disabled)".to_string()),
        ),
        (
            App,
            true,
            Action::Allow,
            Unsure::Forwarded(App),
            Some(not_challenged("app")),
        ),
        (
            App,
            false,
            Action::Allow,
            Unsure::Forwarded(App),
            Some(not_challenged("app")),
        ),
        (
            Server,
            true,
            Action::Allow,
            Unsure::Forwarded(Server),
            Some(not_challenged("server")),
        ),
        (
            Server,
            false,
            Action::Allow,
            Unsure::Forwarded(Server),
            Some(not_challenged("server")),
        ),
    ] {
        let mut v = Verdict::default();
        behaviour(&mut v, Action::Challenge, kind, enabled);
        let row = format!("{kind:?}, challenge enabled: {enabled}");
        assert_eq!(v.action(), action, "{row}");
        assert_eq!(v.layer(), Layer::Behaviour, "{row}");
        assert_eq!(v.unsure(), Some(unsure), "{row}");
        let mut reasons = vec!["ml:client_new_actor_share".to_string()];
        reasons.extend(note);
        assert_eq!(v.reasons(), reasons, "{row}");
    }
}

#[test]
fn engine_blocks_and_delays_are_the_same_on_every_route() {
    for kind in [ClientKind::Browser, ClientKind::App, ClientKind::Server] {
        for enabled in [true, false] {
            for a in [Action::Block, Action::Delay, Action::Allow] {
                let mut v = Verdict::default();
                v.raise_behaviour(a, "ml:x", || panic!("asked only for a challenge"), enabled);
                if !enabled {
                    v.challenge_disabled();
                }
                assert_eq!(v.action(), a, "{kind:?} {enabled} {a:?}");
                assert_eq!(v.unsure(), None);
                assert_eq!(v.reasons(), ["ml:x".to_string()]);
            }
        }
    }
}

#[test]
fn operator_challenges_still_become_blocks_with_the_challenge_disabled() {
    // on a server route, next to an unsure engine: the operator's challenge decides
    for layer in [
        Layer::Rule,
        Layer::Geo,
        Layer::RateLimit,
        Layer::Operation,
        Layer::ChallengeList,
        Layer::Reputation,
        Layer::Crawler,
        Layer::Bola,
    ] {
        let mut v = Verdict::default();
        v.raise(sig(Action::Challenge, layer).respond(Respond::TooManyRequests { retry_after: 3 }));
        behaviour(&mut v, Action::Challenge, ClientKind::Server, false);
        assert_eq!(v.action(), Action::Block, "{layer:?}");
        assert_eq!(v.layer(), layer);
        assert_eq!(v.respond().status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            v.unsure(),
            Some(Unsure::Forwarded(ClientKind::Server)),
            "still noted"
        );
    }
    // and challenged when it is enabled
    let mut v = Verdict::default();
    v.raise(sig(Action::Challenge, Layer::ChallengeList));
    behaviour(&mut v, Action::Challenge, ClientKind::App, true);
    assert_eq!(
        (v.action(), v.layer()),
        (Action::Challenge, Layer::ChallengeList)
    );
    // a later layer's challenge (bola, raised after the engine) too
    let mut v = Verdict::default();
    behaviour(&mut v, Action::Challenge, ClientKind::Server, true);
    v.raise(sig(Action::Challenge, Layer::Bola));
    v.challenge_disabled();
    assert_eq!((v.action(), v.layer()), (Action::Block, Layer::Bola));
}

#[test]
fn an_eased_challenge_follows_the_fusion_rules() {
    // a block from another layer still wins
    let mut v = Verdict::default();
    v.raise(sig(Action::Block, Layer::Waf));
    behaviour(&mut v, Action::Challenge, ClientKind::Browser, false);
    assert_eq!((v.action(), v.layer()), (Action::Block, Layer::Waf));
    // a delay raised first keeps the attribution of the tie
    let mut v = Verdict::default();
    v.raise(
        sig(Action::Delay, Layer::RateLimit).respond(Respond::TooManyRequests { retry_after: 2 }),
    );
    behaviour(&mut v, Action::Challenge, ClientKind::Browser, false);
    assert_eq!((v.action(), v.layer()), (Action::Delay, Layer::RateLimit));
    // the old rule (a disabled challenge blocks) no longer reaches the engine's
    let mut v = Verdict::default();
    behaviour(&mut v, Action::Challenge, ClientKind::Browser, false);
    assert_ne!(v.action(), Action::Block);
}
