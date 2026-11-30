//! Fusion: every layer's evidence becomes one action, one deciding layer, the status
//! an enforced block answers with, and the reasons for the log.
//!
//! Rules (unchanged from the original inline code, now unit-tested):
//! * the most severe action wins (`Block > Challenge > Delay > Allow`);
//! * on a tie the signal raised **first** keeps the attribution, so the order of
//!   [`Verdict::raise`] calls in `proxy::handle` is the tie-break order;
//! * every reason is kept, whichever layer wins; an `Allow` signal only adds a reason;
//! * with no winner the layer is [`Layer::Behaviour`] and a block answers with the
//!   block page;
//! * the behavioural engine's `Challenge` ("unsure") is raised through
//!   [`Verdict::raise_behaviour`], which turns it into what the route's clients can
//!   answer ([`Unsure`]): it never becomes a block.

use hyper::StatusCode;

use crate::config::ClientKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Action {
    #[default]
    Allow,
    Delay,
    Challenge,
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Delay => "delay",
            Action::Challenge => "challenge",
            Action::Block => "block",
        }
    }
}

/// The component that raised a signal. [`Layer::as_str`] is logged as
/// `pattern_guard.layer` and used as the `blocked_by` metric label: a public contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    DenyList,
    Protocol,
    Trap,
    Rule,
    Geo,
    RateLimit,
    Operation,
    ChallengeList,
    Reputation,
    Waf,
    Behaviour,
    DataLeak,
    Bola,
    /// `[exploit_detection]`: an answer showed that an exploit worked.
    Exploit,
    /// `[sessions]`: the client's requests went through the stages of an attack.
    Session,
    /// `[verified_bots]`: a crawler's user agent from outside its published ranges.
    Crawler,
    /// `[api] enforce`: a request the OpenAPI spec doesn't allow.
    Api,
}

impl Layer {
    pub const ALL: [Layer; 17] = [
        Layer::DenyList,
        Layer::Protocol,
        Layer::Trap,
        Layer::Rule,
        Layer::Geo,
        Layer::RateLimit,
        Layer::Operation,
        Layer::ChallengeList,
        Layer::Reputation,
        Layer::Waf,
        Layer::Behaviour,
        Layer::DataLeak,
        Layer::Bola,
        Layer::Exploit,
        Layer::Session,
        Layer::Crawler,
        Layer::Api,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Layer::DenyList => "deny_list",
            Layer::Protocol => "protocol",
            Layer::Trap => "trap",
            Layer::Rule => "rule",
            Layer::Geo => "geo",
            Layer::RateLimit => "rate_limit",
            Layer::Operation => "operation",
            Layer::ChallengeList => "challenge_list",
            Layer::Reputation => "reputation",
            Layer::Waf => "waf",
            Layer::Behaviour => "behaviour",
            Layer::DataLeak => "data_leak",
            Layer::Bola => "bola",
            Layer::Exploit => "exploit",
            Layer::Session => "session",
            Layer::Crawler => "crawler",
            Layer::Api => "api",
        }
    }

    /// Whether an enforced block by this layer counts towards an escalating ban.
    /// Reputation blocks and trap hits don't: they already are bans. `[bola]` blocks
    /// don't either: they judge one verified user, who keeps being refused while over a
    /// threshold, and banning the IP would lock out everyone behind it (a NAT, an
    /// office) on a signal that can fire on legitimate use (a cached list after a
    /// restart). `[sessions]` bans when it decides; a blocked account's requests don't
    /// count again.
    pub fn counts_towards_bans(self) -> bool {
        !matches!(
            self,
            Layer::Reputation
                | Layer::Trap
                | Layer::Bola
                | Layer::Session
                | Layer::Crawler
                | Layer::Api
        )
    }
}

/// How an enforced block answers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Respond {
    /// 403 with the block page (HTML or JSON by `Accept`).
    #[default]
    BlockPage,
    /// 429 with `Retry-After`.
    TooManyRequests { retry_after: u64 },
    /// A specific status and a short reason (protocol violations, operation checks).
    Status { status: StatusCode, reason: String },
}

impl Respond {
    pub fn status(&self) -> StatusCode {
        match self {
            Respond::BlockPage => StatusCode::FORBIDDEN,
            Respond::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            Respond::Status { status, .. } => *status,
        }
    }
}

/// One layer's evidence.
#[derive(Debug, Clone)]
pub struct Signal {
    pub action: Action,
    pub layer: Layer,
    pub reason: String,
    pub respond: Respond,
}

impl Signal {
    /// A signal whose enforced block answers with the block page.
    pub fn new(action: Action, layer: Layer, reason: impl Into<String>) -> Self {
        Self {
            action,
            layer,
            reason: reason.into(),
            respond: Respond::BlockPage,
        }
    }

    pub fn respond(mut self, respond: Respond) -> Self {
        self.respond = respond;
        self
    }
}

/// What became of the behavioural engine's `Challenge`. The engine challenges when it is
/// unsure: evidence that innocent clients share, or that every first contact has, which
/// alone can't block. Only a browser can solve the proof-of-work challenge, and "unsure"
/// must not turn into a block, so the route's client kind (`[clients]`) and `[challenge]
/// enabled` decide:
///
/// | Route | Challenge enabled | Challenge disabled |
/// |---|---|---|
/// | `browser` | [`Unsure::Challenged`] | [`Unsure::Delayed`] (the engine's delay) |
/// | `app`, `server` | [`Unsure::Forwarded`] | [`Unsure::Forwarded`] |
///
/// A challenge an operator configured (a `challenge` rule, the challenge list, a rate
/// limit, an operation, reputation, a fake crawler, `[bola]`) is not "unsure" and is left
/// alone: with the challenge disabled it becomes a block ([`Verdict::challenge_disabled`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsure {
    /// A browser route with the challenge enabled: challenged, as any challenge.
    Challenged,
    /// A browser route with the challenge disabled: delayed, not blocked.
    Delayed,
    /// An `app` or `server` route: neither challenged nor blocked; forwarded, and logged
    /// with a reason that says so.
    Forwarded(ClientKind),
}

impl Unsure {
    pub fn new(kind: ClientKind, challenge_enabled: bool) -> Self {
        match (kind, challenge_enabled) {
            (ClientKind::Browser, true) => Unsure::Challenged,
            (ClientKind::Browser, false) => Unsure::Delayed,
            (kind, _) => Unsure::Forwarded(kind),
        }
    }

    pub fn action(self) -> Action {
        match self {
            Unsure::Challenged => Action::Challenge,
            Unsure::Delayed => Action::Delay,
            Unsure::Forwarded(_) => Action::Allow,
        }
    }

    /// Logged after the engine's own reason (`ml:…`); none for a plain challenge.
    pub fn reason(self) -> Option<String> {
        match self {
            Unsure::Challenged => None,
            Unsure::Delayed => Some("unsure:delayed (challenge disabled)".into()),
            Unsure::Forwarded(kind) => {
                Some(format!("unsure:not-challenged ({} route)", kind.as_str()))
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct Verdict {
    action: Action,
    winner: Option<(Layer, Respond)>,
    reasons: Vec<String>,
    unsure: Option<Unsure>,
}

impl Verdict {
    /// Adds a signal. A strictly more severe action takes over the attribution.
    pub fn raise(&mut self, s: Signal) {
        if s.action > self.action {
            self.action = s.action;
            self.winner = Some((s.layer, s.respond));
        }
        self.reasons.push(s.reason);
    }

    /// Raises the behavioural engine's signal (layer `behaviour`). Its `Challenge` is
    /// the engine being unsure, and is raised as what the route's clients can answer
    /// ([`Unsure`]); `kind` is asked only then. Every other action is raised as it is.
    /// This is the one place an engine challenge is changed, before anything reads the
    /// verdict, so detect mode, `[authz]`, WebSocket handshakes and the enforcement all
    /// see the same action.
    pub fn raise_behaviour(
        &mut self,
        action: Action,
        reason: impl Into<String>,
        kind: impl FnOnce() -> ClientKind,
        challenge_enabled: bool,
    ) {
        let unsure = (action == Action::Challenge).then(|| Unsure::new(kind(), challenge_enabled));
        let action = unsure.map_or(action, Unsure::action);
        self.raise(Signal::new(action, Layer::Behaviour, reason));
        if let Some(u) = unsure {
            self.unsure = Some(u);
            if let Some(why) = u.reason() {
                self.note(why);
            }
        }
    }

    /// What became of the engine's challenge, when it challenged.
    pub fn unsure(&self) -> Option<Unsure> {
        self.unsure
    }

    /// Adds a reason that is not a layer's signal (`clearance`, `banned for …`).
    pub fn note(&mut self, reason: impl Into<String>) {
        self.reasons.push(reason.into());
    }

    /// With challenges disabled, a challenge becomes a block (same layer and response).
    /// Only an operator's challenge gets here: the engine's was already turned into a
    /// delay or a forward by [`raise_behaviour`](Self::raise_behaviour).
    pub fn challenge_disabled(&mut self) {
        if self.action == Action::Challenge {
            self.action = Action::Block;
        }
    }

    /// A valid clearance cookie lifts a challenge or a delay, never a block. Returns
    /// whether it did.
    pub fn clear(&mut self) -> bool {
        let lifted = matches!(self.action, Action::Challenge | Action::Delay);
        if lifted {
            self.action = Action::Allow;
            self.note("clearance");
        }
        lifted
    }

    pub fn action(&self) -> Action {
        self.action
    }

    pub fn layer(&self) -> Layer {
        self.winner.as_ref().map_or(Layer::Behaviour, |(l, _)| *l)
    }

    pub fn respond(&self) -> &Respond {
        self.winner.as_ref().map_or(&Respond::BlockPage, |(_, r)| r)
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(action: Action, layer: Layer) -> Signal {
        Signal::new(action, layer, layer.as_str())
    }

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
            sig(Action::Block, Layer::RateLimit)
                .respond(Respond::TooManyRequests { retry_after: 7 }),
        );
        v.raise(sig(Action::Block, Layer::Waf));
        assert_eq!(v.respond(), &Respond::TooManyRequests { retry_after: 7 });
        assert_eq!(v.respond().status(), StatusCode::TOO_MANY_REQUESTS);

        let mut v = Verdict::default();
        v.raise(
            sig(Action::Delay, Layer::RateLimit)
                .respond(Respond::TooManyRequests { retry_after: 7 }),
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

    /// `proxy::handle`'s order: the engine's signal, then the disabled-challenge rule.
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
            v.raise(
                sig(Action::Challenge, layer).respond(Respond::TooManyRequests { retry_after: 3 }),
            );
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
            sig(Action::Delay, Layer::RateLimit)
                .respond(Respond::TooManyRequests { retry_after: 2 }),
        );
        behaviour(&mut v, Action::Challenge, ClientKind::Browser, false);
        assert_eq!((v.action(), v.layer()), (Action::Delay, Layer::RateLimit));
        // the old rule (a disabled challenge blocks) no longer reaches the engine's
        let mut v = Verdict::default();
        behaviour(&mut v, Action::Challenge, ClientKind::Browser, false);
        assert_ne!(v.action(), Action::Block);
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
}
