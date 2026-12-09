//! What becomes of the behavioural engine's challenge, by route and `[challenge]`.

use super::signal::Action;
use crate::config::ClientKind;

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
/// alone: with the challenge disabled it becomes a block ([`Verdict::challenge_disabled`](super::Verdict::challenge_disabled)).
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
