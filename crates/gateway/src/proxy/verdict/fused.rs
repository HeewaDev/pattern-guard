//! A group of signals fused: the most severe action and the first layer that raised it.

use super::layer::Layer;
use super::signal::{Action, Respond, Signal};

/// The fused decision of some signals: the most severe action, and the first layer that
/// raised it with its response.
#[derive(Debug, Default)]
pub(super) struct Fused {
    pub(super) action: Action,
    pub(super) winner: Option<(Layer, Respond)>,
}

impl Fused {
    pub(super) fn raise(&mut self, s: &Signal) {
        if s.action > self.action {
            self.action = s.action;
            self.winner = Some((s.layer, s.respond.clone()));
        }
    }

    pub(super) fn layer(&self) -> Layer {
        self.winner.as_ref().map_or(Layer::Behaviour, |(l, _)| *l)
    }

    pub(super) fn challenge_disabled(&mut self) {
        if self.action == Action::Challenge {
            self.action = Action::Block;
        }
    }

    pub(super) fn clearable(&self) -> bool {
        matches!(self.action, Action::Challenge | Action::Delay)
    }

    /// A clearance: a challenge or a delay becomes an allow.
    pub(super) fn lift(&mut self) -> bool {
        let lifted = self.clearable();
        if lifted {
            self.action = Action::Allow;
        }
        lifted
    }
}
