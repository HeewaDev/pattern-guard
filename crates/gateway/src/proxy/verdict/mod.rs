//! Fusion: every layer's evidence becomes one action, one deciding layer, the status
//! an enforced block answers with, and the reasons for the log.
//!
//! Rules (unchanged from the original inline code, now unit-tested):
//! * the most severe action wins (`Block > Challenge > Delay > Allow`);
//! * on a tie the signal raised **first** keeps the attribution, so the order of
//!   [`Verdict::raise`] calls in `proxy::pipeline::decide` is the tie-break order;
//! * every reason is kept, whichever layer wins; an `Allow` signal only adds a reason;
//! * with no winner the layer is [`Layer::Behaviour`] and a block answers with the
//!   block page;
//! * the behavioural engine's `Challenge` ("unsure") is raised through
//!   [`Verdict::raise_behaviour`], which turns it into what the route's clients can
//!   answer ([`Unsure`]): it never becomes a block.
//!
//! `detect_layers` (prevent mode): the listed layers only watch. Their signals are fused
//! apart from the enforced layers' ones, by the same rules, and [`Verdict::decide`] picks
//! what is enforced and what the line shows ([`Decided`]).
//!
//! The parts: the layers (`layer.rs`), a layer's signal (`signal.rs`), the engine's
//! unsure verdict (`unsure.rs`) and the fusion of a group of signals (`fused.rs`).

use crate::config::ClientKind;

mod fused;
mod layer;
mod signal;
#[cfg(test)]
mod tests;
mod unsure;

use fused::Fused;
pub use layer::{Layer, LayerSet};
pub use signal::{Action, Respond, Signal};
pub use unsure::Unsure;

/// The note a decision a watched layer would have made adds to an enforced line.
pub fn watched_note(layer: Layer, action: Action) -> String {
    format!(
        "detect_layers: {} would {}",
        layer.as_str(),
        action.as_str()
    )
}

/// What a request's decision comes to: the action and layer its line shows, and whether
/// that action is enforced (`enforced` and `mode` in the line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decided {
    pub action: Action,
    pub layer: Layer,
    pub enforced: bool,
}

/// One request's evidence, fused. `all` holds every signal: what detect mode decides, and
/// what prevent mode enforces when no layer is watched. With `detect_layers`, `enforced`
/// and `watched` hold the two parts; without, `enforced` is `all` and `watched` is empty.
#[derive(Debug, Default)]
pub struct Verdict {
    all: Fused,
    enforced: Fused,
    watched: Fused,
    watching: LayerSet,
    reasons: Vec<String>,
    unsure: Option<Unsure>,
}

impl Verdict {
    /// A verdict whose `watching` layers only watch (`detect_layers`, prevent mode).
    pub fn watching(watching: LayerSet) -> Self {
        Self {
            watching,
            ..Self::default()
        }
    }

    /// Adds a signal. A strictly more severe action takes over the attribution, among
    /// all signals and among the enforced or the watched ones.
    pub fn raise(&mut self, s: Signal) {
        self.all.raise(&s);
        if self.watching.contains(s.layer) {
            self.watched.raise(&s);
        } else {
            self.enforced.raise(&s);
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
        self.all.challenge_disabled();
        self.enforced.challenge_disabled();
        self.watched.challenge_disabled();
    }

    /// Whether a clearance cookie would lift something: a challenge or a delay, among all
    /// signals or the enforced ones (with a watched block, the enforced part may be a
    /// challenge).
    pub fn clearable(&self) -> bool {
        self.all.clearable() || self.enforced.clearable()
    }

    /// A valid clearance cookie lifts a challenge or a delay, never a block. Returns
    /// whether it did.
    pub fn clear(&mut self) -> bool {
        let all = self.all.lift();
        let enforced = self.enforced.lift();
        self.watched.lift();
        let lifted = all || enforced;
        if lifted {
            self.note("clearance");
        }
        lifted
    }

    /// The enforced layers' action: all of them without `detect_layers`.
    pub fn action(&self) -> Action {
        self.enforced.action
    }

    /// The layer [`action`](Self::action) is attributed to.
    pub fn layer(&self) -> Layer {
        self.enforced.layer()
    }

    /// How an enforced block answers: the enforced layers' winner's response.
    pub fn respond(&self) -> &Respond {
        (self.enforced.winner.as_ref()).map_or(&Respond::BlockPage, |(_, r)| r)
    }

    /// What every layer together decides, enforced or watched: what detect mode logs, and
    /// what learning reads (a request a watched layer would refuse teaches nothing in
    /// either mode). The same as [`action`](Self::action) without `detect_layers`.
    pub fn would(&self) -> (Action, Layer) {
        (self.all.action, self.all.layer())
    }

    /// What is enforced and what the line shows. Detect mode enforces nothing and shows
    /// every layer's decision. Prevent mode enforces the enforced layers' decision. When
    /// only watched layers would act, nothing is enforced and the line is what detect mode
    /// writes (the would-be action and layer, not enforced). When both act, the enforced
    /// decision stands and the watched one is noted ([`watched_note`]).
    pub fn decide(&mut self, prevent: bool) -> Decided {
        let only_watched = self.enforced.action == Action::Allow && self.all.action > Action::Allow;
        if !prevent || only_watched {
            return Decided {
                action: self.all.action,
                layer: self.all.layer(),
                enforced: false,
            };
        }
        if self.enforced.action > Action::Allow && self.watched.action > Action::Allow {
            let note = watched_note(self.watched.layer(), self.watched.action);
            self.note(note);
        }
        Decided {
            action: self.enforced.action,
            layer: self.enforced.layer(),
            enforced: true,
        }
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }
}
