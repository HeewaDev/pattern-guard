//! What a guard holds: its settings, its learned state and its cooldowns, and the learned
//! state's snapshot form.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

use lru::LruCache;
use serde::{Deserialize, Serialize};

use crate::config::{Config, GuardConfig, TimeSource};
use crate::ml::features::{self, FeatureEngine};
use crate::ml::model::Model;
use crate::rules::tracker::{self, Tracker};
use crate::snapshot::bits;
use crate::util::stats::Decay;

#[cfg(doc)]
use super::Guard;
use super::clock::Clock;
#[cfg(doc)]
use crate::snapshot::Snapshot;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct Strikes {
    pub(super) blocks: Decay,
    #[serde(with = "bits")]
    pub(super) until: f64,
    /// Whether the actor's own behaviour (not only shared evidence) reached the block
    /// threshold when the cooldown started: then it blocks, else it challenges.
    pub(super) own: bool,
}

pub(super) struct State {
    pub(super) clock: Clock,
    pub(super) engine: FeatureEngine,
    pub(super) rules: Tracker,
    /// Keyed by `Event::actor_key` (a 64-bit hash of the actor id).
    pub(super) cooldowns: LruCache<u64, Strikes>,
}

/// What a guard scores with. A call takes it once, so a [`Guard::reload`] in the middle
/// of a call never mixes two configs or models.
pub(super) struct Settings {
    pub(super) config: Arc<Config>,
    pub(super) model: Arc<Model>,
}

/// What [`Guard::reload`] did besides applying the new settings.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReloadReport {
    /// Keys that need a restart: their running values were kept (`guard.time_source`,
    /// `guard.max_actors`, `guard.adaptive`).
    pub kept: Vec<&'static str>,
    /// Set on the first reload that keeps a model which fails [`Model::check_layout`]
    /// (one the guard started with, or another with the same layout).
    pub model_warning: Option<String>,
}

impl State {
    /// Nothing learned yet, with the caps of `g`.
    pub(super) fn empty(g: &GuardConfig) -> Self {
        let clock = match g.time_source {
            TimeSource::Event => Clock::Event {
                max: f64::NEG_INFINITY,
            },
            TimeSource::System => Clock::System {
                start: Instant::now(),
                offset: 0.0,
            },
        };
        Self {
            clock,
            engine: FeatureEngine::new(g.adaptive.clone(), g.max_actors),
            rules: Tracker::new(g.max_actors),
            cooldowns: LruCache::new(g.max_actors.unwrap_or(NonZeroUsize::new(100_000).unwrap())),
        }
    }
}

/// The learned state inside a [`Snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Learned {
    /// Wall clock when it was taken (Unix seconds).
    #[serde(with = "bits")]
    pub(super) taken_at: f64,
    pub(super) time_source: TimeSource,
    /// The guard's clock then; `None` before its first event.
    #[serde(with = "bits::opt")]
    pub(super) clock: Option<f64>,
    pub(super) features: features::Learned,
    pub(super) rules: tracker::Learned,
    /// Least recently used first.
    pub(super) cooldowns: Vec<(u64, Strikes)>,
}

impl Learned {
    pub(crate) fn actors(&self) -> usize {
        self.features.actors()
    }
}
