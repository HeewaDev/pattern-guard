//! The behavioural guard: [`Guard`] scores each request with the adaptive model and the
//! explicit rules, learns from every request and response, and can be reloaded and
//! snapshotted while it serves.

mod assessment;
mod clock;
mod scoring;
mod state;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::SystemTime;

use crate::config::{Config, Mode};
use crate::decision::Decision;
use crate::error::Error;
use crate::event::Event;
use crate::ml::features::{FEATURE_NAMES, FeatureEngine, N_FEATURES};
use crate::ml::model::Model;
use crate::rules::tracker::{self, Tracker};
use crate::snapshot::{
    MAX_CLOCK_AHEAD_SECS, MAX_RESTART_GAP_SECS, MAX_SYSTEM_CLOCK_SECS, Snapshot, copy_in_chunks,
    lru_refill,
};

pub use assessment::{Assessment, Reason};
pub(crate) use state::Learned;
pub use state::ReloadReport;

use clock::{Clock, unix_secs};
use scoring::{Request, SHARED_EVIDENCE, Scored};
use state::{Settings, State, Strikes};

pub struct Guard {
    settings: RwLock<Arc<Settings>>,
    /// A reload already reported that the model doesn't fit this engine's features.
    layout_warned: AtomicBool,
    /// `SHARED_EVIDENCE` as a mask over `FEATURE_NAMES`.
    shared: [bool; N_FEATURES],
    state: Mutex<State>,
}

impl Guard {
    /// Builds a guard; loads `config.guard.model` if set, else the built-in model.
    pub fn new(config: Config) -> Result<Self, Error> {
        config.validate()?;
        let model = match &config.guard.model {
            Some(p) => Model::load(p)?,
            None => Model::builtin(),
        };
        let state = State::empty(&config.guard);
        let mut shared = [false; N_FEATURES];
        for (i, name) in FEATURE_NAMES.iter().enumerate() {
            shared[i] = SHARED_EVIDENCE.contains(name);
        }
        Ok(Self {
            settings: RwLock::new(Arc::new(Settings {
                config: Arc::new(config),
                model: Arc::new(model),
            })),
            layout_warned: AtomicBool::new(false),
            shared,
            state: Mutex::new(state),
        })
    }

    pub fn from_config_path(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::new(Config::load(path)?)
    }

    pub fn from_toml_str(s: &str) -> Result<Self, Error> {
        Self::new(Config::from_toml_str(s)?)
    }

    /// Replaces the scoring model (e.g. one you trained with `pattern-guard train`).
    pub fn with_model(mut self, model: Model) -> Self {
        let s = self
            .settings
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        *s = Arc::new(Settings {
            config: s.config.clone(),
            model: Arc::new(model),
        });
        self
    }

    /// The config in use (it changes with [`reload`](Self::reload)).
    pub fn config(&self) -> Arc<Config> {
        self.settings().config.clone()
    }

    /// The model in use (it changes with [`reload`](Self::reload)).
    pub fn model(&self) -> Arc<Model> {
        self.settings().model.clone()
    }

    fn settings(&self) -> Arc<Settings> {
        self.settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Replaces the config and the model of a running guard and keeps everything it has
    /// learned: baselines, actor history, rule windows, cooldowns. Calls already running
    /// finish with the settings they started with.
    ///
    /// The model is `config.guard.model`, else the built-in one. A reload refuses to
    /// switch to a model that fails [`Model::check_layout`] (trained for another
    /// version's features). A model with the same layout as the running one is accepted
    /// even if it fails the check, so a guard that started with an older model (which
    /// [`Guard::new`] allows) can still reload the rest of its config; the first such
    /// reload sets [`ReloadReport::model_warning`]. If the config is invalid, the model
    /// can't be read or is refused, nothing changes and the error is returned.
    ///
    /// `time_source`, `max_actors` and `[guard.adaptive]` shape the learned state, so they
    /// can't change without a restart: their running values are kept, and the keys whose
    /// new values were ignored are in [`ReloadReport::kept`].
    pub fn reload(&self, mut config: Config) -> Result<ReloadReport, Error> {
        config.validate()?;
        let model = match &config.guard.model {
            Some(p) => Model::load(p)?,
            None => Model::builtin(),
        };
        let mut settings = self
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut model_warning = None;
        if let Err(e) = model.check_layout() {
            if !model.same_layout(&settings.model) {
                return Err(e);
            }
            if !self.layout_warned.swap(true, Ordering::Relaxed) {
                model_warning = Some(format!(
                    "{e}; accepted, because the running model has the same layout"
                ));
            }
        }
        let (old, new) = (&settings.config.guard, &mut config.guard);
        let mut kept = Vec::new();
        if new.time_source != old.time_source {
            new.time_source = old.time_source;
            kept.push("guard.time_source");
        }
        if new.max_actors != old.max_actors {
            new.max_actors = old.max_actors;
            kept.push("guard.max_actors");
        }
        if new.adaptive != old.adaptive {
            new.adaptive = old.adaptive.clone();
            kept.push("guard.adaptive");
        }
        *settings = Arc::new(Settings {
            config: Arc::new(config),
            model: Arc::new(model),
        });
        Ok(ReloadReport {
            kept,
            model_warning,
        })
    }

    pub fn check(&self, event: &Event) -> Decision {
        self.assess(event).decision
    }

    /// Returns (decision, risk 0–1).
    pub fn check_with_risk(&self, event: &Event) -> (Decision, f64) {
        let a = self.assess(event);
        (a.decision, a.risk)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Scores one request and records it. Call once per request, before handling it.
    pub fn assess(&self, event: &Event) -> Assessment {
        let s = self.settings();
        let eff = s.config.guard.for_actor(&event.actor);
        let req = Self::prepare(&s.config.guard, event);
        let Scored {
            features,
            model_risk,
            own_model_risk,
            contrib,
            rules_risk,
            rule_name,
            in_cooldown,
            cooldown_own,
        } = self.score(&s, &mut self.lock(), &req, &eff);

        let block_at = eff.challenge_below.unwrap_or(eff.delay_below);
        let mut risk = model_risk.max(rules_risk);
        let mut reasons: Vec<Reason> = Vec::new();
        let mut shared_only = false;

        if eff.trusted {
            risk = 0.0;
            reasons.push(Reason {
                signal: "trusted",
                weight: 0.0,
                high: true,
            });
        } else {
            if in_cooldown && risk < block_at {
                risk = block_at;
                reasons.push(Reason {
                    signal: "cooldown",
                    weight: block_at,
                    high: true,
                });
            }
            // Shared or first-contact evidence alone can't block: such a request is
            // challenged instead. A real browser passes the challenge (and a challenged form
            // is sent again); a script without a JS engine doesn't.
            // A cooldown earned by shared evidence challenges too.
            let own_says_block =
                own_model_risk.max(rules_risk) >= block_at || (in_cooldown && cooldown_own);
            if risk >= block_at && !own_says_block {
                shared_only = true;
                reasons.push(Reason {
                    signal: "shared_evidence_only",
                    weight: model_risk,
                    high: true,
                });
            }
            if rules_risk > 0.0 && rules_risk >= model_risk {
                reasons.push(Reason {
                    signal: rule_name,
                    weight: rules_risk,
                    high: true,
                });
            }
            let mut order: Vec<usize> = (0..N_FEATURES).filter(|&i| contrib[i] > 0.25).collect();
            order.sort_by(|&a, &b| contrib[b].total_cmp(&contrib[a]));
            reasons.extend(order.into_iter().take(3).map(|i| Reason {
                signal: FEATURE_NAMES[i],
                weight: contrib[i],
                high: s.model.weight(i) >= 0.0,
            }));
        }

        Assessment {
            decision: if shared_only {
                Decision::Challenge
            } else {
                eff.risk_to_decision(risk)
            },
            risk,
            bot_score: (1.0 + ((1.0 - risk) * 98.0).round()) as u8,
            model_risk,
            rules_risk,
            reasons,
            features,
        }
    }

    /// Reports the HTTP status your handler returned for `event` (the same event passed
    /// to [`assess`](Self::assess)). Failure ratios (401/403/404/429…) are among the
    /// strongest signals for credential stuffing, scanning and scraping.
    pub fn observe_response(&self, event: &Event, status: u16) {
        let s = self.settings();
        if s.config.guard.mode == Mode::Rules {
            return;
        }
        let req = Self::prepare(&s.config.guard, event);
        self.record_response(&mut self.lock(), &req, status);
    }

    /// The part of `observe_response` that updates shared state. Constant time.
    fn record_response(&self, st: &mut State, req: &Request, status: u16) {
        let now = st.clock.now(req.unix_secs);
        st.engine.observe_response(&req.p, status, now);
    }

    /// Copies what the guard has learned (see [`crate::snapshot`]). Requests keep being
    /// served meanwhile: the state lock is taken once per table to list its keys (a few
    /// milliseconds for 100 000), then for 1 024 entries at a time (≤ 1.5 ms), with a
    /// 50 µs pause in between. So the copy is not atomic, which costs nothing here (each
    /// entry is consistent, and the clock is read last). It blocks the calling thread
    /// for 0.1–0.3 s at the default caps: call it from a background thread, and
    /// serialise the snapshot after it returns.
    pub fn snapshot(&self) -> Snapshot {
        let taken_at = unix_secs(SystemTime::now());
        let features = FeatureEngine::snapshot(&|f| f(&self.lock().engine));
        let rules = Tracker::snapshot(&|f| f(&self.lock().rules));
        let cooldowns = copy_in_chunks(&|f| f(&self.lock()), |s| &s.cooldowns, Strikes::clone);
        Snapshot::new(Learned {
            taken_at,
            time_source: self.settings().config.guard.time_source,
            // after the tables, so no entry is newer than the clock
            clock: self.lock().clock.reading(),
            features,
            rules,
            cooldowns,
        })
    }

    /// Replaces what the guard has learned with `snapshot`, within this guard's caps
    /// (the most recently used entries are kept). Call it before the first request. On an
    /// error nothing changes: another format or layout ([`Error::SnapshotVersion`],
    /// [`Error::SnapshotLayout`]), another `time_source`, or an event clock more than
    /// [`MAX_CLOCK_AHEAD_SECS`] ahead of the system clock ([`Error::SnapshotIncompatible`]).
    ///
    /// Values are checked for range as well as shape: no stored time may lie after the
    /// snapshot's clock (a later one is set to it), a cooldown ends at most
    /// `cooldown_secs` after it, counters are not negative, and the system-mode clock and
    /// the gap since `taken_at` are bounded ([`MAX_SYSTEM_CLOCK_SECS`],
    /// [`MAX_RESTART_GAP_SECS`]).
    pub fn restore(&self, snapshot: Snapshot) -> Result<(), Error> {
        self.restore_at(snapshot, SystemTime::now())
    }

    /// [`restore`](Self::restore) with the system clock reading `now`.
    pub fn restore_at(&self, snapshot: Snapshot, now: SystemTime) -> Result<(), Error> {
        let s = snapshot.into_state()?;
        let settings = self.settings();
        let g = &settings.config.guard;
        if s.time_source != g.time_source {
            return Err(Error::SnapshotIncompatible(format!(
                "taken with time_source {:?}, this guard uses {:?}",
                s.time_source, g.time_source
            )));
        }
        let now = unix_secs(now);
        // Built before taking the lock: only the swap happens under it.
        let mut fresh = State::empty(g);
        // the engine time the state is as of: nothing in it may be later
        let as_of = match &mut fresh.clock {
            Clock::Event { max } => match s.clock {
                Some(clock) if clock > now + MAX_CLOCK_AHEAD_SECS => {
                    return Err(Error::SnapshotIncompatible(format!(
                        "its clock is {:.0} s ahead of the system clock",
                        clock - now
                    )));
                }
                Some(clock) => {
                    *max = clock;
                    clock
                }
                None => now, // no event yet: there should be nothing to clamp
            },
            // resume where it stopped, plus the time that passed in between
            Clock::System { offset, .. } => {
                let clock = s.clock.unwrap_or(0.0).clamp(0.0, MAX_SYSTEM_CLOCK_SECS);
                let gap = (now - s.taken_at).clamp(0.0, MAX_RESTART_GAP_SECS);
                *offset = clock + gap;
                clock
            }
        };
        fresh.engine.restore(s.features, as_of);
        let actor_configs =
            || std::iter::once(g.for_actor("")).chain(g.actors.keys().map(|id| g.for_actor(id)));
        let window_cap = actor_configs()
            .map(|eff| tracker::window_cap(&eff))
            .max()
            .unwrap_or(1);
        fresh.rules.restore(s.rules, window_cap, as_of);
        let cooldown = actor_configs()
            .map(|eff| eff.cooldown_secs)
            .fold(0.0, f64::max);
        lru_refill(&mut fresh.cooldowns, s.cooldowns, |c| {
            c.blocks.clamp_to(as_of);
            c.until = c.until.min(as_of + cooldown);
        });
        let mut st = self.lock();
        if let (Clock::Event { max }, Clock::Event { max: seen }) = (&mut fresh.clock, &st.clock) {
            *max = max.max(*seen); // the clock never goes backwards
        }
        let old = std::mem::replace(&mut *st, fresh);
        drop(st);
        drop(old); // freeing a full state takes a while: not under the lock
        Ok(())
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Guard>();
    assert_send_sync::<Event>();
    assert_send_sync::<Decision>();
};
