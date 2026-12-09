//! How risk is built: the request's facts taken before the lock, the model's and the
//! rules' risk, shared evidence, and cooldown strikes.

use crate::config::{EffectiveConfig, GuardConfig, Mode};
use crate::event::Event;
use crate::ml::features::{Features, N_FEATURES, Prepared};
use crate::rules::analyzer;
use crate::util::normalize::{hash_str, is_probe_path, normalize_path};

use super::Guard;
use super::state::{Settings, State, Strikes};

/// What `assess` and `observe_response` derive from an event before taking the state
/// lock: everything whose cost grows with the request's size.
pub(super) struct Request {
    pub(super) p: Prepared,
    rep_key: u64,
    target_key: u64,
    pub(super) unix_secs: f64,
    weight: f64,
}

/// Model inputs that describe what *other* actors sharing this client key or network did,
/// or that every legitimate first contact has (a first request, a write before any page
/// view). They can raise the risk, but a block needs the actor's own behaviour too: an
/// attacker copying a popular browser's user agent must not get that browser's users
/// blocked and banned, and a password manager's first login must not look like stuffing.
pub(super) const SHARED_EVIDENCE: &[&str] = &[
    // first contact: every legitimate client's first request has these
    "actor_new",
    "cold_write",
    // failures and new arrivals pooled over the network or the client key (user agent /
    // fingerprint), which innocent users share with whoever else uses it
    "subnet_new_actors",
    "subnet_fail_ratio",
    "client_fail_ratio",
    "client_new_actor_share",
    "new_actor_surge_x_client_new_share",
    "fail_surge_x_client_fail_ratio",
    "client_route_share_x_new_share",
    // Not here: route concentration and surges (`client_route_share`,
    // `surge_x_client_route_share`, …). They are how distributed floods and scrapers are
    // caught, and an innocent user doesn't share them by accident.
];

/// The model's risk without the positive contributions of shared evidence.
fn own_model_risk(model_risk: f64, contrib: &Features, shared: &[bool; N_FEATURES]) -> f64 {
    let r = model_risk.clamp(1e-12, 1.0 - 1e-12);
    let z = (r / (1.0 - r)).ln()
        - (0..N_FEATURES)
            .filter(|&i| shared[i])
            .map(|i| contrib[i].max(0.0))
            .sum::<f64>();
    1.0 / (1.0 + (-z).exp())
}

/// What `assess` computes while holding the state lock.
pub(super) struct Scored {
    pub(super) features: Features,
    pub(super) model_risk: f64,
    /// `model_risk` without shared evidence (see `SHARED_EVIDENCE`).
    pub(super) own_model_risk: f64,
    pub(super) contrib: Features,
    pub(super) rules_risk: f64,
    pub(super) rule_name: &'static str,
    pub(super) in_cooldown: bool,
    /// The running cooldown was earned by the actor's own behaviour.
    pub(super) cooldown_own: bool,
}

impl Guard {
    /// Route templating, probe scanning and key hashing. Runs before the state lock is
    /// taken: the lock is shared by every request, and a 64 KB path with a 400 KB user
    /// agent held it for ~830 µs when this ran inside it.
    pub(super) fn prepare(g: &GuardConfig, ev: &Event) -> Request {
        let n = normalize_path(&ev.target);
        let route = hash_str(&[&ev.action, &n.template]);
        let (rep_key, target_key) = if g.normalize_targets {
            (route, hash_str(&[&n.template]))
        } else {
            (hash_str(&[&ev.action, &ev.target]), hash_str(&[&ev.target]))
        };
        let probe = is_probe_path(&ev.target, &g.adaptive.probe_paths);
        Request {
            p: Prepared::new(ev, route, n.id, probe),
            rep_key,
            target_key,
            unix_secs: ev.unix_secs(),
            weight: ev.effective_weight(),
        }
    }

    /// The part of `assess` that reads and updates shared state. Constant time.
    pub(super) fn score(
        &self,
        s: &Settings,
        st: &mut State,
        req: &Request,
        eff: &EffectiveConfig,
    ) -> Scored {
        let g = &s.config.guard;
        let now = st.clock.now(req.unix_secs);
        let (features, model_risk, contrib) = if g.mode != Mode::Rules {
            let (f, support) = st.engine.observe(&req.p, now);
            let (risk, contrib) = s
                .model
                .predict_supported(&f, &support, g.adaptive.evidence_half);
            (f, risk, contrib)
        } else {
            ([0.0; N_FEATURES], 0.0, [0.0; N_FEATURES])
        };

        let (rules_risk, rule_name) = if g.mode != Mode::Adaptive && eff.rules_enabled() {
            let s = st.rules.record(
                req.p.actor,
                req.rep_key,
                req.target_key,
                req.weight,
                now,
                eff,
            );
            analyzer::rules_risk(&s, eff)
        } else {
            (0.0, "rule:none")
        };

        let block_at = eff.challenge_below.unwrap_or(eff.delay_below);
        let own_model_risk = own_model_risk(model_risk, &contrib, &self.shared);
        let full_risk = model_risk.max(rules_risk);
        let own_blocks = own_model_risk.max(rules_risk) >= block_at;
        let (in_cooldown, cooldown_own) = st
            .cooldowns
            .get(&req.p.actor)
            .filter(|s| now < s.until)
            .map_or((false, false), |s| (true, s.own));
        if !eff.trusted && eff.cooldown_secs > 0.0 && full_risk >= block_at {
            let s = st
                .cooldowns
                .get_or_insert_mut(req.p.actor, Strikes::default);
            s.blocks.add(1.0, now, eff.cooldown_secs);
            if s.blocks.get(now, eff.cooldown_secs) >= g.cooldown_after_blocks as f64 - 0.5 {
                if now >= s.until {
                    s.own = false;
                }
                s.until = now + eff.cooldown_secs;
                s.own |= own_blocks;
            }
        }
        Scored {
            features,
            model_risk,
            own_model_risk,
            contrib,
            rules_risk,
            rule_name,
            in_cooldown,
            cooldown_own,
        }
    }
}
