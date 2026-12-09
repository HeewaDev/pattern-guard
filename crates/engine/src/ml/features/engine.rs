//! [`FeatureEngine`]: records each request and response and computes its feature vector.

use std::net::IpAddr;
use std::num::NonZeroUsize;

use lru::LruCache;

use crate::config::AdaptiveConfig;
use crate::snapshot::{With, copy_in_chunks, lru_refill};
use crate::util::stats::smoothed_ratio;

#[cfg(doc)]
use super::SUBNET_POOL;
use super::decay::{
    ACTOR_IDS, ACTOR_ROUTE_OUTCOMES, ACTOR_ROUTES, BROWSER_BURST, CLIENT_IDS, CLIENT_ROUTES,
    TAU_BASE_DOWN, TAU_BASE_UP, TAU_BURST, TAU_CLIENT, TAU_FAIL_SHORT, TAU_OBJECTS, TAU_OUTCOME,
    TAU_ROUTE_SHORT, TAU_VOLUME,
};
use super::math::{effective_span, log_ratio};
use super::state::{ActorState, ClientState, Learned, RouteState, SubnetState};
use super::{CLIENT_POOL, Features, N_FEATURES, Prepared, is_failure};
#[cfg(doc)]
use crate::event::Event;

pub struct FeatureEngine {
    cfg: AdaptiveConfig,
    /// Keyed by [`Event::actor_key`] and [`Event::client_key`] (64-bit hashes), so an entry
    /// costs the same whatever the length of the actor id or user agent.
    actors: LruCache<u64, ActorState>,
    clients: LruCache<u64, ClientState>,
    subnets: LruCache<(u8, u128), SubnetState>,
    routes: LruCache<u64, RouteState>,
}

impl FeatureEngine {
    pub fn new(cfg: AdaptiveConfig, max_actors: Option<NonZeroUsize>) -> Self {
        Self {
            actors: match max_actors {
                Some(n) => LruCache::new(n),
                None => LruCache::unbounded(),
            },
            clients: LruCache::new(cfg.max_fingerprints),
            subnets: LruCache::new(cfg.max_subnets),
            routes: LruCache::new(cfg.max_routes),
            cfg,
        }
    }

    pub fn probe_paths(&self) -> &[String] {
        &self.cfg.probe_paths
    }

    /// Copies every table of the engine `with` lends out, a chunk per lock hold (for
    /// [`crate::Snapshot`]; see `snapshot::copy_in_chunks`).
    pub(crate) fn snapshot(with: With<'_, FeatureEngine>) -> Learned {
        Learned {
            actors: copy_in_chunks(with, |e| &e.actors, ActorState::clone),
            clients: copy_in_chunks(with, |e| &e.clients, ClientState::clone),
            subnets: copy_in_chunks(with, |e| &e.subnets, SubnetState::clone),
            routes: copy_in_chunks(with, |e| &e.routes, RouteState::clone),
        }
    }

    /// Replaces every table with `s`, within this engine's caps.
    /// `as_of`: the snapshot's clock; no restored time may be later.
    pub(crate) fn restore(&mut self, s: Learned, as_of: f64) {
        lru_refill(&mut self.actors, s.actors, |a| a.bound(as_of));
        lru_refill(&mut self.clients, s.clients, |c| c.bound(as_of));
        lru_refill(&mut self.subnets, s.subnets, |n| n.bound(as_of));
        lru_refill(&mut self.routes, s.routes, |r| r.bound(as_of));
    }

    pub(super) fn subnet_key(&self, ip: IpAddr) -> (u8, u128) {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let p = self.cfg.ipv4_prefix as u32;
                let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
                (4, (bits & mask) as u128)
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let p = self.cfg.ipv6_prefix as u32;
                let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
                (6, bits & mask)
            }
        }
    }

    /// Records the request and returns its feature vector (computed including this request).
    /// Constant time: everything that depends on the request's size is in `p`.
    pub fn observe_request(&mut self, p: &Prepared, now: f64) -> Features {
        self.observe(p, now).0
    }

    /// [`observe_request`](Self::observe_request), with each feature's support: how many
    /// requests (decayed, like the feature) its value rests on. The features of
    /// [`CLIENT_POOL`] have the recent number of requests with this client key, the one of
    /// [`SUBNET_POOL`] the network's recent answers, and every other feature has
    /// `f64::INFINITY`. On a quiet site a pool of one request gives a new-address share of
    /// 1.0, which says nothing about that client;
    /// [`Model::predict_supported`](super::super::model::Model::predict_supported) weighs it
    /// accordingly.
    ///
    /// The actor's own ratios keep their full weight: weighing them down too stopped every
    /// false block in `realworld_eval` (24 to 0) but let through slow credential stuffing
    /// from many addresses (43 % to 26 % of its requests stopped), which has nothing but a
    /// few failures per address to show.
    pub fn observe(&mut self, p: &Prepared, now: f64) -> (Features, Features) {
        let mut f = [0.0; N_FEATURES];
        let mut sup = [f64::INFINITY; N_FEATURES];
        let (is_write, is_read) = (p.write, p.read);

        // ---- actor ----
        let actor_is_new = !self.actors.contains(&p.actor);
        let a = self.actors.get_or_insert_mut(p.actor, ActorState::default);
        let n_prev = a.n;
        a.n += 1;
        if let Some(last) = a.last_seen {
            a.gaps.push((now - last).clamp(0.0, 120.0));
        }
        a.last_seen = Some(a.last_seen.map_or(now, |l| l.max(now)));
        a.burst.add(1.0, now, TAU_BURST);
        a.volume.add(1.0, now, TAU_VOLUME);
        let route_new_for_actor = a.routes.add(p.route, 1.0, now, TAU_VOLUME, ACTOR_ROUTES);
        // a webhook's caller never reads first: on a route declared server to server, a
        // write before any read is how every legitimate request looks
        let cold_write = is_write && a.reads == 0 && !p.server;
        if is_read {
            a.reads += 1;
        }
        if let Some(id) = p.id {
            a.id_reqs.add(1.0, now, TAU_OBJECTS);
            let (seen, near) = a.ids.push(p.route, id, 3, ACTOR_IDS);
            if !seen {
                a.novel.add(1.0, now, TAU_OBJECTS);
            }
            if near {
                a.seq.add(1.0, now, TAU_OBJECTS);
            }
        }
        let vol = a.volume.get(now, TAU_VOLUME).max(1.0);
        f[0] = a.burst.get(now, TAU_BURST).ln_1p();
        f[1] = vol.ln_1p();
        f[2] = (-(n_prev as f64) / 5.0).exp();
        f[3] = smoothed_ratio(
            a.fails.get(now, TAU_OUTCOME),
            a.responses.get(now, TAU_OUTCOME),
            0.2,
            2.0,
        );
        f[4] = a.fails.get(now, TAU_OUTCOME).ln_1p();
        f[5] = (a.routes.get(p.route, now, TAU_VOLUME) / vol).min(1.0);
        f[6] = (a.routes.active(now, TAU_VOLUME, 0.5) as f64).ln_1p();
        f[7] = a.novel.get(now, TAU_OBJECTS).ln_1p();
        f[8] = a.seq.get(now, TAU_OBJECTS) / (a.id_reqs.get(now, TAU_OBJECTS) + 2.0);
        f[9] = a.gaps.regularity(6);
        f[10] = cold_write as u8 as f64;
        f[11] = p.probe as u8 as f64;
        f[26] = Self::actor_route_fail_ratio(a, p.route, now);
        f[27] = (f[0] - BROWSER_BURST.ln_1p()).max(0.0);

        // ---- subnet ----
        if let Some(ip) = p.ip {
            let key = self.subnet_key(ip);
            let s = self.subnets.get_or_insert_mut(key, SubnetState::default);
            if actor_is_new {
                s.new_actors.add(1.0, now, TAU_CLIENT);
            }
            f[12] = s.new_actors.get(now, TAU_CLIENT).ln_1p();
            f[13] = smoothed_ratio(
                s.fails.get(now, TAU_OUTCOME),
                s.responses.get(now, TAU_OUTCOME),
                0.2,
                2.0,
            );
            sup[13] = s.responses.get(now, TAU_OUTCOME);
        }

        // ---- client fingerprint / user agent ----
        if let Some(key) = p.client {
            let c = self.clients.get_or_insert_mut(key, ClientState::default);
            c.volume.add(1.0, now, TAU_CLIENT);
            if actor_is_new {
                c.new_actors.add(1.0, now, TAU_CLIENT);
            }
            c.routes.add(p.route, 1.0, now, TAU_CLIENT, CLIENT_ROUTES);
            if let Some(id) = p.id {
                c.id_reqs.add(1.0, now, TAU_OBJECTS);
                let (_, near) = c.ids.push(p.route, id, 3, CLIENT_IDS);
                if near {
                    c.seq.add(1.0, now, TAU_OBJECTS);
                }
            }
            let cv = c.volume.get(now, TAU_CLIENT).max(1.0);
            f[14] = 1.0;
            f[15] = smoothed_ratio(
                c.fails.get(now, TAU_OUTCOME),
                c.responses.get(now, TAU_OUTCOME),
                0.2,
                2.0,
            );
            f[16] = (c.new_actors.get(now, TAU_CLIENT) / cv).min(1.0);
            f[17] = (c.routes.get(p.route, now, TAU_CLIENT) / cv).min(1.0);
            f[18] = c.seq.get(now, TAU_OBJECTS) / (c.id_reqs.get(now, TAU_OBJECTS) + 2.0);
            for i in CLIENT_POOL {
                sup[i] = cv;
            }
        }

        // ---- route baseline ----
        let r = self
            .routes
            .get_or_insert_mut(p.route, || RouteState::new(now));
        r.short.add(1.0, now, TAU_ROUTE_SHORT);
        if route_new_for_actor {
            r.new_short.add(1.0, now, TAU_ROUTE_SHORT);
        }
        let age = now - r.first_seen;
        let short_span = effective_span(TAU_ROUTE_SHORT, age);
        let current = [
            r.short.get(now, TAU_ROUTE_SHORT) / short_span,
            smoothed_ratio(
                r.fails_short.get(now, TAU_FAIL_SHORT),
                r.resp_short.get(now, TAU_FAIL_SHORT),
                0.2,
                2.0,
            ),
            r.new_short.get(now, TAU_ROUTE_SHORT) / short_span,
        ];
        // The short window needs ~1 time constant before its rate means anything.
        if age >= TAU_ROUTE_SHORT {
            match &mut r.base {
                None => r.base = Some(current),
                Some(base) => {
                    let dt = (now - r.base_t).max(0.0);
                    for (b, x) in base.iter_mut().zip(current) {
                        let tau = if x > *b { TAU_BASE_UP } else { TAU_BASE_DOWN };
                        *b += (x - *b) * (1.0 - (-dt / tau).exp());
                    }
                }
            }
            r.base_t = now;
        }
        let (mut surge, mut fail_surge, mut new_surge) = (0.0, 0.0, 0.0);
        if let (true, Some(base)) = (age >= self.cfg.warmup_secs, r.base) {
            surge = log_ratio(current[0], base[0]);
            fail_surge = (current[1] - base[1]).max(0.0);
            new_surge = log_ratio(current[2], base[2]);
        }

        // ---- route context × actor/client evidence ("only suspicious together") ----
        f[19] = surge * f[5];
        f[20] = surge * f[17];
        f[21] = new_surge * f[17];
        f[22] = new_surge * f[16];
        f[23] = fail_surge * f[3];
        f[24] = fail_surge * f[15];
        f[25] = f[17] * f[16];
        (f, sup)
    }

    fn actor_route_fail_ratio(a: &ActorState, route: u64, now: f64) -> f64 {
        smoothed_ratio(
            a.route_fail.get(route, now, TAU_OUTCOME),
            a.route_resp.get(route, now, TAU_OUTCOME),
            0.2,
            2.0,
        )
    }

    /// Feeds back the response status of a request already passed to `observe_request`.
    pub fn observe_response(&mut self, p: &Prepared, status: u16, now: f64) {
        let fail = is_failure(status) as u8 as f64;
        if let Some(a) = self.actors.peek_mut(&p.actor) {
            a.responses.add(1.0, now, TAU_OUTCOME);
            a.fails.add(fail, now, TAU_OUTCOME);
            a.route_resp
                .add(p.route, 1.0, now, TAU_OUTCOME, ACTOR_ROUTE_OUTCOMES);
            if fail > 0.0 {
                a.route_fail
                    .add(p.route, 1.0, now, TAU_OUTCOME, ACTOR_ROUTE_OUTCOMES);
            }
        }
        if let Some(ip) = p.ip {
            let key = self.subnet_key(ip);
            if let Some(s) = self.subnets.peek_mut(&key) {
                s.responses.add(1.0, now, TAU_OUTCOME);
                s.fails.add(fail, now, TAU_OUTCOME);
            }
        }
        if let Some(key) = p.client {
            if let Some(c) = self.clients.peek_mut(&key) {
                c.responses.add(1.0, now, TAU_OUTCOME);
                c.fails.add(fail, now, TAU_OUTCOME);
            }
        }
        if let Some(r) = self.routes.peek_mut(&p.route) {
            r.resp_short.add(1.0, now, TAU_FAIL_SHORT);
            r.fails_short.add(fail, now, TAU_FAIL_SHORT);
        }
    }
}
