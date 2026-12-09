//! What the engine keeps per actor, client, subnet and route, and how a snapshot stores it.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::snapshot::bits::F;
use crate::util::stats::{Decay, GapStats, RecentIds, TopCounts};

#[cfg(doc)]
use super::FeatureEngine;
use super::decay::{ACTOR_IDS, ACTOR_ROUTE_OUTCOMES, ACTOR_ROUTES, CLIENT_IDS, CLIENT_ROUTES};

// Snapshot encoding: each state is a tuple of its fields in declaration order (field
// names would make a full snapshot ~20 % larger), floats as bits (`snapshot::bits`).

#[derive(Debug, Default, Clone)]
pub(super) struct ActorState {
    pub(super) n: u64,
    pub(super) reads: u64,
    pub(super) last_seen: Option<f64>,
    pub(super) gaps: GapStats,
    pub(super) burst: Decay,
    pub(super) volume: Decay,
    pub(super) fails: Decay,
    pub(super) responses: Decay,
    pub(super) novel: Decay,
    pub(super) id_reqs: Decay,
    pub(super) seq: Decay,
    pub(super) routes: TopCounts,
    pub(super) route_resp: TopCounts,
    pub(super) route_fail: TopCounts,
    pub(super) ids: RecentIds,
}

impl ActorState {
    /// For a restored entry: the list sizes, and no time after `as_of`.
    pub(super) fn bound(&mut self, as_of: f64) {
        self.routes.truncate(ACTOR_ROUTES);
        self.route_resp.truncate(ACTOR_ROUTE_OUTCOMES);
        self.route_fail.truncate(ACTOR_ROUTE_OUTCOMES);
        self.ids.truncate(ACTOR_IDS);
        self.last_seen = self.last_seen.map(|t| t.min(as_of));
        for d in [
            &mut self.burst,
            &mut self.volume,
            &mut self.fails,
            &mut self.responses,
            &mut self.novel,
            &mut self.id_reqs,
            &mut self.seq,
        ] {
            d.clamp_to(as_of);
        }
        for t in [&mut self.routes, &mut self.route_resp, &mut self.route_fail] {
            t.clamp_to(as_of);
        }
    }
}

impl Serialize for ActorState {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (
            self.n,
            self.reads,
            self.last_seen.map(F),
            &self.gaps,
            [
                self.burst,
                self.volume,
                self.fails,
                self.responses,
                self.novel,
                self.id_reqs,
                self.seq,
            ],
            [&self.routes, &self.route_resp, &self.route_fail],
            &self.ids,
        )
            .serialize(s)
    }
}

impl<'de> Deserialize<'de> for ActorState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        type Row = (
            u64,
            u64,
            Option<F>,
            GapStats,
            [Decay; 7],
            [TopCounts; 3],
            RecentIds,
        );
        let (n, reads, last_seen, gaps, decays, tops, ids) = Row::deserialize(d)?;
        let [burst, volume, fails, responses, novel, id_reqs, seq] = decays;
        let [routes, route_resp, route_fail] = tops;
        Ok(Self {
            n,
            reads,
            last_seen: last_seen.map(|F(x)| x),
            gaps,
            burst,
            volume,
            fails,
            responses,
            novel,
            id_reqs,
            seq,
            routes,
            route_resp,
            route_fail,
            ids,
        })
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct ClientState {
    pub(super) volume: Decay,
    pub(super) new_actors: Decay,
    pub(super) fails: Decay,
    pub(super) responses: Decay,
    pub(super) id_reqs: Decay,
    pub(super) seq: Decay,
    pub(super) routes: TopCounts,
    pub(super) ids: RecentIds,
}

impl ClientState {
    /// For a restored entry: the list sizes, and no time after `as_of`.
    pub(super) fn bound(&mut self, as_of: f64) {
        self.routes.truncate(CLIENT_ROUTES);
        self.ids.truncate(CLIENT_IDS);
        for d in [
            &mut self.volume,
            &mut self.new_actors,
            &mut self.fails,
            &mut self.responses,
            &mut self.id_reqs,
            &mut self.seq,
        ] {
            d.clamp_to(as_of);
        }
        self.routes.clamp_to(as_of);
    }
}

impl SubnetState {
    pub(super) fn bound(&mut self, as_of: f64) {
        for d in [&mut self.new_actors, &mut self.fails, &mut self.responses] {
            d.clamp_to(as_of);
        }
    }
}

impl RouteState {
    /// For a restored entry: no time after `as_of`, no negative baseline (its log ratio
    /// would be NaN).
    pub(super) fn bound(&mut self, as_of: f64) {
        self.first_seen = self.first_seen.min(as_of);
        self.base_t = self.base_t.min(as_of);
        for d in [
            &mut self.short,
            &mut self.fails_short,
            &mut self.resp_short,
            &mut self.new_short,
        ] {
            d.clamp_to(as_of);
        }
        if let Some(b) = &mut self.base {
            for x in b {
                *x = x.max(0.0);
            }
        }
    }
}

impl Serialize for ClientState {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (
            [
                self.volume,
                self.new_actors,
                self.fails,
                self.responses,
                self.id_reqs,
                self.seq,
            ],
            &self.routes,
            &self.ids,
        )
            .serialize(s)
    }
}

impl<'de> Deserialize<'de> for ClientState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (decays, routes, ids) = <([Decay; 6], TopCounts, RecentIds)>::deserialize(d)?;
        let [volume, new_actors, fails, responses, id_reqs, seq] = decays;
        Ok(Self {
            volume,
            new_actors,
            fails,
            responses,
            id_reqs,
            seq,
            routes,
            ids,
        })
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct SubnetState {
    pub(super) new_actors: Decay,
    pub(super) fails: Decay,
    pub(super) responses: Decay,
}

impl Serialize for SubnetState {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        [self.new_actors, self.fails, self.responses].serialize(s)
    }
}

impl<'de> Deserialize<'de> for SubnetState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let [new_actors, fails, responses] = <[Decay; 3]>::deserialize(d)?;
        Ok(Self {
            new_actors,
            fails,
            responses,
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct RouteState {
    pub(super) first_seen: f64,
    pub(super) short: Decay,
    pub(super) fails_short: Decay,
    pub(super) resp_short: Decay,
    pub(super) new_short: Decay,
    /// Asymmetric baselines of the short-window signals: (rate, fail ratio, new-actor rate).
    pub(super) base: Option<[f64; 3]>,
    pub(super) base_t: f64,
}

impl Serialize for RouteState {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (
            F(self.first_seen),
            [
                self.short,
                self.fails_short,
                self.resp_short,
                self.new_short,
            ],
            self.base.map(|b| b.map(F)),
            F(self.base_t),
        )
            .serialize(s)
    }
}

impl<'de> Deserialize<'de> for RouteState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (F(first_seen), decays, base, F(base_t)) =
            <(F, [Decay; 4], Option<[F; 3]>, F)>::deserialize(d)?;
        let [short, fails_short, resp_short, new_short] = decays;
        Ok(Self {
            first_seen,
            short,
            fails_short,
            resp_short,
            new_short,
            base: base.map(|b| b.map(|F(x)| x)),
            base_t,
        })
    }
}

/// What a [`FeatureEngine`] has learned: each table's entries, least recently used first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Learned {
    pub(super) actors: Vec<(u64, ActorState)>,
    pub(super) clients: Vec<(u64, ClientState)>,
    pub(super) subnets: Vec<((u8, u128), SubnetState)>,
    pub(super) routes: Vec<(u64, RouteState)>,
}

impl Learned {
    pub(crate) fn actors(&self) -> usize {
        self.actors.len()
    }

    /// Entries per table: actors, clients, subnets, routes.
    #[cfg(test)]
    pub(crate) fn sizes(&self) -> [usize; 4] {
        [
            self.actors.len(),
            self.clients.len(),
            self.subnets.len(),
            self.routes.len(),
        ]
    }
}

impl RouteState {
    pub(super) fn new(now: f64) -> Self {
        Self {
            first_seen: now,
            short: Decay::default(),
            fails_short: Decay::default(),
            resp_short: Decay::default(),
            new_short: Decay::default(),
            base: None,
            base_t: now,
        }
    }
}
