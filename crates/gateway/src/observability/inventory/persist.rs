//! The persisted inventory (`<persistence.path>.inventory`): export and restore, every
//! cap re-applied, sequences read up to their caps.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::alert::OpUse;
use super::route::{N_TYPES, ParamStat, Route, RouteStat};
use super::{
    Inventory, MAX_OPS, MAX_PARAM_KEY, MAX_PARAMS, MAX_PARAMS_PER_ROUTE, MAX_ROUTES, MAX_STATUSES,
    route_key,
};
use crate::hardening::classify;
use crate::util::now_secs;

/// Format of the persisted inventory (`<persistence.path>.inventory`). 2: confirmed routes
/// only, documented routes templated from their operation.
pub(crate) const FORMAT: u32 = 2;
impl Inventory {
    /// What the state file keeps (see `persistence`): the confirmed routes.
    pub(crate) fn export(&self) -> Persisted {
        let routes = self
            .snapshot()
            .into_iter()
            .filter(|(_, r)| r.confirmed)
            .map(|(route, r)| SavedRoute {
                route,
                requests: r.stats.requests,
                blocked: r.stats.blocked,
                served: r.stats.served,
                statuses: r.stats.statuses,
                first_seen: r.stats.first_seen,
                last_seen: r.stats.last_seen,
                sampled: r.sampled,
                auth_with: r.auth_with,
                auth_schemes: r.auth_schemes,
                shadow_reported: r.shadow_reported,
                data_classes: r.data_classes,
                responses_classified: r.responses_classified,
                params: r
                    .params
                    .into_iter()
                    .map(|(key, p)| SavedParam {
                        key,
                        types: p.types.to_vec(),
                        seen: p.seen,
                        first_seen: p.first_seen,
                        last_seen: p.last_seen,
                    })
                    .collect(),
            })
            .collect();
        let g = self.lock();
        Persisted {
            format: FORMAT,
            saved_at: now_secs(),
            observing_since: g.observing_since,
            routes,
            operations: g
                .ops
                .iter()
                .map(|(key, u)| SavedOp {
                    key: key.clone(),
                    since: u.since,
                    last_used: u.last_used,
                    zombie: u.zombie,
                })
                .collect(),
        }
    }

    /// Adds what a state file holds as confirmed routes, with every cap re-applied: routes
    /// beyond `MAX_ROUTES`, parameters beyond the caps, keys that are too long and malformed
    /// routes are dropped. The collapser learns the templates again in the order they were
    /// first seen (the children it kept before the restart are the ones it keeps after),
    /// and the routes go back least recently seen first, so the LRU order survives too
    /// ([`Inventory::export`] writes them most recently seen first). Returns
    /// `(routes, parameters)` restored.
    pub(crate) fn restore(&self, saved: Persisted) -> (usize, usize) {
        let now = now_secs();
        let mut g = self.lock();
        let t = &mut *g;
        let mut n = (0, 0);
        let mut by_age: Vec<(u64, &str)> = saved
            .routes
            .iter()
            .filter_map(|s| Some((s.first_seen, s.route.split_once(' ')?.1)))
            .collect();
        by_age.sort_by_key(|(first, _)| *first);
        for (_, template) in by_age {
            t.collapse.remember(template);
        }
        for s in saved.routes.into_iter().rev() {
            let Some((method, template)) = s.route.split_once(' ') else {
                continue;
            };
            let key = route_key(method, template);
            if t.routes.contains(&key) || t.routes.len() >= MAX_ROUTES {
                continue;
            }
            let mut r = Route {
                stats: RouteStat {
                    requests: s.requests,
                    blocked: s.blocked,
                    served: s.served,
                    statuses: s.statuses.into_iter().take(MAX_STATUSES).collect(),
                    first_seen: s.first_seen.min(s.last_seen),
                    last_seen: s.last_seen,
                },
                sampled: s.sampled,
                auth_with: s.auth_with.min(s.sampled),
                auth_schemes: s.auth_schemes,
                shadow_reported: s.shadow_reported,
                data_classes: s.data_classes & classify::ALL_BITS,
                responses_classified: s.responses_classified,
                ..Default::default()
            };
            for p in s.params {
                if p.key.len() > MAX_PARAM_KEY
                    || r.params.len() >= MAX_PARAMS_PER_ROUTE
                    || t.params >= MAX_PARAMS
                {
                    continue;
                }
                let mut types = [0u32; N_TYPES];
                for (to, from) in types.iter_mut().zip(p.types) {
                    *to = from;
                }
                r.params.insert(
                    p.key,
                    ParamStat {
                        types,
                        seen: p.seen,
                        first_seen: p.first_seen.min(p.last_seen),
                        last_seen: p.last_seen,
                    },
                );
                t.params += 1;
                n.1 += 1;
            }
            t.confirm(key, r, false);
            n.0 += 1;
        }
        t.observing_since = t.observing_since.min(saved.observing_since.min(now));
        for op in saved.operations {
            if t.ops.len() >= MAX_OPS {
                break;
            }
            t.ops.entry(op.key).or_insert(OpUse {
                since: op.since.min(now),
                last_used: op.last_used.map(|l| l.min(now)),
                zombie: op.zombie,
            });
        }
        self.update_len(t);
        n
    }
}

/// The persisted inventory. Routes and parameters are read up to their caps; what is
/// beyond them is skipped without being kept in memory.
#[derive(Serialize, Deserialize)]
pub(crate) struct Persisted {
    pub format: u32,
    pub saved_at: u64,
    #[serde(default)]
    pub observing_since: u64,
    #[serde(default, deserialize_with = "capped_routes")]
    pub(super) routes: Vec<SavedRoute>,
    #[serde(default, deserialize_with = "capped_ops")]
    operations: Vec<SavedOp>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct SavedRoute {
    route: String,
    #[serde(default)]
    requests: u64,
    #[serde(default)]
    blocked: u64,
    #[serde(default)]
    served: u64,
    #[serde(default)]
    statuses: BTreeMap<u16, u64>,
    #[serde(default)]
    first_seen: u64,
    #[serde(default)]
    last_seen: u64,
    #[serde(default)]
    sampled: u64,
    #[serde(default)]
    auth_with: u64,
    #[serde(default)]
    auth_schemes: u8,
    #[serde(default)]
    shadow_reported: bool,
    #[serde(default)]
    data_classes: u8,
    #[serde(default)]
    responses_classified: u64,
    #[serde(default, deserialize_with = "capped_params")]
    params: Vec<SavedParam>,
}

#[derive(Serialize, Deserialize)]
struct SavedParam {
    key: String,
    #[serde(default, deserialize_with = "capped_types")]
    types: Vec<u32>,
    #[serde(default)]
    seen: u64,
    #[serde(default)]
    first_seen: u64,
    #[serde(default)]
    last_seen: u64,
}

#[derive(Serialize, Deserialize)]
struct SavedOp {
    key: String,
    #[serde(default)]
    since: u64,
    #[serde(default)]
    last_used: Option<u64>,
    #[serde(default)]
    zombie: bool,
}

/// A sequence of which at most `max` elements are kept; the rest are parsed and dropped.
fn capped<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
    max: usize,
) -> Result<Vec<T>, D::Error> {
    struct V<T>(usize, std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while out.len() < self.0 {
                match seq.next_element()? {
                    Some(x) => out.push(x),
                    None => return Ok(out),
                }
            }
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(out)
        }
    }
    d.deserialize_seq(V(max, std::marker::PhantomData))
}

fn capped_routes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SavedRoute>, D::Error> {
    capped(d, MAX_ROUTES)
}
fn capped_ops<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SavedOp>, D::Error> {
    capped(d, MAX_OPS)
}
fn capped_params<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<SavedParam>, D::Error> {
    capped(d, MAX_PARAMS_PER_ROUTE)
}
fn capped_types<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u32>, D::Error> {
    capped(d, N_TYPES)
}
