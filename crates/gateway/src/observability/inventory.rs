//! API inventory: every route seen, with methods, volume, outcomes, the parameters it
//! carries (with inferred types, never values), whether clients authenticate, and how it
//! compares with the API description (`[api] spec`, see `discovery`).
//!
//! Bounded: at most `MAX_ROUTES` routes, each keyed by a method and a template cut to
//! `MAX_TEMPLATE` bytes (a 64 KB path would otherwise make a ~120 KB key);
//! `MAX_PARAMS_PER_ROUTE` parameters per route and `MAX_PARAMS` in all, each named in at
//! most `MAX_PARAM_KEY` bytes; `MAX_STATUSES` status codes per route; `MAX_OPS` tracked
//! spec operations. The request path doesn't record requests refused by `[protocol]`
//! (see `proxy/mod.rs`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::hardening::classify::{self, Class};
use crate::observability::apispec::ApiSpec;
use crate::util::now_secs;

pub const MAX_ROUTES: usize = 10_000;
/// Longest template kept; longer ones are cut and marked with `…`, so they share an
/// entry with every route that has the same first `MAX_TEMPLATE` bytes.
pub const MAX_TEMPLATE: usize = 512;
/// Longest method kept (methods outside `protocol.allowed_methods` are refused before
/// they reach the inventory, unless `[protocol]` is disabled).
const MAX_METHOD: usize = 32;
pub const MAX_PARAMS_PER_ROUTE: usize = 32;
pub const MAX_PARAMS: usize = 100_000;
/// Longest parameter key (`query:<name>`, `json:<path>`); longer ones are not learned.
pub const MAX_PARAM_KEY: usize = 128;
const MAX_STATUSES: usize = 16;
/// Spec operations whose use is tracked (current and earlier specs).
const MAX_OPS: usize = 20_000;
/// Copied per hold of the lock by [`Inventory::snapshot`].
const SNAPSHOT_CHUNK: usize = 256;
/// Alert lines written per minute at most (alerts beyond are still counted).
const ALERT_LINES_PER_MIN: f64 = 60.0;
/// Format of the persisted inventory (`<persistence.path>.inventory`).
pub(crate) const FORMAT: u32 = 1;

/// What a parameter value looks like. The value itself is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Integer,
    Number,
    Boolean,
    Uuid,
    Email,
    Date,
    DateTime,
    String,
    Null,
    Object,
    Array,
}

pub const N_TYPES: usize = 11;

impl ValueType {
    pub const ALL: [ValueType; N_TYPES] = [
        ValueType::Integer,
        ValueType::Number,
        ValueType::Boolean,
        ValueType::Uuid,
        ValueType::Email,
        ValueType::Date,
        ValueType::DateTime,
        ValueType::String,
        ValueType::Null,
        ValueType::Object,
        ValueType::Array,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ValueType::Integer => "integer",
            ValueType::Number => "number",
            ValueType::Boolean => "boolean",
            ValueType::Uuid => "uuid",
            ValueType::Email => "email",
            ValueType::Date => "date",
            ValueType::DateTime => "date-time",
            ValueType::String => "string",
            ValueType::Null => "null",
            ValueType::Object => "object",
            ValueType::Array => "array",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Auth seen on a route's requests (bit flags; the values are never kept).
pub mod auth {
    pub const BEARER: u8 = 1;
    pub const BASIC: u8 = 2;
    pub const DIGEST: u8 = 4;
    /// `Authorization` with another scheme.
    pub const OTHER: u8 = 8;
    pub const X_API_KEY: u8 = 16;
    pub const API_KEY: u8 = 32;
    pub const X_AUTH_TOKEN: u8 = 64;

    /// The names of the schemes in `flags`.
    pub fn names(flags: u8) -> Vec<&'static str> {
        [
            (BEARER, "bearer"),
            (BASIC, "basic"),
            (DIGEST, "digest"),
            (OTHER, "authorization"),
            (X_API_KEY, "x-api-key"),
            (API_KEY, "api-key"),
            (X_AUTH_TOKEN, "x-auth-token"),
        ]
        .into_iter()
        .filter(|(f, _)| flags & f != 0)
        .map(|(_, n)| n)
        .collect()
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct RouteStat {
    pub requests: u64,
    pub blocked: u64,
    pub statuses: BTreeMap<u16, u64>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Responses of the application itself: not blocked, and not 404, 405, 410, 501, 502
    /// or 504. A route that was never served may not exist (a scanner's probe).
    pub served: u64,
}

/// One parameter of a route: how often each type was seen, and when.
#[derive(Debug, Clone, Default)]
pub struct ParamStat {
    pub types: [u32; N_TYPES],
    /// Requests that carried it.
    pub seen: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

impl ParamStat {
    /// The most frequent type.
    pub fn main_type(&self) -> ValueType {
        let mut best = (ValueType::String, 0);
        for t in ValueType::ALL {
            if self.types[t.index()] > best.1 {
                best = (t, self.types[t.index()]);
            }
        }
        best.0
    }
}

#[derive(Debug, Clone, Default)]
pub struct Route {
    pub stats: RouteStat,
    /// Clean, served requests whose parameters and auth were recorded.
    pub sampled: u64,
    /// Of those, the ones that carried credentials, and which kinds.
    pub auth_with: u64,
    pub auth_schemes: u8,
    /// `query:<name>`, `form:<name>`, `json:<path>` (`user.email`, `items[].sku`).
    pub params: BTreeMap<String, ParamStat>,
    /// A shadow-API alert was raised for it.
    pub shadow_reported: bool,
    /// Sensitive data its sampled responses held (bits of [`Class`]), and how many were
    /// classified (`[api] classify_one_in`).
    pub data_classes: u8,
    pub responses_classified: u64,
    /// The operation documenting it in the spec of this id, if any.
    spec_match: Option<(u64, Option<usize>)>,
}

impl Route {
    /// The index of the operation of `spec` documenting this route.
    pub(crate) fn documented_by(
        &self,
        spec: &ApiSpec,
        method: &str,
        template: &str,
    ) -> Option<usize> {
        match self.spec_match {
            Some((id, i)) if id == spec.id => i,
            _ => spec.find(method, template),
        }
    }
}

/// Use of one spec operation, for zombie detection.
#[derive(Debug, Clone, Default)]
pub(crate) struct OpUse {
    /// When the operation was first seen in a loaded spec.
    pub since: u64,
    pub last_used: Option<u64>,
    /// A zombie alert was raised (cleared by the next use).
    pub zombie: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    /// Served by the application, not in the spec.
    Shadow,
    /// In the spec, unused for `zombie_after_days`.
    Zombie,
    /// A parameter the route didn't have, or the spec doesn't declare.
    Change,
}

impl AlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertKind::Shadow => "shadow",
            AlertKind::Zombie => "zombie",
            AlertKind::Change => "change",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub kind: AlertKind,
    /// `METHOD /template`, or for a zombie `METHOD /spec/path`.
    pub route: String,
    /// Change: the parameter key and its type.
    pub param: Option<(String, ValueType)>,
    /// The documenting spec operation's path (change on a documented route).
    pub spec_path: Option<String>,
    /// Zombie: when it was last used (`None`: never since it was first seen).
    pub last_used: Option<u64>,
    pub unused_days: u64,
    /// Within the alert-line budget (every alert is counted in the metric).
    pub logged: bool,
}

impl Alert {
    fn new(kind: AlertKind, route: String) -> Self {
        Self {
            kind,
            route,
            param: None,
            spec_path: None,
            last_used: None,
            unused_days: 0,
            logged: false,
        }
    }
}

/// One request as the inventory records it.
pub(crate) struct Observation<'a> {
    pub method: &'a str,
    pub template: &'a str,
    pub status: u16,
    pub blocked: bool,
    /// The application answered (see [`RouteStat::served`]).
    pub served: bool,
    /// For clean, served requests: the parameters with their types, and the auth flags.
    pub params: Option<(&'a [(String, ValueType)], u8)>,
    pub now: u64,
}

struct Table {
    routes: HashMap<String, Route>,
    params: usize,
    ops: HashMap<String, OpUse>,
    observing_since: u64,
    alert_tokens: f64,
    alert_refilled: u64,
}

impl Table {
    /// Takes one alert line from the budget.
    fn alert_line(&mut self, now: u64) -> bool {
        let refill = now.saturating_sub(self.alert_refilled) as f64 * ALERT_LINES_PER_MIN / 60.0;
        self.alert_tokens = (self.alert_tokens + refill).min(ALERT_LINES_PER_MIN);
        self.alert_refilled = now;
        if self.alert_tokens >= 1.0 {
            self.alert_tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct Inventory {
    table: Mutex<Table>,
    len: AtomicUsize,
}

impl Default for Inventory {
    fn default() -> Self {
        let now = now_secs();
        Self {
            table: Mutex::new(Table {
                routes: HashMap::new(),
                params: 0,
                ops: HashMap::new(),
                observing_since: now,
                alert_tokens: ALERT_LINES_PER_MIN,
                alert_refilled: now,
            }),
            len: AtomicUsize::new(0),
        }
    }
}

/// `s` cut to at most `max` bytes on a character boundary, marked with `…`.
fn clip(s: &str, max: usize) -> std::borrow::Cow<'_, str> {
    if s.len() <= max {
        return s.into();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end]).into()
}

/// The inventory key of a route.
pub fn route_key(method: &str, template: &str) -> String {
    format!(
        "{} {}",
        clip(method, MAX_METHOD),
        clip(template, MAX_TEMPLATE)
    )
}

impl Inventory {
    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a request without parameters (see `Inventory::observe`).
    pub fn record(&self, method: &str, template: &str, status: u16, blocked: bool) {
        self.observe(
            &Observation {
                method,
                template,
                status,
                blocked,
                served: false,
                params: None,
                now: now_secs(),
            },
            None,
            u64::MAX,
        );
    }

    /// Records one request and returns the alerts it raises: a shadow API (served, not in
    /// `spec`, once per route) and API changes (a parameter new to the route that `spec`
    /// doesn't declare for it, or, where the spec doesn't say, that appears after the
    /// route's first `learn` clean requests; once per parameter).
    pub(crate) fn observe(
        &self,
        o: &Observation<'_>,
        spec: Option<&ApiSpec>,
        learn: u64,
    ) -> Vec<Alert> {
        let key = route_key(o.method, o.template);
        let mut g = self.lock();
        let t = &mut *g;
        if !t.routes.contains_key(&key) && t.routes.len() >= MAX_ROUTES {
            return Vec::new();
        }
        let now = o.now;
        let r = t.routes.entry(key.clone()).or_insert_with(|| Route {
            stats: RouteStat {
                first_seen: now,
                ..Default::default()
            },
            ..Default::default()
        });
        let s = &mut r.stats;
        s.requests += 1;
        s.blocked += o.blocked as u64;
        s.served += o.served as u64;
        s.last_seen = now;
        if s.statuses.len() < MAX_STATUSES || s.statuses.contains_key(&o.status) {
            *s.statuses.entry(o.status).or_default() += 1;
        }
        let mut alerts = Vec::new();
        let op = spec.and_then(|spec| {
            let i = r.documented_by(spec, o.method, o.template);
            r.spec_match = Some((spec.id, i));
            spec.operation(i?)
        });
        let preflight = o.method == "OPTIONS";
        if o.served && !preflight {
            match (spec, op) {
                (_, Some(op)) => {
                    let used = t.ops.len() < MAX_OPS || t.ops.contains_key(&op.key());
                    if used {
                        let u = t.ops.entry(op.key()).or_insert_with(|| OpUse {
                            since: now,
                            ..Default::default()
                        });
                        u.last_used = Some(now);
                        u.zombie = false;
                    }
                }
                (Some(_), None) if !r.shadow_reported => {
                    r.shadow_reported = true;
                    alerts.push(Alert::new(AlertKind::Shadow, key.clone()));
                }
                _ => {}
            }
        }
        if let Some((params, flags)) = o.params {
            r.sampled += 1;
            if flags != 0 {
                r.auth_with += 1;
                r.auth_schemes |= flags;
            }
            let learned = r.sampled > learn;
            for (k, ty) in params {
                if let Some(p) = r.params.get_mut(k) {
                    p.types[ty.index()] = p.types[ty.index()].saturating_add(1);
                    p.seen += 1;
                    p.last_seen = now;
                    continue;
                }
                if k.len() > MAX_PARAM_KEY
                    || r.params.len() >= MAX_PARAMS_PER_ROUTE
                    || t.params >= MAX_PARAMS
                {
                    continue;
                }
                let mut p = ParamStat {
                    seen: 1,
                    first_seen: now,
                    last_seen: now,
                    ..Default::default()
                };
                p.types[ty.index()] = 1;
                r.params.insert(k.clone(), p);
                t.params += 1;
                let report = match op.map(|op| op.declares(k)) {
                    Some(Some(declared)) => !declared,
                    _ => learned,
                };
                if report && !preflight {
                    let mut a = Alert::new(AlertKind::Change, key.clone());
                    a.param = Some((k.clone(), *ty));
                    a.spec_path = op.map(|op| op.path.clone());
                    alerts.push(a);
                }
            }
        }
        for a in &mut alerts {
            a.logged = t.alert_line(now);
        }
        self.len.store(t.routes.len(), Relaxed);
        alerts
    }

    /// Zombie APIs of `spec`: operations unused for `after_secs` (counted from their last
    /// use, or from when they were first seen in a loaded spec), each reported once until
    /// it is used again. Also forgets the operations no longer in `spec`.
    pub(crate) fn zombies(&self, spec: &ApiSpec, now: u64, after_secs: u64) -> Vec<Alert> {
        let mut g = self.lock();
        let t = &mut *g;
        let mut alerts = Vec::new();
        let mut current = HashSet::new();
        for op in spec.operations() {
            let key = op.key();
            if !t.ops.contains_key(&key) {
                if t.ops.len() >= MAX_OPS {
                    continue;
                }
                t.ops.insert(
                    key.clone(),
                    OpUse {
                        since: now,
                        ..Default::default()
                    },
                );
            }
            let u = t.ops.get_mut(&key).expect("just inserted");
            let last = u.last_used.unwrap_or(0).max(u.since);
            if !u.zombie && now >= last.saturating_add(after_secs) {
                u.zombie = true;
                let mut a = Alert::new(AlertKind::Zombie, key.clone());
                a.last_used = u.last_used;
                a.unused_days = (now - last) / 86_400;
                a.spec_path = Some(op.path.clone());
                alerts.push(a);
            }
            current.insert(key);
        }
        t.ops.retain(|k, _| current.contains(k));
        for a in &mut alerts {
            a.logged = t.alert_line(now);
        }
        alerts
    }

    /// Records what a sampled response of `route` held (bits of [`Class`]). A route not
    /// recorded yet is added (its request is recorded right after), unless the table is
    /// full.
    pub(crate) fn label(&self, route: &str, classes: u8) {
        let mut g = self.lock();
        let t = &mut *g;
        if !t.routes.contains_key(route) {
            if t.routes.len() >= MAX_ROUTES {
                return;
            }
            let now = now_secs();
            let stats = RouteStat {
                first_seen: now,
                last_seen: now,
                ..Default::default()
            };
            t.routes.insert(
                route.to_string(),
                Route {
                    stats,
                    ..Default::default()
                },
            );
            self.len.store(t.routes.len(), Relaxed);
        }
        if let Some(r) = t.routes.get_mut(route) {
            r.data_classes |= classes & classify::ALL_BITS;
            r.responses_classified += 1;
        }
    }

    /// The most sensitive kind of data `route` (`METHOD /template`, see [`route_key`]) has
    /// returned in a sampled response: what risk scoring and BOLA detection read.
    pub fn sensitivity(&self, route: &str) -> Option<Class> {
        let g = self.lock();
        Class::most_sensitive(g.routes.get(route).map_or(0, |r| r.data_classes))
    }

    /// [`Inventory::sensitivity`] of the route a request goes to: its method and path (the
    /// query is ignored), templated as discovery does (`/api/cards/7` → `/api/cards/{n}`).
    pub fn sensitivity_of(&self, method: &str, path: &str) -> Option<Class> {
        let template = crate::observability::discovery::template(path);
        self.sensitivity(&route_key(method, &template))
    }

    /// Routes recorded.
    pub fn len(&self) -> usize {
        self.len.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When the inventory started observing (restored from persistence).
    pub fn observing_since(&self) -> u64 {
        self.lock().observing_since
    }

    /// A copy of every route, taken `SNAPSHOT_CHUNK` routes per hold of the lock, so a
    /// scrape or a save never holds up requests for long.
    pub fn snapshot(&self) -> Vec<(String, Route)> {
        let keys: Vec<String> = self.lock().routes.keys().cloned().collect();
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(SNAPSHOT_CHUNK) {
            let g = self.lock();
            out.extend(
                chunk
                    .iter()
                    .filter_map(|k| g.routes.get(k).map(|r| (k.clone(), r.clone()))),
            );
        }
        out
    }

    /// Use of the operations of the spec (see [`Inventory::zombies`]).
    pub(crate) fn operations(&self) -> HashMap<String, OpUse> {
        self.lock().ops.clone()
    }

    /// The `/inventory` document (see [`crate::observability::discovery::inventory_json`]).
    pub fn to_json(&self) -> String {
        crate::observability::discovery::inventory_document(self, None).to_string()
    }

    /// What the state file keeps (see `persistence`).
    pub(crate) fn export(&self) -> Persisted {
        let routes = self
            .snapshot()
            .into_iter()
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

    /// Adds what a state file holds, with every cap re-applied: routes beyond
    /// `MAX_ROUTES`, parameters beyond the caps, keys that are too long and malformed
    /// routes are dropped. Returns `(routes, parameters)` restored.
    pub(crate) fn restore(&self, saved: Persisted) -> (usize, usize) {
        let now = now_secs();
        let mut g = self.lock();
        let t = &mut *g;
        let mut n = (0, 0);
        for s in saved.routes {
            let Some((method, template)) = s.route.split_once(' ') else {
                continue;
            };
            let key = route_key(method, template);
            if t.routes.contains_key(&key) || t.routes.len() >= MAX_ROUTES {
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
            t.routes.insert(key, r);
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
        self.len.store(t.routes.len(), Relaxed);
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
    routes: Vec<SavedRoute>,
    #[serde(default, deserialize_with = "capped_ops")]
    operations: Vec<SavedOp>,
}

#[derive(Serialize, Deserialize)]
struct SavedRoute {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn obs<'a>(method: &'a str, template: &'a str, status: u16) -> Observation<'a> {
        Observation {
            method,
            template,
            status,
            blocked: false,
            served: true,
            params: None,
            now: 1_000_000,
        }
    }

    #[test]
    fn templates_are_capped() {
        let inv = Inventory::default();
        let long = format!("/{}", "{n}a/".repeat(10_000));
        inv.record("GET", &long, 200, false);
        inv.record("GET", &format!("{long}x"), 404, false);
        inv.record("GET", "/api/items/{n}", 200, false);
        inv.record("GET", "/api/items/{n}", 403, true);
        let v: serde_json::Value = serde_json::from_str(&inv.to_json()).unwrap();
        assert_eq!(v["count"], 2, "both long paths share one capped entry");
        let routes = v["routes"].as_array().unwrap();
        for r in routes {
            assert!(r["route"].as_str().unwrap().len() <= 4 + MAX_TEMPLATE + 3);
        }
        let items = routes
            .iter()
            .find(|r| r["route"] == "GET /api/items/{n}")
            .unwrap();
        assert_eq!(items["stats"]["requests"], 2);
        assert_eq!(items["stats"]["blocked"], 1);
        let long = routes
            .iter()
            .find(|r| r["route"].as_str().unwrap().ends_with('…'))
            .unwrap();
        assert_eq!(long["stats"]["requests"], 2);
    }

    #[test]
    fn parameters_are_capped_per_route_and_in_all() {
        let inv = Inventory::default();
        let params: Vec<(String, ValueType)> = (0..100)
            .map(|i| (format!("query:p{i}"), ValueType::Integer))
            .collect();
        let mut o = obs("GET", "/a", 200);
        o.params = Some((&params, 0));
        inv.observe(&o, None, 10);
        let snap = inv.snapshot();
        assert_eq!(snap[0].1.params.len(), MAX_PARAMS_PER_ROUTE);
        // a key that is too long is not learned
        let long = vec![(format!("query:{}", "k".repeat(200)), ValueType::String)];
        let mut o = obs("GET", "/b", 200);
        o.params = Some((&long, 0));
        inv.observe(&o, None, 10);
        let b = inv
            .snapshot()
            .into_iter()
            .find(|(k, _)| k == "GET /b")
            .unwrap();
        assert!(b.1.params.is_empty());
        assert_eq!(b.1.sampled, 1);
        // the global cap
        let inv = Inventory::default();
        let routes = MAX_PARAMS / MAX_PARAMS_PER_ROUTE + 10;
        for i in 0..routes {
            let t = format!("/r{i}");
            let mut o = obs("GET", &t, 200);
            o.params = Some((&params, 0));
            inv.observe(&o, None, 10);
        }
        assert_eq!(inv.lock().params, MAX_PARAMS);
        let total: usize = inv.snapshot().iter().map(|(_, r)| r.params.len()).sum();
        assert_eq!(total, MAX_PARAMS);
    }

    #[test]
    fn types_auth_and_learning() {
        let inv = Inventory::default();
        let req = |page: ValueType, extra: bool, auth: u8| {
            let mut p = vec![("query:page".to_string(), page)];
            if extra {
                p.push(("query:debug".to_string(), ValueType::Boolean));
            }
            let mut o = obs("GET", "/items", 200);
            o.params = Some((&p, auth));
            inv.observe(&o, None, 3)
        };
        assert!(req(ValueType::Integer, false, auth::BEARER).is_empty());
        assert!(req(ValueType::Integer, false, 0).is_empty());
        assert!(req(ValueType::String, false, auth::BEARER).is_empty());
        // the 4th clean request is past the learning period: a new parameter is a change
        let a = req(ValueType::Integer, true, 0);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].kind, AlertKind::Change);
        assert_eq!(a[0].param, Some(("query:debug".into(), ValueType::Boolean)));
        assert!(a[0].logged);
        assert!(
            req(ValueType::Integer, true, 0).is_empty(),
            "once per parameter"
        );
        let (_, r) = &inv.snapshot()[0];
        assert_eq!(
            (r.sampled, r.auth_with, r.auth_schemes),
            (5, 2, auth::BEARER)
        );
        let page = &r.params["query:page"];
        assert_eq!(page.seen, 5);
        assert_eq!(page.main_type(), ValueType::Integer);
        assert_eq!(page.types[ValueType::String.index()], 1);
    }

    #[test]
    fn shadow_and_zombie_against_a_spec() {
        let spec = ApiSpec::from_json_str(
            r#"{"openapi": "3.0.0", "paths": {
                "/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]}},
                "/legacy": {"get": {}}}}"#,
        )
        .unwrap();
        let inv = Inventory::default();
        let day = 86_400;
        // documented and served: no alert, the operation is used
        assert!(
            inv.observe(&obs("GET", "/orders/{n}", 200), Some(&spec), 100)
                .is_empty()
        );
        // a 404 is no evidence the route exists; a served undocumented route is a shadow API
        let mut missing = obs("GET", "/admin/export", 404);
        missing.served = false;
        assert!(inv.observe(&missing, Some(&spec), 100).is_empty());
        let a = inv.observe(&obs("GET", "/admin/export", 200), Some(&spec), 100);
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].kind, a[0].route.as_str()),
            (AlertKind::Shadow, "GET /admin/export")
        );
        assert!(
            inv.observe(&obs("GET", "/admin/export", 200), Some(&spec), 100)
                .is_empty()
        );
        // CORS preflights are never shadow APIs
        assert!(
            inv.observe(&obs("OPTIONS", "/x", 204), Some(&spec), 100)
                .is_empty()
        );
        // without a spec, nothing is a shadow
        assert!(
            inv.observe(&obs("GET", "/other", 200), None, 100)
                .is_empty()
        );

        // zombies: counted from first sight in a spec, or the last use
        let legacy = |z: Vec<Alert>| -> Vec<Alert> {
            z.into_iter().filter(|a| a.route == "GET /legacy").collect()
        };
        let t0 = 1_000_000;
        assert!(inv.zombies(&spec, t0, 30 * day).is_empty());
        let z = legacy(inv.zombies(&spec, t0 + 30 * day, 30 * day));
        assert_eq!(z.len(), 1);
        assert_eq!((z[0].unused_days, z[0].last_used), (30, None));
        assert_eq!(z[0].kind, AlertKind::Zombie);
        assert!(
            legacy(inv.zombies(&spec, t0 + 60 * day, 30 * day)).is_empty(),
            "once"
        );
        // a use clears it; 30 days later it is reported again
        let mut used = obs("GET", "/legacy", 200);
        used.now = t0 + 61 * day;
        inv.observe(&used, Some(&spec), 100);
        assert!(legacy(inv.zombies(&spec, t0 + 62 * day, 30 * day)).is_empty());
        let z = legacy(inv.zombies(&spec, t0 + 91 * day, 30 * day));
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].last_used, Some(t0 + 61 * day));
        // operations that left the spec are forgotten
        let other =
            ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {"/new": {"get": {}}}}"#)
                .unwrap();
        inv.zombies(&other, t0 + 92 * day, 30 * day);
        assert_eq!(inv.operations().len(), 1);
    }

    #[test]
    fn changes_against_the_spec() {
        let spec = ApiSpec::from_json_str(
            r#"{"openapi": "3.0.0", "paths": {"/orders": {
                "get": {"parameters": [{"name": "page", "in": "query"}]},
                "post": {"requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "properties": {"sku": {"type": "string"}, "extra": {"type": "object"}}}}}}}}}}"#,
        )
        .unwrap();
        let inv = Inventory::default();
        let send = |method: &str, p: &[(&str, ValueType)]| {
            let p: Vec<_> = p.iter().map(|(k, t)| (k.to_string(), *t)).collect();
            let mut o = obs(method, "/orders", 200);
            o.params = Some((&p, 0));
            inv.observe(&o, Some(&spec), 1000)
        };
        // the spec is the baseline: an undeclared parameter is reported at once
        assert!(send("GET", &[("query:page", ValueType::Integer)]).is_empty());
        let a = send(
            "GET",
            &[
                ("query:page", ValueType::Integer),
                ("query:admin", ValueType::Boolean),
            ],
        );
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].param.as_ref().unwrap().0, "query:admin");
        assert_eq!(a[0].spec_path.as_deref(), Some("/orders"));
        let a = send(
            "POST",
            &[
                ("json:sku", ValueType::String),
                ("json:role", ValueType::String),
                ("json:extra.x", ValueType::Integer),
            ],
        );
        assert_eq!(a.len(), 1, "a free-form object's fields are fine: {a:?}");
        assert_eq!(a[0].param.as_ref().unwrap().0, "json:role");
    }

    #[test]
    fn labels_and_sensitivity() {
        let inv = Inventory::default();
        assert_eq!(inv.sensitivity_of("GET", "/api/cards/7"), None);
        // a label may arrive before its request is recorded
        inv.label("GET /api/cards/{n}", Class::Email.bit());
        inv.observe(&obs("GET", "/api/cards/{n}", 200), None, 100);
        assert_eq!(inv.sensitivity("GET /api/cards/{n}"), Some(Class::Email));
        inv.label("GET /api/cards/{n}", Class::Card.bit());
        inv.label("GET /api/cards/{n}", 0);
        assert_eq!(
            inv.sensitivity_of("GET", "/api/cards/7?x=1"),
            Some(Class::Card),
            "sticky, most sensitive"
        );
        assert_eq!(
            inv.sensitivity_of("POST", "/api/cards/7"),
            None,
            "per method"
        );
        let (_, r) = &inv.snapshot()[0];
        assert_eq!((r.responses_classified, r.stats.requests), (3, 1));
        assert_eq!(inv.len(), 1);
    }

    #[test]
    fn alert_lines_are_budgeted() {
        let inv = Inventory::default();
        let spec = ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {}}"#).unwrap();
        let mut logged = 0;
        for i in 0..200 {
            let t = format!("/s{i}");
            let a = inv.observe(&obs("GET", &t, 200), Some(&spec), 100);
            assert_eq!(a.len(), 1);
            logged += a[0].logged as usize;
        }
        assert_eq!(logged, ALERT_LINES_PER_MIN as usize);
        let mut later = obs("GET", "/later", 200);
        later.now += 60;
        assert!(inv.observe(&later, Some(&spec), 100)[0].logged, "refilled");
    }

    /// The inventory at its caps with the longest keys: 10 000 routes of 512-byte
    /// templates and 100 000 parameters of 128-byte keys.
    /// `cargo test --release -p pattern-guard-gateway --lib -- --ignored inventory_at_full_caps --nocapture`
    #[test]
    #[ignore]
    #[cfg(target_os = "linux")]
    fn measure_inventory_at_full_caps() {
        let rss = || -> f64 {
            let s = std::fs::read_to_string("/proc/self/status").unwrap();
            let kb: f64 = s
                .lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
                .unwrap();
            kb / 1024.0
        };
        let before = rss();
        let inv = Inventory::default();
        let per_route = MAX_PARAMS / MAX_ROUTES;
        for i in 0..MAX_ROUTES {
            let t = format!("/{i:06}{}", "r".repeat(MAX_TEMPLATE));
            let params: Vec<(String, ValueType)> = (0..per_route)
                .map(|j| {
                    (
                        format!("query:{j:04}{}", "k".repeat(MAX_PARAM_KEY - 12)),
                        ValueType::String,
                    )
                })
                .collect();
            let mut o = obs("GET", &t, 200);
            for s in 0..MAX_STATUSES as u16 {
                o.status = 200 + s;
                inv.observe(&o, None, 10);
            }
            o.params = Some((&params, auth::BEARER));
            inv.observe(&o, None, 10);
        }
        assert_eq!(inv.len(), MAX_ROUTES);
        assert_eq!(inv.lock().params, MAX_PARAMS);
        let grown = rss() - before;
        let t = std::time::Instant::now();
        let saved = serde_json::to_vec(&inv.export()).unwrap();
        println!(
            "inventory at full caps: RSS +{grown:.1} MiB, state file {:.1} MB, export {:.0?}",
            saved.len() as f64 / 1e6,
            t.elapsed()
        );
    }

    #[test]
    fn export_and_restore() {
        let inv = Inventory::default();
        let p = vec![("json:user.email".to_string(), ValueType::Email)];
        let mut o = obs("POST", "/users", 201);
        o.params = Some((&p, auth::BASIC));
        inv.observe(&o, None, 100);
        inv.label("POST /users", Class::Email.bit() | Class::Card.bit());
        let saved = serde_json::to_string(&inv.export()).unwrap();
        let back = Inventory::default();
        let parsed: Persisted = serde_json::from_str(&saved).unwrap();
        assert_eq!(back.restore(parsed), (1, 1));
        let (k, r) = &back.snapshot()[0];
        assert_eq!(k, "POST /users");
        assert_eq!(r.params["json:user.email"].main_type(), ValueType::Email);
        assert_eq!(r.auth_schemes, auth::BASIC);
        assert_eq!(back.len(), 1);
        assert_eq!(back.sensitivity("POST /users"), Some(Class::Card));
        assert_eq!(r.responses_classified, 1);

        // caps are applied again to what a file holds, and junk is dropped
        let mut v: serde_json::Value = serde_json::from_str(&saved).unwrap();
        let route = v["routes"][0].clone();
        let mut many = Vec::new();
        for i in 0..(MAX_ROUTES + 50) {
            let mut r = route.clone();
            r["route"] = format!("GET /r{i}").into();
            many.push(r);
        }
        many.push(serde_json::json!({"route": "no-space"}));
        v["routes"] = many.into();
        v["routes"][0]["params"][0]["key"] = format!("json:{}", "x".repeat(500)).into();
        v["routes"][1]["params"][0]["types"] =
            serde_json::json!([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
        let parsed: Persisted = serde_json::from_value(v).unwrap();
        let back = Inventory::default();
        let (routes, _) = back.restore(parsed);
        assert_eq!(routes, MAX_ROUTES);
        let snap = back.snapshot();
        let r0 = snap.iter().find(|(k, _)| k == "GET /r0").unwrap();
        assert!(r0.1.params.is_empty(), "a key over the cap");
        let r1 = snap.iter().find(|(k, _)| k == "GET /r1").unwrap();
        assert_eq!(r1.1.params.values().next().unwrap().types[10], 11);
    }
}
