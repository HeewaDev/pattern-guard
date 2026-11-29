//! API inventory: every route seen, with methods, volume, outcomes, the parameters it
//! carries (with inferred types, never values), whether clients authenticate, and how it
//! compares with the API description (`[api] spec`, see `discovery`).
//!
//! Two tiers. A route is **confirmed** once it is documented by the spec or evidence for
//! it (see `discovery`) came from `[api] confirm_clients` distinct clients or on as many
//! distinct days (an endpoint only one admin or partner uses); only confirmed
//! routes learn parameters, raise shadow and change alerts, appear in the draft OpenAPI and
//! are persisted. A route that only had evidence so far is on **probation**: counted, and
//! forgotten (least recently seen first) when new ones need the room. Requests that are no
//! evidence (blocked, 404s, 401s, scanner probes) never add a route and never refresh one's
//! place, so they can't push a waiting route out.
//!
//! Bounded: at most `MAX_ROUTES` confirmed and `MAX_PROBATION` probation routes (both
//! least recently seen first out), each keyed by a method and a template cut to
//! `MAX_TEMPLATE` bytes (a 64 KB path would otherwise make a ~120 KB key);
//! `MAX_PARAMS_PER_ROUTE` parameters per route and `MAX_PARAMS` in all, each named in at
//! most `MAX_PARAM_KEY` bytes; `MAX_STATUSES` status codes per route; `MAX_OPS` tracked
//! spec operations; the template collapser's own bounds (`template::Collapse`). The request
//! path doesn't record requests refused by `[protocol]` (see `proxy/mod.rs`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use lru::LruCache;
use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::hardening::classify::{self, Class};
use crate::observability::apispec::{ApiSpec, Operation};
use crate::observability::template::Collapse;
use crate::util::now_secs;

/// Confirmed routes.
pub const MAX_ROUTES: usize = 10_000;
/// Routes on probation.
pub const MAX_PROBATION: usize = 10_000;
/// Most distinct clients a probation route waits for (`[api] confirm_clients`).
pub const MAX_CONFIRM_CLIENTS: usize = 16;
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
/// Format of the persisted inventory (`<persistence.path>.inventory`). 2: confirmed routes
/// only, documented routes templated from their operation.
pub(crate) const FORMAT: u32 = 2;
/// Spec matches of raw paths kept (`(spec id, METHOD path)`), so a request is matched
/// against the spec once per distinct path, not once per request.
const MAX_MATCHES: usize = 4096;
/// Labels kept for routes not recorded yet (a buffered response is classified before its
/// request is recorded); they apply when the route is added, and are otherwise forgotten,
/// least recently labelled first.
const MAX_PENDING_LABELS: usize = 1024;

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
    /// Confirmed (documented, or evidence from enough clients), else on probation.
    pub confirmed: bool,
    /// On probation: the distinct clients evidence came from (hashed, see
    /// `discovery::client_key`), and the distinct days (UTC) it came on, at most
    /// `[api] confirm_clients` each.
    clients: Vec<u64>,
    days: Vec<u32>,
}

impl Route {
    fn new(now: u64) -> Self {
        Self {
            stats: RouteStat {
                first_seen: now,
                last_seen: now,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn count(&mut self, o: &Observation<'_>) {
        let s = &mut self.stats;
        s.requests += 1;
        s.blocked += o.blocked as u64;
        s.served += o.served as u64;
        s.last_seen = o.now;
        if s.statuses.len() < MAX_STATUSES || s.statuses.contains_key(&o.status) {
            *s.statuses.entry(o.status).or_default() += 1;
        }
    }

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
    /// From [`Inventory::prepare`].
    pub template: &'a str,
    pub status: u16,
    pub blocked: bool,
    /// The application answered (see [`RouteStat::served`]).
    pub served: bool,
    /// Evidence the route exists (`discovery::evidence`, from a clean request that isn't a
    /// scanner probe): confirms routes, raises shadow alerts.
    pub evidence: bool,
    /// Evidence for the documented operation (as `evidence`, or a 3xx the operation
    /// documents, see `discovery::record`): it is in use.
    pub used: bool,
    /// The client (`discovery::client_key`).
    pub client: u64,
    /// The index of the operation of the spec passed to [`Inventory::observe`] documenting
    /// the route.
    pub op: Option<usize>,
    /// For evidence: the parameters with their types, and the auth flags.
    pub params: Option<(&'a [(String, ValueType)], u8)>,
    pub now: u64,
}

/// What `[api]` sets for learning.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Learning {
    /// `learn_requests`: clean requests before a new parameter is a change.
    pub requests: u64,
    /// `confirm_clients`: distinct clients, or distinct days, that confirm an undocumented
    /// route.
    pub clients: usize,
}

struct Table {
    /// Confirmed routes, least recently seen first out.
    routes: LruCache<String, Route>,
    /// Routes on probation, least recently seen first out.
    probation: LruCache<String, Route>,
    /// Parameters of the confirmed routes.
    params: usize,
    ops: HashMap<String, OpUse>,
    collapse: Collapse,
    /// Spec matches of raw paths (see `MAX_MATCHES`).
    matches: LruCache<(u64, String), Option<usize>>,
    /// Labels of routes not recorded yet: (classes, responses classified).
    pending: LruCache<String, (u8, u64)>,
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

    /// Marks a spec operation as used at `now`.
    fn use_op(&mut self, op: &Operation, now: u64) {
        let key = op.key();
        if self.ops.len() < MAX_OPS || self.ops.contains_key(&key) {
            let u = self.ops.entry(key).or_insert_with(|| OpUse {
                since: now,
                ..Default::default()
            });
            u.last_used = Some(now);
            u.zombie = false;
        }
    }

    /// Adds a confirmed route, making room by dropping the least recently seen one, and
    /// teaches the collapser its template (unless `learn` is false: a restore teaches it
    /// in its own order). A route whose segment fills its parent (the child that made it
    /// more than the collapser keeps) is stored under the collapsed template it will be
    /// seen under from now on, so its name isn't kept. Returns the key it is stored under.
    fn confirm(&mut self, key: String, mut r: Route, learn: bool) -> String {
        let mut key = key;
        if let Some((method, template)) = key.split_once(' ') {
            if learn {
                self.collapse.remember(template);
            }
            let collapsed = self.collapse.apply(template);
            if collapsed != template {
                key = route_key(method, &collapsed);
            }
        }
        r.confirmed = true;
        r.clients = Vec::new();
        r.days = Vec::new();
        if let Some(existing) = self.routes.get_mut(&key) {
            // the collapsed route exists already: this one's traffic joins it
            existing.stats.requests = existing.stats.requests.saturating_add(r.stats.requests);
            self.params -= r.params.len().min(self.params);
            return key;
        }
        if let Some((_, old)) = self.routes.push(key.clone(), r) {
            self.params -= old.params.len().min(self.params);
        }
        key
    }
}

pub struct Inventory {
    table: Mutex<Table>,
    len: AtomicUsize,
    probation_len: AtomicUsize,
}

impl Default for Inventory {
    fn default() -> Self {
        let now = now_secs();
        let cap = |n: usize| NonZeroUsize::new(n).expect("non-zero");
        Self {
            table: Mutex::new(Table {
                routes: LruCache::new(cap(MAX_ROUTES)),
                probation: LruCache::new(cap(MAX_PROBATION)),
                params: 0,
                ops: HashMap::new(),
                collapse: Collapse::default(),
                matches: LruCache::new(cap(MAX_MATCHES)),
                pending: LruCache::new(cap(MAX_PENDING_LABELS)),
                observing_since: now,
                alert_tokens: ALERT_LINES_PER_MIN,
                alert_refilled: now,
            }),
            len: AtomicUsize::new(0),
            probation_len: AtomicUsize::new(0),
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

    fn update_len(&self, t: &Table) {
        self.len.store(t.routes.len(), Relaxed);
        self.probation_len.store(t.probation.len(), Relaxed);
    }

    /// The template of a request and the operation of `spec` documenting it. A documented
    /// request (its raw path matched against the spec, so `/api/getS3PresignedURL` finds
    /// its operation before it could look like a token) is templated from its operation
    /// ([`ApiSpec::template_of`]: parameters become placeholders, documented literals stay
    /// and are never collapsed). Any other request gets `discovery::template` with the
    /// literal segments the collapser no longer keeps as `{param}`. The spec match runs
    /// outside the lock, once per distinct path (`MAX_MATCHES` cached).
    pub(crate) fn prepare(
        &self,
        method: &str,
        path_q: &str,
        spec: Option<&ApiSpec>,
    ) -> (String, Option<usize>) {
        let path = path_q.split(['?', '#']).next().unwrap_or("");
        let raw = crate::observability::discovery::template(path);
        let op = spec.and_then(|spec| {
            if path.len() > MAX_TEMPLATE {
                return None;
            }
            let key = (spec.id, route_key(method, path));
            if let Some(m) = self.lock().matches.get(&key) {
                return *m;
            }
            let m = spec.find(method, path);
            self.lock().matches.put(key, m);
            m
        });
        if let (Some(spec), Some(i)) = (spec, op) {
            if let Some(t) = spec.template_of(i, path, &raw) {
                return (t, Some(i));
            }
        }
        let template = self.lock().collapse.apply(&raw);
        (template, op)
    }

    /// The inventory key (`METHOD /template`) of a request: its method and path (the query
    /// is ignored), templated as discovery does against `spec` (`GET /api/cards/7` →
    /// `GET /api/cards/{n}`; pass the spec `discovery::record` uses, `Compiled::api_spec`).
    pub fn route_of(&self, method: &str, path: &str, spec: Option<&ApiSpec>) -> String {
        route_key(method, &self.prepare(method, path, spec).0)
    }

    /// Records one request and returns the alerts it raises. A route on probation is
    /// confirmed by evidence when `spec` documents it or once evidence came from
    /// `learn.clients` distinct clients or on as many distinct days (UTC). On a confirmed
    /// route: a shadow API (evidence, not
    /// in `spec`, once per route) and API changes (a parameter new to the route that `spec`
    /// doesn't declare for it, or, where the spec doesn't say, that appears after the
    /// route's first `learn.requests` evidence requests; once per parameter).
    pub(crate) fn observe(
        &self,
        o: &Observation<'_>,
        spec: Option<&ApiSpec>,
        learn: Learning,
    ) -> Vec<Alert> {
        let mut key = route_key(o.method, o.template);
        let op = spec.and_then(|s| o.op.and_then(|i| s.operation(i)));
        let now = o.now;
        let mut g = self.lock();
        let t = &mut *g;
        let mut alerts = Vec::new();
        if let (true, Some(op)) = (o.used, op) {
            t.use_op(op, now);
        }
        let spec_match = spec.map(|s| (s.id, o.op));
        // only evidence refreshes a route's place: junk can't push a waiting route out
        let r = if t.routes.contains(&key) {
            let r = if o.evidence {
                t.routes.get_mut(&key)
            } else {
                t.routes.peek_mut(&key)
            }
            .expect("confirmed");
            r.count(o);
            r.spec_match = spec_match.or(r.spec_match);
            r
        } else {
            if !t.probation.contains(&key) {
                if !o.evidence {
                    // no evidence, no route: blocked requests, 404s and probes add nothing
                    self.update_len(t);
                    return alerts;
                }
                let mut r = Route::new(now);
                if let Some((classes, n)) = t.pending.pop(&key) {
                    r.data_classes = classes;
                    r.responses_classified = n;
                }
                t.probation.push(key.clone(), r);
            }
            let r = if o.evidence {
                t.probation.get_mut(&key)
            } else {
                t.probation.peek_mut(&key)
            }
            .expect("on probation");
            r.count(o);
            r.spec_match = spec_match.or(r.spec_match);
            let day = (o.now / 86_400) as u32;
            if o.evidence {
                if !r.clients.contains(&o.client) && r.clients.len() < learn.clients {
                    r.clients.push(o.client);
                }
                if !r.days.contains(&day) && r.days.len() < learn.clients {
                    r.days.push(day);
                }
            }
            let enough = learn.clients.max(1);
            if !(o.evidence
                && (op.is_some() || r.clients.len() >= enough || r.days.len() >= enough))
            {
                self.update_len(t);
                return alerts;
            }
            let r = t.probation.pop(&key).expect("on probation");
            // stored under its collapsed template when its segment filled the parent
            key = t.confirm(key.clone(), r, true);
            t.routes.get_mut(&key).expect("just confirmed")
        };
        if o.evidence && spec.is_some() && op.is_none() && !r.shadow_reported {
            r.shadow_reported = true;
            alerts.push(Alert::new(AlertKind::Shadow, key.clone()));
        }
        if let Some((params, flags)) = o.params {
            r.sampled += 1;
            if flags != 0 {
                r.auth_with += 1;
                r.auth_schemes |= flags;
            }
            let learned = r.sampled > learn.requests;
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
                if report {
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
        self.update_len(t);
        alerts
    }

    /// Marks a documented operation as used at `now` (a request that skipped inspection,
    /// see `discovery::record_trusted`).
    pub(crate) fn mark_used(&self, op: &Operation, now: u64) {
        self.lock().use_op(op, now);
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

    /// Records what a sampled response of `route` held (bits of [`Class`]). A label never
    /// adds a route, so sampled 404 pages can't fill probation: for a route not recorded
    /// yet (a buffered response is classified before its request is recorded) it waits
    /// among `MAX_PENDING_LABELS` and applies when evidence adds the route.
    pub(crate) fn label(&self, route: &str, classes: u8) {
        let mut g = self.lock();
        let t = &mut *g;
        let classes = classes & classify::ALL_BITS;
        if !t.routes.contains(route) && !t.probation.contains(route) {
            match t.pending.get_mut(route) {
                Some((bits, n)) => {
                    *bits |= classes;
                    *n += 1;
                }
                None => {
                    t.pending.put(route.to_string(), (classes, 1));
                }
            }
            return;
        }
        let r = match t.routes.peek_mut(route) {
            Some(r) => Some(r),
            None => t.probation.peek_mut(route),
        };
        if let Some(r) = r {
            r.data_classes |= classes & classify::ALL_BITS;
            r.responses_classified += 1;
        }
    }

    /// The most sensitive kind of data `route` (`METHOD /template`, see
    /// [`Inventory::route_of`]) has returned in a sampled response: what risk scoring and
    /// BOLA detection read. Routes on probation count too (their labels come from the
    /// application's responses, which a scanner can't make up).
    pub fn sensitivity(&self, route: &str) -> Option<Class> {
        let g = self.lock();
        let bits = g
            .routes
            .peek(route)
            .or_else(|| g.probation.peek(route))
            .map_or(0, |r| r.data_classes);
        Class::most_sensitive(bits)
    }

    /// [`Inventory::sensitivity`] of the route a request goes to: its method and path (the
    /// query is ignored), templated as discovery does against `spec` (`/api/cards/7` →
    /// `/api/cards/{n}`, see [`Inventory::route_of`]).
    pub fn sensitivity_of(
        &self,
        method: &str,
        path: &str,
        spec: Option<&ApiSpec>,
    ) -> Option<Class> {
        self.sensitivity(&self.route_of(method, path, spec))
    }

    /// The parameter `name` (`id`, the part after `query:`, `form:` or `json:`) of `route`
    /// (`METHOD /template`): its usual type, when at least `min_seen` clean requests
    /// carried it and nearly all (95 %) with that type. Confirmed routes only.
    pub fn usual_type(&self, route: &str, name: &str, min_seen: u64) -> Option<ValueType> {
        let g = self.lock();
        let r = g.routes.peek(route)?;
        r.params
            .iter()
            .filter(|(k, _)| k.split_once(':').is_some_and(|(_, n)| n == name))
            .find_map(|(_, p)| {
                let t = p.main_type();
                let n = p.types[t.index()];
                let total: u32 = p.types.iter().sum();
                (u64::from(total) >= min_seen && f64::from(n) >= 0.95 * f64::from(total))
                    .then_some(t)
            })
    }

    /// Confirmed routes.
    pub fn len(&self) -> usize {
        self.len.load(Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Routes on probation.
    pub fn probation_len(&self) -> usize {
        self.probation_len.load(Relaxed)
    }

    /// When the inventory started observing (restored from persistence).
    pub fn observing_since(&self) -> u64 {
        self.lock().observing_since
    }

    /// A copy of every route, confirmed ones first ([`Route::confirmed`]), taken
    /// `SNAPSHOT_CHUNK` routes per hold of the lock, so a scrape or a save never holds up
    /// requests for long.
    pub fn snapshot(&self) -> Vec<(String, Route)> {
        let keys: Vec<(String, bool)> = {
            let g = self.lock();
            (g.routes.iter().map(|(k, _)| (k.clone(), true)))
                .chain(g.probation.iter().map(|(k, _)| (k.clone(), false)))
                .collect()
        };
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(SNAPSHOT_CHUNK) {
            let g = self.lock();
            out.extend(chunk.iter().filter_map(|(k, confirmed)| {
                let r = if *confirmed {
                    g.routes.peek(k)
                } else {
                    g.probation.peek(k)
                };
                r.map(|r| (k.clone(), r.clone()))
            }));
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

    /// Confirms `METHOD template` as evidence from enough clients would (tests).
    #[cfg(test)]
    pub(crate) fn confirm_for_test(&self, method: &str, template: &str) {
        let mut o = evidence_for_test(method, template, 200);
        o.now = now_secs();
        for client in 0..MAX_CONFIRM_CLIENTS as u64 {
            o.client = client;
            self.observe(&o, None, LEARN_FOR_TEST);
        }
    }
}

/// What tests learn with: 100 requests, 3 clients.
#[cfg(test)]
pub(crate) const LEARN_FOR_TEST: Learning = Learning {
    requests: 100,
    clients: 3,
};

/// An evidence request from client 1 (tests).
#[cfg(test)]
pub(crate) fn evidence_for_test<'a>(
    method: &'a str,
    template: &'a str,
    status: u16,
) -> Observation<'a> {
    Observation {
        method,
        template,
        status,
        blocked: false,
        served: true,
        evidence: true,
        used: true,
        client: 1,
        op: None,
        params: None,
        now: 1_000_000,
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
        evidence_for_test(method, template, status)
    }

    /// One client is enough in most tests.
    const ONE: Learning = Learning {
        requests: 100,
        clients: 1,
    };

    fn learn(requests: u64) -> Learning {
        Learning {
            requests,
            clients: 1,
        }
    }

    /// `o` from the `n` clients `0..n`.
    fn from_clients(inv: &Inventory, o: &mut Observation<'_>, n: u64, spec: Option<&ApiSpec>) {
        for c in 0..n {
            o.client = c;
            inv.observe(o, spec, LEARN_FOR_TEST);
        }
    }

    #[test]
    fn templates_are_capped() {
        let inv = Inventory::default();
        let long = format!("/{}", "{n}a/".repeat(10_000));
        let longer = format!("{long}x");
        inv.observe(&obs("GET", &long, 200), None, ONE);
        inv.observe(&obs("GET", &longer, 200), None, ONE);
        inv.observe(&obs("GET", "/api/items/{n}", 200), None, ONE);
        let mut blocked = obs("GET", "/api/items/{n}", 403);
        (blocked.blocked, blocked.evidence, blocked.used) = (true, false, false);
        inv.observe(&blocked, None, ONE);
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
        inv.observe(&o, None, learn(10));
        let snap = inv.snapshot();
        assert_eq!(snap[0].1.params.len(), MAX_PARAMS_PER_ROUTE);
        // a key that is too long is not learned
        let long = vec![(format!("query:{}", "k".repeat(200)), ValueType::String)];
        let mut o = obs("GET", "/b", 200);
        o.params = Some((&long, 0));
        inv.observe(&o, None, learn(10));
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
            // under parents of at most 64 children, so none is collapsed
            let t = format!("/a{}/b{}", i / 64, i % 64);
            let mut o = obs("GET", &t, 200);
            o.params = Some((&params, 0));
            inv.observe(&o, None, learn(10));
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
            inv.observe(&o, None, learn(3))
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

    /// `o` against `spec`, matched the way `discovery::record` does it.
    fn against(
        inv: &Inventory,
        o: &mut Observation<'_>,
        spec: &ApiSpec,
        learn: Learning,
    ) -> Vec<Alert> {
        o.op = spec.find(o.method, o.template);
        inv.observe(o, Some(spec), learn)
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
        // documented, evidence: confirmed at once, no alert, the operation is used
        assert!(against(&inv, &mut obs("GET", "/orders/{n}", 200), &spec, ONE).is_empty());
        assert_eq!(inv.len(), 1);
        // no evidence (a 404, a 401, a request that isn't clean) is never a shadow API
        for (status, evidence) in [(404, false), (401, false), (200, false)] {
            let mut o = obs("GET", "/admin/export", status);
            o.evidence = evidence;
            o.served = status != 404;
            assert!(against(&inv, &mut o, &spec, ONE).is_empty());
        }
        assert_eq!(
            (inv.len(), inv.probation_len()),
            (1, 0),
            "no evidence, no route"
        );
        let a = against(&inv, &mut obs("GET", "/admin/export", 200), &spec, ONE);
        assert_eq!(a.len(), 1);
        assert_eq!(
            (a[0].kind, a[0].route.as_str()),
            (AlertKind::Shadow, "GET /admin/export")
        );
        assert!(against(&inv, &mut obs("GET", "/admin/export", 200), &spec, ONE).is_empty());
        let (_, r) = inv
            .snapshot()
            .into_iter()
            .find(|(k, _)| k == "GET /admin/export")
            .unwrap();
        assert_eq!(
            (r.confirmed, r.stats.requests),
            (true, 2),
            "counted from its first evidence"
        );
        // without a spec, nothing is a shadow
        assert!(
            inv.observe(&obs("GET", "/other", 200), None, ONE)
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
        // traffic that isn't clean (an attack) doesn't count as a use
        let mut attack = obs("GET", "/legacy", 200);
        attack.now = t0 + 61 * day;
        (attack.evidence, attack.used) = (false, false);
        against(&inv, &mut attack, &spec, ONE);
        assert!(inv.operations()["GET /legacy"].last_used.is_none());
        // a use clears it; 30 days later it is reported again
        let mut used = obs("GET", "/legacy", 200);
        used.now = t0 + 61 * day;
        against(&inv, &mut used, &spec, ONE);
        assert!(legacy(inv.zombies(&spec, t0 + 62 * day, 30 * day)).is_empty());
        let z = legacy(inv.zombies(&spec, t0 + 91 * day, 30 * day));
        assert_eq!(z.len(), 1);
        assert_eq!(z[0].last_used, Some(t0 + 61 * day));
        // a trusted request (the allow list) marks the operation as used, nothing else
        let routes = inv.len() + inv.probation_len();
        let op = spec
            .operations()
            .iter()
            .find(|o| o.path == "/legacy")
            .unwrap();
        inv.mark_used(op, t0 + 92 * day);
        assert_eq!(
            inv.operations()["GET /legacy"].last_used,
            Some(t0 + 92 * day)
        );
        assert_eq!(inv.len() + inv.probation_len(), routes);
        // operations that left the spec are forgotten
        let other =
            ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {"/new": {"get": {}}}}"#)
                .unwrap();
        inv.zombies(&other, t0 + 92 * day, 30 * day);
        assert_eq!(inv.operations().len(), 1);
    }

    #[test]
    fn undocumented_routes_need_evidence_from_enough_clients() {
        let spec = ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {}}"#).unwrap();
        let inv = Inventory::default();
        let p = vec![("query:page".to_string(), ValueType::Integer)];
        let mut o = obs("GET", "/admin/export", 200);
        o.params = Some((&p, 0));
        // one client, however often: on probation, no alert, nothing learned
        for _ in 0..10 {
            assert!(against(&inv, &mut o, &spec, LEARN_FOR_TEST).is_empty());
        }
        o.client = 2;
        assert!(against(&inv, &mut o, &spec, LEARN_FOR_TEST).is_empty());
        let (_, r) = &inv.snapshot()[0];
        assert!(!r.confirmed && r.params.is_empty() && r.sampled == 0);
        assert!(
            inv.export().routes.is_empty(),
            "probation is never persisted"
        );
        assert!(draft(&inv).is_empty(), "nor exported");
        // the third distinct client confirms it: a shadow API, and it learns
        o.client = 3;
        let a = against(&inv, &mut o, &spec, LEARN_FOR_TEST);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].kind, AlertKind::Shadow);
        let (_, r) = &inv.snapshot()[0];
        assert!(r.confirmed && r.params.contains_key("query:page"));
        assert_eq!(r.stats.requests, 12);
        assert_eq!(inv.export().routes.len(), 1);
        assert_eq!(draft(&inv), ["/admin/export"]);
        // one client is enough when it comes back on three different days (an admin)
        let inv = Inventory::default();
        let mut o = obs("GET", "/internal/debug", 200);
        for day in 0..3 {
            o.now = 1_000_000 + day * 86_400;
            let a = against(&inv, &mut o, &spec, LEARN_FOR_TEST);
            assert_eq!(a.len(), (day == 2) as usize, "day {day}");
        }
        // but not on one day, however often
        let inv = Inventory::default();
        let mut o = obs("GET", "/internal/debug", 200);
        for i in 0..100 {
            o.now = 1_000_000 + i * 60;
            assert!(against(&inv, &mut o, &spec, LEARN_FOR_TEST).is_empty());
        }
    }

    fn draft(inv: &Inventory) -> Vec<String> {
        let d = crate::observability::discovery::draft_document(&inv.snapshot(), None, 0);
        d["paths"].as_object().unwrap().keys().cloned().collect()
    }

    #[test]
    fn junk_routes_never_keep_new_routes_out() {
        let inv = Inventory::default();
        // a route waiting for its second and third client
        let mut waiting = obs("GET", "/api/partner/sync", 200);
        from_clients(&inv, &mut waiting, 1, None);
        // a scanner: far more probes than probation holds, none of them evidence, and
        // requests to the waiting route that are no evidence either
        for i in 0..(MAX_PROBATION + MAX_ROUTES) {
            let t = format!("/probe{i}");
            let mut o = obs("GET", &t, 404);
            (o.evidence, o.used, o.served) = (false, false, false);
            inv.observe(&o, None, LEARN_FOR_TEST);
            let mut o = obs("GET", "/api/partner/sync", 401);
            (o.evidence, o.used) = (false, false);
            inv.observe(&o, None, LEARN_FOR_TEST);
        }
        assert_eq!(
            (inv.len(), inv.probation_len()),
            (0, 1),
            "junk adds no route and evicts none"
        );
        // the waiting route keeps its progress: two more clients confirm it
        waiting.client = 7;
        inv.observe(&waiting, None, LEARN_FOR_TEST);
        waiting.client = 8;
        inv.observe(&waiting, None, LEARN_FOR_TEST);
        assert_eq!(inv.len(), 1);
        // a new real route is still confirmed, learns and gets labels
        let p = vec![("query:q".to_string(), ValueType::String)];
        let mut o = obs("GET", "/api/search", 200);
        o.params = Some((&p, 0));
        from_clients(&inv, &mut o, 3, None);
        inv.label("GET /api/search", Class::Email.bit());
        assert_eq!(inv.len(), 2);
        assert_eq!(inv.sensitivity("GET /api/search"), Some(Class::Email));
        let snap = inv.snapshot();
        let (_, r) = snap.iter().find(|(k, _)| k == "GET /api/search").unwrap();
        assert!(r.confirmed && r.params.contains_key("query:q"));
        assert!(snap.len() <= MAX_ROUTES + MAX_PROBATION);
        // confirmed routes are bounded too: the least recently seen one makes room
        let inv = Inventory::default();
        let params = vec![("query:a".to_string(), ValueType::Integer)];
        let route = |i: usize| format!("/a{}/b{}/c{}", i / 4096, (i / 64) % 64, i % 64);
        for i in 0..(MAX_ROUTES + 5) {
            let t = route(i);
            let mut o = obs("GET", &t, 200);
            o.params = Some((&params, 0));
            inv.observe(&o, None, ONE);
        }
        assert_eq!(inv.len(), MAX_ROUTES);
        assert_eq!(
            inv.lock().params,
            MAX_ROUTES,
            "evicted routes give their parameters back"
        );
        let first = format!("GET {}", route(0));
        assert!(!inv.snapshot().iter().any(|(k, _)| *k == first));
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
            against(&inv, &mut o, &spec, learn(1000))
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
        assert_eq!(inv.sensitivity_of("GET", "/api/cards/7", None), None);
        // a label never adds a route (sampled 404 pages can't fill probation); one that
        // arrives before its request is recorded applies when evidence adds the route
        inv.label("GET /api/cards/{n}", Class::Email.bit());
        assert_eq!((inv.len(), inv.probation_len()), (0, 0));
        assert_eq!(inv.sensitivity("GET /api/cards/{n}"), None);
        for i in 0..2 * MAX_PENDING_LABELS {
            inv.label(&format!("GET /missing/{i}"), Class::Card.bit());
        }
        assert_eq!(inv.lock().pending.len(), MAX_PENDING_LABELS, "bounded");
        inv.label("GET /api/cards/{n}", Class::Email.bit());
        inv.observe(&obs("GET", "/api/cards/{n}", 200), None, LEARN_FOR_TEST);
        assert_eq!(inv.sensitivity("GET /api/cards/{n}"), Some(Class::Email));
        inv.label("GET /api/cards/{n}", Class::Card.bit());
        inv.label("GET /api/cards/{n}", 0);
        assert_eq!(
            inv.sensitivity_of("GET", "/api/cards/7?x=1", None),
            Some(Class::Card),
            "sticky, most sensitive"
        );
        assert_eq!(
            inv.sensitivity_of("POST", "/api/cards/7", None),
            None,
            "per method"
        );
        let (_, r) = &inv.snapshot()[0];
        assert_eq!((r.responses_classified, r.stats.requests), (3, 1));
        assert_eq!((inv.len(), inv.probation_len()), (0, 1));
        // labels move with the route when it is confirmed
        let mut o = obs("GET", "/api/cards/{n}", 200);
        from_clients(&inv, &mut o, 3, None);
        assert_eq!((inv.len(), inv.probation_len()), (1, 0));
        assert_eq!(
            inv.sensitivity_of("GET", "/api/cards/8", None),
            Some(Class::Card)
        );
        // the route of a request uses the same templates as discovery
        assert_eq!(
            inv.route_of("GET", "/s/V1StGXR8_Z5jdHi6B-myT?x=1", None),
            "GET /s/{token}"
        );
    }

    #[test]
    fn documented_routes_are_templated_from_their_operation() {
        use crate::observability::template::MAX_CHILDREN;
        let spec = ApiSpec::from_json_str(
            r#"{"openapi": "3.0.0", "paths": {
                "/users/{username}": {"get": {}},
                "/users/search": {"get": {}},
                "/files/{name}.json": {"get": {}},
                "/api/getS3PresignedURL": {"post": {}},
                "/api/listEC2InstancesByID": {"post": {}}}}"#,
        )
        .unwrap();
        let op = |i: Option<usize>| i.map(|i| spec.operation(i).unwrap().path.clone());
        let inv = Inventory::default();
        // a documented parameter never keeps the value, and one request confirms the
        // route, not the value
        for i in 0..=MAX_CHILDREN {
            let (t, o) = inv.prepare("GET", &format!("/users/user-{i}"), Some(&spec));
            assert_eq!(t, "/users/{param}");
            assert_eq!(op(o).as_deref(), Some("/users/{username}"));
            let mut ob = obs("GET", &t, 200);
            ob.op = o;
            inv.observe(&ob, Some(&spec), LEARN_FOR_TEST);
        }
        assert_eq!(inv.len(), 1, "one route for every profile");
        // a documented literal next to it stays itself: no false zombie, no change alert
        let (t, o) = inv.prepare("GET", "/users/search?q=x", Some(&spec));
        assert_eq!(t, "/users/search");
        assert_eq!(op(o).as_deref(), Some("/users/search"));
        // mixed segments keep their text
        assert_eq!(
            inv.prepare("GET", "/files/report-2026.json", Some(&spec)).0,
            "/files/{param}.json"
        );
        // operation names that look generated are matched before they could be taken for
        // a token, so two documented operations stay two
        let (a, oa) = inv.prepare("POST", "/api/getS3PresignedURL", Some(&spec));
        let (b, ob) = inv.prepare("POST", "/api/listEC2InstancesByID", Some(&spec));
        assert_eq!(
            (a.as_str(), b.as_str()),
            ("/api/getS3PresignedURL", "/api/listEC2InstancesByID")
        );
        assert_ne!(oa, ob);
        // without a spec they are values
        assert_eq!(
            inv.prepare("POST", "/api/getS3PresignedURL", None).0,
            "/api/{token}"
        );
        // the match is cached per path
        assert!(inv.lock().matches.len() >= 3);
    }

    #[test]
    fn a_restart_keeps_the_kept_children_and_the_lru_order() {
        use crate::observability::template::MAX_CHILDREN;
        let inv = Inventory::default();
        let mut o = obs("GET", "/users/search", 200);
        o.now = 1_000;
        from_clients(&inv, &mut o, 3, None);
        // more users than the parent keeps, all used after `search`
        for i in 0..=MAX_CHILDREN {
            let t = format!("/users/u-{}", "x".repeat(i + 1));
            let mut o = obs("GET", &t, 200);
            o.now = 2_000 + i as u64;
            from_clients(&inv, &mut o, 3, None);
        }
        assert_eq!(inv.prepare("GET", "/users/search", None).0, "/users/search");
        // the child that filled the parent is stored collapsed, not under its name
        let keys: Vec<String> = inv.snapshot().into_iter().map(|(k, _)| k).collect();
        assert!(keys.contains(&"GET /users/{param}".to_string()), "{keys:?}");
        assert!(
            !keys
                .iter()
                .any(|k| k.ends_with(&"x".repeat(MAX_CHILDREN + 1)))
        );
        let back = Inventory::default();
        back.restore(inv.export());
        // `search` was kept first, so it is kept after the restart too
        assert_eq!(
            back.prepare("GET", "/users/search", None).0,
            "/users/search"
        );
        assert_eq!(back.prepare("GET", "/users/zed", None).0, "/users/{param}");
        // and the most recently seen route is still the most recently seen
        let first = |i: &Inventory| i.snapshot().into_iter().next().map(|(k, _)| k);
        assert_eq!(first(&back), first(&inv));
    }

    #[test]
    fn many_literal_children_share_one_route() {
        use crate::observability::template::MAX_CHILDREN;
        let name = |i: usize| -> String {
            (0..3)
                .map(|k| (b'a' + ((i / 26usize.pow(k)) % 26) as u8) as char)
                .collect()
        };
        // popular profiles: each confirmed by three clients, until the parent is full
        let inv = Inventory::default();
        for i in 0..=MAX_CHILDREN {
            let (t, _) = inv.prepare("GET", &format!("/users/{}", name(i)), None);
            assert_eq!(t, format!("/users/{}", name(i)));
            from_clients(&inv, &mut obs("GET", &t, 200), 3, None);
        }
        let (t, _) = inv.prepare("GET", "/users/newcomer", None);
        assert_eq!(t, "/users/{param}");
        assert_eq!(
            inv.prepare("GET", "/users/aaa", None).0,
            "/users/aaa",
            "kept"
        );
        // a scanner's probes stay on probation and teach nothing
        let inv = Inventory::default();
        for i in 0..200 {
            let (t, _) = inv.prepare("GET", &format!("/p/{}", name(i)), None);
            inv.observe(&obs("GET", &t, 200), None, LEARN_FOR_TEST);
        }
        assert_eq!(inv.prepare("GET", "/p/real", None).0, "/p/real");
        // a restored inventory keeps the collapsed shape
        let inv = Inventory::default();
        inv.confirm_for_test("GET", "/users/{param}");
        let saved = inv.export();
        let back = Inventory::default();
        back.restore(saved);
        assert_eq!(
            back.route_of("GET", "/users/bob", None),
            "GET /users/{param}"
        );
    }

    #[test]
    fn alert_lines_are_budgeted() {
        let inv = Inventory::default();
        let spec = ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {}}"#).unwrap();
        let mut logged = 0;
        for i in 0..200 {
            let t = format!("/s{}/x{}", i / 50, i % 50);
            let a = against(&inv, &mut obs("GET", &t, 200), &spec, ONE);
            assert_eq!(a.len(), 1);
            logged += a[0].logged as usize;
        }
        assert_eq!(logged, ALERT_LINES_PER_MIN as usize);
        let mut later = obs("GET", "/later", 200);
        later.now += 60;
        assert!(against(&inv, &mut later, &spec, ONE)[0].logged, "refilled");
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
                inv.observe(&o, None, learn(10));
            }
            o.params = Some((&params, auth::BEARER));
            inv.observe(&o, None, learn(10));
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
        inv.observe(&o, None, ONE);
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
