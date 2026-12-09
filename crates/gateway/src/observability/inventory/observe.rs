//! Recording requests: templating one against the spec, counting it, confirming routes on
//! probation, and the shadow, change and zombie alerts.

use std::collections::HashSet;

use super::alert::{Alert, AlertKind, OpUse};
use super::route::{ParamStat, Route, ValueType};
use super::{
    Inventory, MAX_OPS, MAX_PARAM_KEY, MAX_PARAMS, MAX_PARAMS_PER_ROUTE, MAX_TEMPLATE, route_key,
};
use crate::observability::apispec::{ApiSpec, Operation};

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

impl Inventory {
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
}
