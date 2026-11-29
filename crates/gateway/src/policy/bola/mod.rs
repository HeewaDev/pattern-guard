//! Broken object level authorization (`[bola]`): a verified user reading or changing
//! objects that aren't theirs, detected at the gateway without knowing the
//! application's data model.
//!
//! * **Identity** comes from `[identity]` (a verified JWT); requests without one are not
//!   judged here.
//! * **Objects** are the template parameter of a configured endpoint
//!   (`/api/orders/{id}`). A value made of lower-case letters, `-` and `_` only (`me`,
//!   `featured`, a slug) names a route, not an object, and is not judged.
//! * **Ownership** is learned, per resource namespace (`names.rs`): the ids in a user's
//!   own successful JSON responses (lists, searches, creates, the objects themselves)
//!   that the answer names as the endpoint's resource (`order_id`, `"orders": [{"id":
//!   …}]`, or a bare `id` in an answer to the endpoint's own routes), and the `Location`
//!   of what they created (`learn.rs`). Ids of other resources (a product catalog) never
//!   vouch for an order. An object that at least `shared_after` users who don't own it
//!   opened successfully (without raising a signal) is shared or public, and never
//!   counts against anyone.
//! * **Signals**, per user and endpoint within `window_secs`, all on objects that aren't
//!   the user's own:
//!   - `unowned`: distinct objects neither owned nor shared ≥ the threshold, which rises
//!     to `factor` × the endpoint's normal level (the 95th percentile of normal users'
//!     windows) when ownership learning covers the endpoint poorly;
//!   - `distinct`: distinct objects not owned (shared ones too) ≥ the threshold (or
//!     `factor` × normal);
//!   - `sequential`: unowned numeric ids close together (within one block of 16, on two
//!     offset grids, among the last 32 unowned numeric ids) ≥ the threshold: enumeration;
//!   - `not_found`: at least that many 403 / 404 answers, and at least half the answers:
//!     probing;
//!   - `pollution`: the object named twice with different values: a query parameter or
//!     a top-level body field with the parameter's name (or `id`) that names another
//!     object than the path (every value of a repeated one).
//!
//!   An access to an object the user owns never raises a signal (but `pollution`, which
//!   names another object), so a user always reaches their own objects. An access whose
//!   answer names the user as the object's owner (`learn.rs`) is taken back from the
//!   counts.
//! * **Response**: the section's own `action` (`log` by default; `challenge`, `block`),
//!   per endpoint if set, enforced like any layer only in prevent mode, and never
//!   counted towards IP bans (verdict.rs: a user's signal says nothing about the others
//!   behind the IP). `sensitivity = "high"` halves an endpoint's thresholds; so does a
//!   data-classification label of the route more sensitive than an e-mail address
//!   ([`classification_label`]).
//!
//! Users and objects are 64-bit SHA-256 hashes; every table is a capped LRU
//! (`store.rs`).

pub mod learn;
pub mod names;
pub mod persist;
pub mod store;

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::http::request::Parts;
use hyper::{Method, Response};

use super::fields;
use crate::config::{BolaAction, BolaConfig, BolaEndpointConfig, Sensitivity};
use crate::hardening::classify::Class;
use crate::identity::{Claim, User};
use crate::observability::metrics::Metrics;
use crate::policy::path::PathView;
use crate::proxy::Body;
use crate::state::State;
use crate::util::form_decode;
use names::Namespaces;
pub use store::{BolaState, Counted, Limits};

/// Highest count threshold, configured or adapted to an endpoint's normal level (the
/// window's Bloom filter keeps counts exact to ~2 % up to here: `store::WINDOW_BITS`).
pub const MAX_THRESHOLD: u32 = 500;
/// How far an endpoint's normal level may lift a threshold above the configured one: a
/// few users who read many objects of others every window can move the baseline only
/// this far (`unowned` 5 → at most 40), however long they keep at it.
pub const MAX_ADAPT: u32 = 8;
/// Values of a request's own fields read to know what it named (see `learn::Landing`).
const MAX_NAMED: usize = 256;
/// Bytes of a request body read for the values it names.
const NAMED_BODY_BYTES: usize = 64 * 1024;

/// Count thresholds of one endpoint (0 = that signal is off).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub unowned: u32,
    pub distinct: u32,
    pub sequential: u32,
    pub not_found: u32,
}

impl Thresholds {
    /// For `sensitivity = "high"`: half of each, rounded up, at least 2.
    fn stricter(self) -> Self {
        let half = |v: u32| if v == 0 { 0 } else { v.div_ceil(2).max(2) };
        Self {
            unowned: half(self.unowned),
            distinct: half(self.distinct),
            sequential: half(self.sequential),
            not_found: half(self.not_found),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Literal(String),
    Param,
}

struct Endpoint {
    /// Which learned state is this endpoint's (stable across reloads, by name).
    id: u64,
    name: String,
    segs: Vec<Seg>,
    /// Index in `segs` of the object parameter.
    param: usize,
    param_name: String,
    /// The endpoint's resource namespaces (`names.rs`), indexes into `Bola::names`: the
    /// segment before the parameter, then the parameter's name.
    ns: Vec<usize>,
    methods: Vec<String>,
    sensitivity: Option<Sensitivity>,
    action: BolaAction,
    /// The section's thresholds, and this endpoint's explicit overrides.
    base: Thresholds,
    overrides: [Option<u32>; 4],
}

impl Endpoint {
    fn compile(
        c: &BolaEndpointConfig,
        id: u64,
        s: &BolaConfig,
        space: &mut Namespaces,
    ) -> Result<Self, String> {
        let what = format!("bola endpoint {:?}", c.path);
        if !c.path.starts_with('/') {
            return Err(format!("{what}: the path must start with /"));
        }
        let mut segs = Vec::new();
        let mut names = Vec::new();
        for seg in c.path.split('/').filter(|s| !s.is_empty()) {
            if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                if name.is_empty() || names.contains(&name) {
                    return Err(format!("{what}: parameters need distinct names ({{id}})"));
                }
                names.push(name);
                segs.push(Seg::Param);
            } else if seg.contains(['{', '}', '*']) {
                return Err(format!("{what}: a segment is either text or one {{name}}"));
            } else {
                segs.push(Seg::Literal(seg.to_ascii_lowercase()));
            }
        }
        let param_name = match &c.param {
            Some(p) if names.contains(&p.as_str()) => p.clone(),
            Some(p) => return Err(format!("{what}: no parameter {{{p}}} in the path")),
            None => names
                .last()
                .ok_or_else(|| format!("{what}: name the object parameter, e.g. /orders/{{id}}"))?
                .to_string(),
        };
        let nth = names
            .iter()
            .position(|n| *n == param_name)
            .expect("present");
        let param = (segs.iter().enumerate())
            .filter(|(_, s)| **s == Seg::Param)
            .nth(nth)
            .map(|(i, _)| i)
            .expect("present");
        let overrides = [c.unowned, c.distinct, c.sequential, c.not_found];
        if overrides.iter().flatten().any(|&v| v > MAX_THRESHOLD) {
            return Err(format!(
                "{what}: thresholds must be at most {MAX_THRESHOLD}"
            ));
        }
        if c.sequential.is_some_and(|v| v > store::BLOCK_IDS) {
            return Err(format!(
                "{what}: sequential must be at most {} (the ids in a block)",
                store::BLOCK_IDS
            ));
        }
        // the resource: the collection segment, then the parameter's name (`{order_id}`)
        let collection = param.checked_sub(1).and_then(|i| match &segs[i] {
            Seg::Literal(l) => names::noun(l),
            Seg::Param => None,
        });
        let from_param = match names::id_key(&param_name) {
            Some((_, Some(prefix))) => names::noun(names::last_word(prefix)),
            Some((_, None)) => None,
            None => names::noun(&param_name),
        };
        let mut ns: Vec<usize> = Vec::new();
        for n in [collection, from_param].into_iter().flatten() {
            let i = space.add(n);
            if !ns.contains(&i) {
                ns.push(i);
            }
        }
        if ns.is_empty() {
            return Err(format!(
                "{what}: name the resource: put its collection before the parameter (/orders/{{id}}) or name the parameter after it ({{order}})"
            ));
        }
        Ok(Self {
            id,
            name: c.name.clone().unwrap_or_else(|| c.path.clone()),
            segs,
            param,
            param_name,
            ns,
            methods: c.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
            sensitivity: c.sensitivity,
            action: c.action.unwrap_or(s.action),
            base: Thresholds {
                unowned: s.unowned,
                distinct: s.distinct,
                sequential: s.sequential,
                not_found: s.not_found,
            },
            overrides,
        })
    }

    /// The thresholds that apply. `label` is the endpoint's data-classification label
    /// ([`classification_label`]); an explicit `sensitivity` wins over it, and explicit
    /// thresholds over both.
    pub fn thresholds(&self, label: Option<Sensitivity>) -> Thresholds {
        let t = match self.sensitivity.or(label).unwrap_or(Sensitivity::Normal) {
            Sensitivity::Normal => self.base,
            Sensitivity::High => self.base.stricter(),
        };
        let [u, d, s, n] = self.overrides;
        Thresholds {
            unowned: u.unwrap_or(t.unowned),
            distinct: d.unwrap_or(t.distinct),
            sequential: s.unwrap_or(t.sequential),
            not_found: n.unwrap_or(t.not_found),
        }
    }

    /// The scope of a matched path (its segments `got`): the values of the endpoint's
    /// other parameters, percent-decoded (`acme` for `/t/acme/invoices/5` under
    /// `/t/{tenant}/invoices/{id}`); `""` for an endpoint with one parameter.
    fn scope_of(&self, got: &[&str]) -> String {
        let mut scope = String::new();
        for (i, (seg, g)) in self.segs.iter().zip(got).enumerate() {
            if *seg == Seg::Param && i != self.param {
                if !scope.is_empty() {
                    scope.push('\u{1f}');
                }
                scope.push_str(&percent_decode(g));
            }
        }
        scope
    }

    /// The object parameter of `path` and its scope, percent-decoded, if `path` is this
    /// endpoint.
    fn capture(&self, path: &str) -> Option<(String, String)> {
        let got: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if got.len() != self.segs.len() {
            return None;
        }
        for (seg, g) in self.segs.iter().zip(&got) {
            if let Seg::Literal(l) = seg {
                if !g.eq_ignore_ascii_case(l) {
                    return None;
                }
            }
        }
        Some((percent_decode(got[self.param]), self.scope_of(&got)))
    }

    /// The scope of `path` if it is this endpoint's collection: the template up to the
    /// object parameter (`/api/orders` for `/api/orders/{id}`).
    fn collection(&self, path: &str) -> Option<String> {
        let got: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        (got.len() == self.param
            && (self.segs.iter().zip(&got)).all(|(seg, g)| match seg {
                Seg::Literal(l) => g.eq_ignore_ascii_case(l),
                Seg::Param => true,
            }))
        .then(|| self.scope_of(&got))
    }

    /// Whether requests of `method` are judged here.
    fn allows(&self, method: &str) -> bool {
        self.methods.is_empty() || self.methods.iter().any(|m| m == method)
    }

    /// The object of a request to this endpoint, and its scope: the canonical path first,
    /// then the raw one (a protection matches either view). Any method: one that isn't
    /// judged still mustn't teach (see `Bola::check`).
    fn object(&self, parts: &Parts) -> Option<(String, String)> {
        let view = PathView::new(parts.uri.path());
        self.capture(view.canonical())
            .or_else(|| self.capture(view.raw()))
    }
}

/// The sensitivity a route's data-classification label gives a `[bola]` endpoint: the
/// most sensitive data the API inventory found in the route's sampled answers (`[api]
/// classify_one_in`, `Inventory::sensitivity_of`). Phone numbers, IBANs, secrets,
/// national ids and card numbers make it `High` (half the thresholds, as `sensitivity
/// = "high"` does) unless the endpoint sets `sensitivity` or the thresholds itself; an
/// e-mail address alone, which nearly every account answer holds, doesn't.
pub fn classification_label(label: Option<Class>) -> Option<Sensitivity> {
    match label? {
        Class::Email => None,
        Class::Phone | Class::Iban | Class::Secret | Class::NationalId | Class::Card => {
            Some(Sensitivity::High)
        }
    }
}

/// `%XX` decoding of a path segment (`+` is not a space in a path).
fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    form_decode(&s.replace('+', "%2B"))
}

/// `[bola]`, compiled.
pub struct Bola {
    endpoints: Vec<Endpoint>,
    /// Every endpoint's resource namespaces.
    names: Arc<Namespaces>,
    window_secs: u64,
    factor: f64,
    pollution: bool,
    shared_after: u32,
    pub limits: Limits,
    max_response_bytes: usize,
}

/// A request that raised BOLA signals.
#[derive(Debug, Clone, PartialEq)]
pub struct BolaHit {
    pub endpoint: String,
    pub action: BolaAction,
    /// `unowned`, `distinct`, `sequential`, `not_found`, `pollution`.
    pub signals: Vec<&'static str>,
    pub user: u64,
    pub object: u64,
    /// `(value, threshold)` of each count, in the order of [`Thresholds`].
    pub counts: [(u32, u32); 4],
}

impl BolaHit {
    /// The decision-log reason: endpoint, signals, short hashes of user and object.
    pub fn reason(&self) -> String {
        format!(
            "bola:{}:{} user={:08x} object={:08x}",
            self.endpoint,
            self.signals.join("+"),
            self.user >> 32,
            self.object >> 32
        )
    }

    /// `pattern_guard.bola` in the decision log.
    pub fn log_json(&self) -> serde_json::Value {
        let [u, d, s, n] = self.counts;
        serde_json::json!({
            "endpoint": self.endpoint,
            "signals": self.signals,
            "action": self.action.as_str(),
            "object": format!("{:016x}", self.object),
            "unowned": [u.0, u.1], "distinct": [d.0, d.1],
            "sequential": [s.0, s.1], "not_found": [n.0, n.1],
        })
    }
}

/// What a request leaves to settle once the upstream answered: the status of an object
/// access, and the ids its response teaches.
pub struct Ticket<'a> {
    bola: &'a Bola,
    user: Option<u64>,
    /// The access to a configured endpoint.
    access: Option<Access>,
    /// The access was the user's own object, or raised a signal: a 2xx for it doesn't
    /// make the user one of the object's sharers.
    no_sharer: bool,
    /// The answer may teach what the user owns: the request was no access to an object
    /// that isn't theirs (whatever its method), raised no signal and wasn't refused. (An
    /// answer to someone else's object names someone else's objects; it teaches only if
    /// it names the user as owner.)
    teaches: bool,
    /// Blocked or challenged (or would have been, in detect mode).
    refused: bool,
    /// Where the answer's ids land: the route's namespace and scope, and the values the
    /// request named (never learned).
    ctx: learn::Landing,
    /// The access counted as unowned (taken back if the answer names the user), and the
    /// user's claim.
    counted: Option<Counted>,
    claim: Option<Claim>,
}

/// An access to a configured endpoint's object.
#[derive(Debug, Clone, Copy)]
struct Access {
    endpoint: u64,
    object: u64,
    /// The start of the window it was counted in.
    window: u64,
    /// The object's owned-object key (in the endpoint's first namespace and scope).
    key: Option<u64>,
}

impl Bola {
    pub fn compile(cfg: &BolaConfig, identity: bool) -> Result<Self, String> {
        let active = cfg.enabled && !cfg.endpoints.is_empty();
        if active && !identity {
            return Err("bola: needs [identity]: only a verified user can be judged".into());
        }
        let labels: Vec<String> = (cfg.endpoints.iter())
            .map(|e| e.name.clone().unwrap_or_else(|| e.path.clone()))
            .collect();
        let ids = super::definition_ids(labels.iter().map(String::as_str));
        let mut space = Namespaces::default();
        let endpoints = if cfg.enabled {
            (cfg.endpoints.iter().zip(ids))
                .map(|(e, id)| Endpoint::compile(e, id, cfg, &mut space))
                .collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        Ok(Self {
            endpoints,
            names: Arc::new(space),
            window_secs: cfg.window_secs,
            factor: cfg.factor,
            pollution: cfg.pollution,
            shared_after: cfg.shared_after,
            limits: Limits {
                max_users: cfg.max_users,
                max_ids_per_user: cfg.max_ids_per_user,
            },
            max_response_bytes: cfg.max_response_bytes,
        })
    }

    /// Whether anything is judged or learned.
    pub fn active(&self) -> bool {
        !self.endpoints.is_empty()
    }

    /// The id of every endpoint's learned state, for persistence.
    pub fn endpoint_ids(&self) -> Vec<u64> {
        self.endpoints.iter().map(|e| e.id).collect()
    }

    /// Judges a request of `user` at `now` (Unix seconds), without a data-classification
    /// label (see [`Bola::check_labelled`]). The ticket must be settled with the
    /// upstream's answer ([`Ticket::settle`]).
    pub fn check(
        &self,
        state: &BolaState,
        metrics: &Metrics,
        user: Option<User>,
        parts: &Parts,
        body: &[u8],
        now: u64,
    ) -> (Option<BolaHit>, Ticket<'_>) {
        self.check_labelled(state, metrics, user, parts, body, now, &|| None)
    }

    /// [`Bola::check`], with `label`: the data-classification label of the request's
    /// route (asked only for a request on an endpoint; see [`classification_label`]).
    #[allow(clippy::too_many_arguments)]
    pub fn check_labelled(
        &self,
        state: &BolaState,
        metrics: &Metrics,
        user: Option<User>,
        parts: &Parts,
        body: &[u8],
        now: u64,
        label: &dyn Fn() -> Option<Class>,
    ) -> (Option<BolaHit>, Ticket<'_>) {
        let mut ticket = Ticket {
            bola: self,
            user: None,
            access: None,
            no_sharer: false,
            teaches: true,
            refused: false,
            ctx: learn::Landing::default(),
            counted: None,
            claim: None,
        };
        let Some(User { hash: user, claim }) = user.filter(|_| self.active()) else {
            return (None, ticket);
        };
        ticket.user = Some(user);
        ticket.claim = claim;
        (ticket.ctx.route, ticket.ctx.scope) = self.route_ns(parts.uri.path());
        ticket.ctx.named = named_values(parts, body);
        let Some((ep, raw, scope)) =
            (self.endpoints.iter()).find_map(|e| e.object(parts).map(|(v, s)| (e, v, s)))
        else {
            return (None, ticket);
        };
        // an over-long value is an object too (an opaque one, never owned), so padding
        // can't take a request out of view
        let value = match learn::normalize(&raw) {
            Some(v) => v.into_owned(),
            None if raw.trim().is_empty() => return (None, ticket),
            None => format!("~{:016x}", crate::policy::hash("bola-opaque", &raw)),
        };
        if learn::is_word(&value) {
            return (None, ticket);
        }
        // the window's and sharers' key, and the owned-object key in each namespace
        let object = crate::policy::hash("bola-object", &value);
        let keys: Vec<u64> = (ep.ns.iter())
            .filter_map(|&i| self.names.key_in(i, &scope, &value))
            .collect();
        if !ep.allows(parts.method.as_str()) {
            // not judged, but an answer about someone else's object teaches nothing
            let owned = state.lock().owns(user, &keys);
            ticket.teaches = owned;
            ticket.no_sharer = true;
            return (None, ticket);
        }
        let numeric = (value.len() <= 19 && value.bytes().all(|b| b.is_ascii_digit()))
            .then(|| value.parse::<u64>().ok())
            .flatten();
        let blocks = numeric.map(blocks);
        let polluted = self.pollution && polluted(ep, parts, body, &value);
        let t = ep.thresholds(classification_label(label()));

        let mut g = state.lock();
        g.fit(self.limits);
        let owned = g.owns(user, &keys);
        ticket.no_sharer = owned;
        ticket.teaches = owned;
        let shared = !owned && g.shared(ep.id, object, self.shared_after);
        let level = g.baseline(ep.id);
        let w = g.window(ep.id, user, now, self.window_secs);
        ticket.access = Some(Access {
            endpoint: ep.id,
            object,
            window: w.start,
            key: keys.first().copied(),
        });
        // the user's own objects count for nothing
        let new = !owned && w.touch(object);
        let unowned = !owned && !shared;
        let mut seq = 0;
        if unowned {
            if new {
                w.unowned = w.unowned.saturating_add(1);
                ticket.counted = keys.first().map(|&key| Counted {
                    endpoint: ep.id,
                    key,
                    window: w.start,
                    blocks,
                });
            }
            if let Some(b) = blocks {
                seq = if new {
                    w.add_blocks(b)
                } else {
                    w.block_count(b)
                };
            }
        }
        let adapt = |floor: u32, level: Option<u32>| {
            if floor == 0 {
                return 0;
            }
            let cap = floor.saturating_mul(MAX_ADAPT).min(MAX_THRESHOLD);
            let normal = level.map_or(0.0, |l| (f64::from(l) * self.factor).ceil());
            floor.max(normal.min(f64::from(cap)) as u32)
        };
        let tu = adapt(t.unowned, level.map(|l| l.0));
        let td = adapt(t.distinct, level.map(|l| l.1));
        let mut signals = Vec::new();
        if unowned && tu > 0 && w.unowned >= tu {
            signals.push("unowned");
        }
        if new && td > 0 && w.distinct >= td {
            signals.push("distinct");
        }
        if unowned && t.sequential > 0 && seq >= t.sequential {
            signals.push("sequential");
        }
        let mostly_errors = 2 * u64::from(w.errors) >= u64::from(w.responses);
        if unowned && t.not_found > 0 && w.errors >= t.not_found && mostly_errors {
            signals.push("not_found");
        }
        if polluted {
            signals.push("pollution");
        }
        if signals.is_empty() {
            return (None, ticket);
        }
        // a window that raised a signal says nothing about normal use
        w.flagged = true;
        let counts = [
            (w.unowned, tu),
            (w.distinct, td),
            (seq, t.sequential),
            (w.errors, t.not_found),
        ];
        drop(g);
        ticket.no_sharer = true;
        ticket.teaches = false;
        metrics.bola_flagged.fetch_add(1, Relaxed);
        for s in &signals {
            metrics.inc_bola(s);
        }
        let hit = BolaHit {
            endpoint: ep.name.clone(),
            action: ep.action,
            signals,
            user,
            object,
            counts,
        };
        (Some(hit), ticket)
    }

    /// The namespace and scope of the route `path` (`names.rs`): an endpoint's when it is
    /// one of its objects or its collection, else (unscoped) that of its last word
    /// segment, if configured.
    fn route_ns(&self, path: &str) -> (Option<usize>, String) {
        let view = PathView::new(path);
        let path = view.canonical();
        let ep = (self.endpoints.iter()).find_map(|e| {
            (e.capture(path).map(|(_, s)| s))
                .or_else(|| e.collection(path))
                .map(|s| (e, s))
        });
        match ep {
            Some((e, scope)) => (e.ns.first().copied(), scope),
            None => (
                names::route_noun(path).and_then(|n| self.names.index(&n)),
                String::new(),
            ),
        }
    }

    /// The owned-object key of what a `Location` names as created: the parameter of a
    /// configured endpoint (in its scope), else the last segment of its path when it is
    /// id-like, in the namespace of the segment before it. Only the last: the parents in
    /// `/api/users/1077/messages/77` are what the message was posted to, not what the user
    /// owns.
    fn location_keys(&self, location: &str) -> Vec<u64> {
        let path = match location.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => location,
        };
        let path = path.split(['?', '#']).next().unwrap_or("");
        let from_endpoint = (self.endpoints.iter()).find_map(|e| e.capture(path).map(|v| (e, v)));
        if let Some((e, (v, scope))) = from_endpoint {
            return (e.ns.first())
                .filter(|_| !learn::is_word(&v))
                .and_then(|&i| self.names.key_in(i, &scope, &v))
                .into_iter()
                .collect();
        }
        let segs: Vec<String> = (path.split('/').filter(|s| !s.is_empty()))
            .map(percent_decode)
            .collect();
        match segs.as_slice() {
            [.., parent, last] if learn::id_like_segment(last) => {
                (self.names.of(parent).and_then(|i| self.names.key(i, last)))
                    .into_iter()
                    .collect()
            }
            _ => Vec::new(),
        }
    }
}

/// The values a request names itself (see `learn::Landing`): its path segments, query
/// values and top-level body values that could be ids, normalised, at most `MAX_NAMED`.
fn named_values(parts: &Parts, body: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |v: &str| {
        if out.len() < MAX_NAMED {
            if let Some(n) = learn::normalize(v).filter(|n| !learn::is_word(n)) {
                if !out.iter().any(|o| *o == *n) {
                    out.push(n.into_owned());
                }
            }
        }
    };
    for seg in parts.uri.path().split('/').filter(|s| !s.is_empty()) {
        add(&percent_decode(seg));
    }
    if let Some(q) = parts.uri.query() {
        for pair in q.split(['&', ';']).filter(|p| !p.is_empty()) {
            let (_, v) = pair.split_once('=').unwrap_or((pair, ""));
            add(&form_decode(v));
        }
    }
    if !body.is_empty() {
        fields::each_value(body, parts, NAMED_BODY_BYTES, MAX_NAMED, &mut add);
    }
    out
}

/// The two block keys of a numeric id (blocks of 16 on two grids offset by 8).
fn blocks(n: u64) -> [u64; 2] {
    [
        crate::policy::hash("bola-block", &format!("a{}", n / 16)),
        crate::policy::hash("bola-block", &format!("b{}", n.saturating_add(8) / 16)),
    ]
}

/// Whether the request names the object twice with different values: a query
/// parameter, or a top-level field of a (non-GET) body, named like the object parameter
/// or `id`, with another value than the path. Every value of a repeated parameter
/// counts (`?id=MINE&id=VICTIM`: PHP, Django and Rack read the last), and the whole
/// query is read with empty pairs skipped (as `[protocol] max_query_args` counts them),
/// so padding can't push one out of view. Other parameters are left alone, even
/// repeated (`?tag_id=1&tag_id=2` is a filter).
fn polluted(ep: &Endpoint, parts: &Parts, body: &[u8], value: &str) -> bool {
    let names: &[&str] = if ep.param_name == "id" {
        &["id"]
    } else {
        &[ep.param_name.as_str(), "id"]
    };
    let differs = |v: &str| learn::normalize(v).is_some_and(|v| v != value);
    if let Some(q) = parts.uri.query() {
        // `;` separates too (Go before 1.17, Python before 3.9.2)
        let named = q.split(['&', ';']).filter(|p| !p.is_empty()).any(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            names.iter().any(|n| fields::pollution_key_is(k, n)) && differs(&form_decode(v))
        });
        if named {
            return true;
        }
    }
    if body.is_empty() || matches!(parts.method, Method::GET | Method::HEAD) {
        return false;
    }
    fields::any_value(body, parts, names, differs)
}

impl Ticket<'_> {
    /// The request was refused (blocked or challenged; or would have been, in detect
    /// mode): the access's window stays out of the endpoint's baseline. A block's answer
    /// (forwarded in detect mode) also teaches nothing and makes no sharer, as in prevent
    /// mode, where it never reaches the application: a WAF-flagged request that dumps the
    /// orders can't hand them over. A challenge's can: in prevent mode the request is sent
    /// again once the challenge is solved, and that one teaches.
    pub fn refused(&mut self, state: &BolaState, blocked: bool) {
        if blocked {
            self.refused = true;
            self.teaches = false;
            self.no_sharer = true;
        }
        if let (Some(user), Some(a)) = (self.user, self.access) {
            state.refused(a.endpoint, user, a.window);
        }
    }

    /// Settles with the upstream's `status`: counts it in the access's window (403 /
    /// 404; a 2xx adds the user to the object's sharers), learns created objects from
    /// the `Location` of a `201 Created`, and returns `resp` with its body read for ids on
    /// the way out when it is a 2xx JSON answer.
    pub fn settle(
        self,
        state: &Arc<State>,
        method: &Method,
        status: u16,
        resp: Response<Body>,
    ) -> Response<Body> {
        let Some(user) = self.user else {
            return resp;
        };
        let ok = (200..300).contains(&status);
        if let Some(a) = self.access {
            let mut g = state.learned.bola.lock();
            if let Some(w) = g.windows.peek_mut(&(a.endpoint, user)) {
                w.responses = w.responses.saturating_add(1);
                if status == 403 || status == 404 {
                    w.errors = w.errors.saturating_add(1);
                }
            }
            if ok && !self.no_sharer {
                g.add_sharer(a.endpoint, a.object, user);
            }
        }
        let limits = self.bola.limits;
        let created = matches!(*method, Method::POST | Method::PUT) && status == 201;
        // a create at the object's own URL (`PUT /api/orders/<client uuid>` answered 201):
        // the object is the user's, and the access no longer counts
        if let (true, false, Some(a)) = (created, self.refused, self.access) {
            if let Some(key) = a.key {
                state.learned.bola.learn(user, &[key], limits);
                if let Some(counted) = self.counted {
                    state.learned.bola.vouch(user, &counted, limits);
                }
            }
        }
        // only what was created: a redirect's Location may name anything
        if self.teaches && created {
            if let Some(loc) = crate::util::header_str(resp.headers(), "location") {
                let keys = self.bola.location_keys(loc);
                state.learned.bola.learn(user, &keys, limits);
            }
        }
        let vouch = self.claim.zip(self.counted);
        if !ok
            || *method == Method::HEAD
            || !(self.teaches || vouch.is_some())
            || !learn::learnable(resp.headers())
        {
            return resp;
        }
        let sink = learn::Sink {
            state: state.clone(),
            names: self.bola.names.clone(),
            ctx: self.ctx,
            user,
            limits,
            teaches: self.teaches,
            vouch,
        };
        let max = self.bola.max_response_bytes;
        resp.map(|b| http_body_util::BodyExt::boxed(learn::Tee::new(b, max, sink)))
    }
}

#[cfg(test)]
mod tests;
