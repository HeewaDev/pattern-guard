//! Broken object level authorization (`[bola]`): a verified user reading or changing
//! objects that aren't theirs, detected at the gateway without knowing the
//! application's data model.
//!
//! * **Identity** comes from `[identity]` (a verified JWT); requests without one are not
//!   judged here.
//! * **Objects** are the template parameter of a configured endpoint
//!   (`/api/orders/{id}`). A value made of lower-case letters, `-` and `_` only (`me`,
//!   `featured`, a slug) names a route, not an object, and is not judged.
//! * **Ownership** is learned: the ids in a user's own successful JSON responses (lists,
//!   searches, creates, the objects themselves) and in the `Location` of what they
//!   created are that user's (`learn.rs`). An object that at least `shared_after` users
//!   who don't own it opened successfully (without raising a signal) is shared or
//!   public, and never counts against anyone.
//! * **Signals**, per user and endpoint within `window_secs`:
//!   - `unowned`: distinct objects neither owned nor shared ≥ the threshold, which rises
//!     to `factor` × the endpoint's normal level (the 95th percentile of normal users'
//!     windows) when ownership learning covers the endpoint poorly;
//!   - `distinct`: distinct objects of any kind ≥ the threshold (or `factor` × normal);
//!   - `sequential`: unowned numeric ids close together (within one block of 16, on two
//!     offset grids) ≥ the threshold: enumeration;
//!   - `not_found`: at least that many 403 / 404 answers, and at least half the answers:
//!     probing;
//!   - `pollution`: the object named twice with different values: a query parameter or
//!     a top-level body field with the parameter's name (or `id`) that names another
//!     object than the path.
//!
//!   An access to an owned or shared object never raises `unowned`, `sequential` or
//!   `not_found`, so a flagged user still reaches their own objects. An access whose
//!   answer names the user as the object's owner (`learn.rs`) is taken back from the
//!   counts.
//! * **Response**: the section's own `action` (`log` by default; `challenge`, `block`),
//!   per endpoint if set, enforced like any layer only in prevent mode.
//!   `sensitivity = "high"` halves an endpoint's thresholds; so will a data-classification
//!   label once there are any ([`classification_label`], the hook).
//!
//! Users and objects are 64-bit SHA-256 hashes; every table is a capped LRU
//! (`store.rs`).

pub mod learn;
pub mod persist;
pub mod store;

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::http::request::Parts;
use hyper::{Method, Response};

use super::fields::{Body as Fields, Field};
use crate::config::{BolaAction, BolaConfig, BolaEndpointConfig, Sensitivity};
use crate::identity::User;
use crate::observability::metrics::Metrics;
use crate::policy::path::PathView;
use crate::proxy::Body;
use crate::state::State;
use crate::util::form_decode;
pub use store::{BolaState, Counted, Limits};

/// Highest count threshold, configured or adapted to an endpoint's normal level (the
/// window's Bloom filter keeps counts exact to ~2 % up to here: `store::WINDOW_BITS`).
pub const MAX_THRESHOLD: u32 = 500;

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
    /// The configured route template (`/api/orders/{id}`).
    path: String,
    segs: Vec<Seg>,
    /// Index in `segs` of the object parameter.
    param: usize,
    param_name: String,
    methods: Vec<String>,
    sensitivity: Option<Sensitivity>,
    action: BolaAction,
    /// The section's thresholds, and this endpoint's explicit overrides.
    base: Thresholds,
    overrides: [Option<u32>; 4],
}

impl Endpoint {
    fn compile(c: &BolaEndpointConfig, id: u64, s: &BolaConfig) -> Result<Self, String> {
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
        Ok(Self {
            id,
            name: c.name.clone().unwrap_or_else(|| c.path.clone()),
            path: c.path.clone(),
            segs,
            param,
            param_name,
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

    /// The object parameter of `path`, percent-decoded, if `path` is this endpoint.
    fn capture(&self, path: &str) -> Option<String> {
        let mut it = path.split('/').filter(|s| !s.is_empty());
        let mut value = None;
        for (i, seg) in self.segs.iter().enumerate() {
            let got = it.next()?;
            match seg {
                Seg::Literal(l) if !got.eq_ignore_ascii_case(l) => return None,
                Seg::Literal(_) => {}
                Seg::Param if i == self.param => value = Some(got),
                Seg::Param => {}
            }
        }
        if it.next().is_some() {
            return None;
        }
        value.map(percent_decode)
    }

    /// The object of a request to this endpoint: the canonical path first, then the raw
    /// one (a protection matches either view).
    fn object(&self, parts: &Parts) -> Option<String> {
        let method = parts.method.as_str();
        if !(self.methods.is_empty() || self.methods.iter().any(|m| m == method)) {
            return None;
        }
        let view = PathView::new(parts.uri.path());
        self.capture(view.canonical())
            .or_else(|| self.capture(view.raw()))
    }
}

/// **Hook for per-endpoint data-classification labels.** The label the API inventory
/// gives the route `template` (an endpoint's configured `path`, such as
/// `/api/orders/{id}`), once it classifies the data routes return. `High` makes
/// [`Bola::check`] use stricter thresholds (half, as `sensitivity = "high"` does) unless
/// the endpoint sets `sensitivity` or the thresholds itself. There are no labels yet, so
/// this is always `None`; plugging them in means answering here (and passing what it
/// needs in).
pub fn classification_label(_template: &str) -> Option<Sensitivity> {
    None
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
    /// (endpoint id, object) of an access to a configured endpoint.
    access: Option<(u64, u64)>,
    /// The access was the user's own object, or raised a signal: a 2xx for it doesn't
    /// make the user one of the object's sharers.
    no_sharer: bool,
    /// The access counted as unowned (taken back if the answer names the user), and the
    /// user's claim hash.
    counted: Option<Counted>,
    claim: u64,
}

impl Bola {
    pub fn compile(cfg: &BolaConfig, identity: bool) -> Result<Self, String> {
        let active = cfg.enabled && !cfg.endpoints.is_empty();
        if active && !identity {
            return Err("bola: needs [identity]: only a verified user can be judged".into());
        }
        let names: Vec<String> = (cfg.endpoints.iter())
            .map(|e| e.name.clone().unwrap_or_else(|| e.path.clone()))
            .collect();
        let ids = super::definition_ids(names.iter().map(String::as_str));
        let endpoints = if cfg.enabled {
            (cfg.endpoints.iter().zip(ids))
                .map(|(e, id)| Endpoint::compile(e, id, cfg))
                .collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        Ok(Self {
            endpoints,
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

    /// Judges a request of `user` at `now` (Unix seconds). The ticket must be settled
    /// with the upstream's answer ([`Ticket::settle`]).
    pub fn check(
        &self,
        state: &BolaState,
        metrics: &Metrics,
        user: Option<User>,
        parts: &Parts,
        body: &[u8],
        now: u64,
    ) -> (Option<BolaHit>, Ticket<'_>) {
        let mut ticket = Ticket {
            bola: self,
            user: None,
            access: None,
            no_sharer: false,
            counted: None,
            claim: 0,
        };
        let Some(User { hash: user, claim }) = user.filter(|_| self.active()) else {
            return (None, ticket);
        };
        ticket.user = Some(user);
        ticket.claim = claim;
        let Some((ep, raw)) = (self.endpoints.iter()).find_map(|e| e.object(parts).map(|v| (e, v)))
        else {
            return (None, ticket);
        };
        let Some(value) =
            (learn::normalize(&raw).map(|v| v.into_owned())).filter(|v| !learn::is_word(v))
        else {
            return (None, ticket);
        };
        let object = crate::policy::hash("bola-object", &value);
        ticket.access = Some((ep.id, object));
        let numeric = (value.len() <= 19 && value.bytes().all(|b| b.is_ascii_digit()))
            .then(|| value.parse::<u64>().ok())
            .flatten();
        let blocks = numeric.map(blocks);
        let polluted = self.pollution && polluted(ep, parts, body, &value);
        let t = ep.thresholds(classification_label(&ep.path));

        let mut g = state.lock();
        g.fit(self.limits);
        let owned = g.owns(user, object);
        ticket.no_sharer = owned;
        let shared = g.shared(ep.id, object, self.shared_after);
        let level = g.baseline(ep.id);
        let w = g.window(ep.id, user, now, self.window_secs);
        let new = w.touch(object);
        let unowned = !owned && !shared;
        let mut seq = 0;
        if unowned {
            if new {
                w.unowned = w.unowned.saturating_add(1);
                ticket.counted = Some(Counted {
                    endpoint: ep.id,
                    object,
                    window: w.start,
                    blocks,
                });
            }
            if let Some(b) = &blocks {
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
            let normal = level.map_or(0.0, |l| (f64::from(l) * self.factor).ceil());
            floor.max(normal.min(f64::from(MAX_THRESHOLD)) as u32)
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
        w.probing |= signals
            .iter()
            .any(|s| matches!(*s, "sequential" | "not_found" | "pollution"));
        let counts = [
            (w.unowned, tu),
            (w.distinct, td),
            (seq, t.sequential),
            (w.errors, t.not_found),
        ];
        drop(g);
        ticket.no_sharer = true;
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

    /// The created objects a `Location` names: the parameter of a configured endpoint,
    /// else every id-like segment of its path.
    fn location_ids(&self, location: &str) -> Vec<u64> {
        let path = match location.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]),
            None => location,
        };
        let path = path.split(['?', '#']).next().unwrap_or("");
        let from_endpoint = self.endpoints.iter().find_map(|e| e.capture(path));
        let values: Vec<String> = match from_endpoint {
            Some(v) => vec![v],
            None => (path.split('/'))
                .map(percent_decode)
                .filter(|s| learn::id_like_segment(s))
                .collect(),
        };
        values
            .iter()
            .filter_map(|v| learn::object_hash(v))
            .collect()
    }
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
/// or `id`, with another value than the path. Other parameters are left alone, even
/// repeated (`?tag_id=1&tag_id=2` is a filter).
fn polluted(ep: &Endpoint, parts: &Parts, body: &[u8], value: &str) -> bool {
    let names: &[&str] = if ep.param_name == "id" {
        &["id"]
    } else {
        &[ep.param_name.as_str(), "id"]
    };
    let differs = |v: &str| learn::normalize(v).is_some_and(|v| v != value);
    if let Some(q) = parts.uri.query() {
        let mut named = (q.split('&').take(512))
            .filter_map(|pair| pair.split_once('='))
            .filter(|(k, _)| names.contains(&form_decode(k).as_str()));
        if named.any(|(_, v)| differs(&form_decode(v))) {
            return true;
        }
    }
    if body.is_empty() || matches!(parts.method, Method::GET | Method::HEAD) {
        return false;
    }
    let fields: Vec<Field> = names.iter().map(|n| Field::Form(n.to_string())).collect();
    let wanted = fields.iter().filter_map(Field::body_path).collect();
    let b = Fields::new(body, parts, wanted);
    fields
        .iter()
        .filter_map(|f| f.extract(parts, &b))
        .any(|v| differs(&v))
}

impl Ticket<'_> {
    /// Settles with the upstream's `status`: counts it in the access's window (403 /
    /// 404; a 2xx adds the user to the object's sharers), learns created objects from
    /// `Location`, and returns `resp` with its body read for ids on the way out when it
    /// is a 2xx JSON answer.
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
        if let Some((ep, object)) = self.access {
            let mut g = state.learned.bola.lock();
            if let Some(w) = g.windows.peek_mut(&(ep, user)) {
                w.responses = w.responses.saturating_add(1);
                if status == 403 || status == 404 {
                    w.errors = w.errors.saturating_add(1);
                }
            }
            if ok && !self.no_sharer {
                g.add_sharer(ep, object, user);
            }
        }
        let limits = self.bola.limits;
        if matches!(*method, Method::POST | Method::PUT) && (200..400).contains(&status) {
            if let Some(loc) = crate::util::header_str(resp.headers(), "location") {
                let ids = self.bola.location_ids(loc);
                state.learned.bola.learn(user, &ids, limits);
            }
        }
        if !ok || *method == Method::HEAD || !learn::learnable(resp.headers()) {
            return resp;
        }
        let sink = learn::Sink {
            state: state.clone(),
            user,
            limits,
            vouch: (self.counted)
                .filter(|_| self.claim != 0)
                .map(|c| (self.claim, c)),
        };
        let max = self.bola.max_response_bytes;
        resp.map(|b| http_body_util::BodyExt::boxed(learn::Tee::new(b, max, sink)))
    }
}

#[cfg(test)]
mod tests;
