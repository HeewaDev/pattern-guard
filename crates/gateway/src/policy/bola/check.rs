//! Judging a request: the object it accesses, the signals its user's window raises, and
//! what it names itself (pollution).

use std::sync::atomic::Ordering::Relaxed;

use hyper::Method;
use hyper::http::request::Parts;

use super::endpoint::{Endpoint, classification_label, percent_decode};
use super::store::{BolaState, Counted};
use super::ticket::Ticket;
use super::{Bola, MAX_ADAPT, MAX_NAMED, MAX_THRESHOLD, NAMED_BODY_BYTES, learn, names};
use crate::config::BolaAction;
use crate::hardening::classify::Class;
use crate::identity::User;
use crate::observability::metrics::Metrics;
use crate::policy::fields;
use crate::policy::path::PathView;
use crate::util::form_decode;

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
    ///
    /// [`Thresholds`]: super::Thresholds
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

/// An access to a configured endpoint's object.
#[derive(Debug, Clone, Copy)]
pub(super) struct Access {
    pub(super) endpoint: u64,
    pub(super) object: u64,
    /// The start of the window it was counted in.
    pub(super) window: u64,
    /// The object's owned-object key (in the endpoint's first namespace and scope).
    pub(super) key: Option<u64>,
}

impl Bola {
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
    pub(super) fn location_keys(&self, location: &str) -> Vec<u64> {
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
