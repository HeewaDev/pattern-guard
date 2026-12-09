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
//! path doesn't record requests refused by `[protocol]` (see `proxy/settle.rs`).

use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use table::Table;

mod alert;
mod labels;
mod observe;
mod persist;
mod read;
mod route;
mod table;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

pub use alert::{Alert, AlertKind};
pub(crate) use observe::{Learning, Observation};
pub(crate) use persist::{FORMAT, Persisted};
pub use route::{N_TYPES, ParamStat, Route, RouteStat, ValueType};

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
/// Spec matches of raw paths kept (`(spec id, METHOD path)`), so a request is matched
/// against the spec once per distinct path, not once per request.
const MAX_MATCHES: usize = 4096;
/// Labels kept for routes not recorded yet (a buffered response is classified before its
/// request is recorded); they apply when the route is added, and are otherwise forgotten,
/// least recently labelled first.
const MAX_PENDING_LABELS: usize = 1024;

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

pub struct Inventory {
    table: Mutex<Table>,
    len: AtomicUsize,
    probation_len: AtomicUsize,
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
