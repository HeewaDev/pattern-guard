//! Streaming feature extraction for the adaptive engine.
//!
//! Every request updates constant-size state for four entities and produces a fixed
//! feature vector for the model:
//!
//! * **actor** — the client (IP or user): burstiness, volume, failure ratio, how
//!   concentrated it is on one route, novel/sequential object access, timer-like pacing.
//! * **subnet** — the client's network (/24, /56 by default): new-client churn, failures.
//!   Catches attacks spread over many addresses in the same network.
//! * **client fingerprint** — JA3/JA4/header hash, else user agent: failure ratio,
//!   share of brand-new actors, route concentration, enumeration. Catches botnets that
//!   rotate IPs but run the same tool.
//! * **route** — `METHOD /template`: a *learned baseline* of request rate, failure rate
//!   and new-client arrival rate, and the current surge above it. Catches distributed
//!   floods and credential stuffing that look harmless per IP.
//!
//! Route surges are **never evidence on their own** — flash sales, viral links and
//! Monday-morning logins are surges too. They only enter the model multiplied by
//! actor- or client-level evidence (e.g. "this route is surging *and* this fingerprint
//! sends almost all its traffic to it"), so legitimate crowds are not punished.
//!
//! All counters decay exponentially, so memory per entity is fixed and old behaviour
//! fades out on its own.

mod decay;
mod engine;
mod math;
mod state;
#[cfg(test)]
mod tests;

use std::net::IpAddr;

use crate::event::Event;

pub use engine::FeatureEngine;
pub(crate) use state::Learned;

pub const N_FEATURES: usize = 28;
pub type Features = [f64; N_FEATURES];

/// The features pooled over a client key (fingerprint, else user agent), and the one
/// pooled over a network: what [`FeatureEngine::observe`] reports a pool size for. The
/// features of a pool are weighed together
/// ([`Model::predict_supported`](super::model::Model::predict_supported)), because some only
/// make sense together (`client_route_share_x_new_share` takes back most of what
/// `client_new_actor_share` adds).
pub const CLIENT_POOL: [usize; 8] = [15, 16, 17, 20, 21, 22, 24, 25];
pub const SUBNET_POOL: [usize; 1] = [13];
/// Every pool, for the model.
pub const POOLS: [&[usize]; 2] = [&CLIENT_POOL, &SUBNET_POOL];

/// Names of the model inputs, in vector order.
pub const FEATURE_NAMES: [&str; N_FEATURES] = [
    "actor_burst",
    "actor_volume",
    "actor_new",
    "actor_fail_ratio",
    "actor_fail_count",
    "actor_route_share",
    "actor_route_diversity",
    "actor_novel_objects",
    "actor_sequential",
    "actor_regularity",
    "cold_write",
    "probe_path",
    "subnet_new_actors",
    "subnet_fail_ratio",
    "client_known",
    "client_fail_ratio",
    "client_new_actor_share",
    "client_route_share",
    "client_sequential",
    "surge_x_actor_route_share",
    "surge_x_client_route_share",
    "new_actor_surge_x_client_route_share",
    "new_actor_surge_x_client_new_share",
    "fail_surge_x_actor_fail_ratio",
    "fail_surge_x_client_fail_ratio",
    "client_route_share_x_new_share",
    "actor_route_fail_ratio",
    "actor_burst_excess",
];

/// Request facts derived once per request, before the guard takes its state lock, so
/// that work proportional to the request's size (templating the path, scanning it for
/// probes, hashing the actor id and user agent) never runs under the lock.
#[derive(Debug, Clone, Copy)]
pub struct Prepared {
    /// Hash of (method, route template).
    pub route: u64,
    /// The object id from the path (last numeric segment), if any.
    pub id: Option<u64>,
    /// The path matches a scanner probe pattern.
    pub probe: bool,
    /// Hash of the actor id.
    pub actor: u64,
    /// Hash of the fingerprint, else of the user agent.
    pub client: Option<u64>,
    pub ip: Option<IpAddr>,
    /// POST, PUT, PATCH or DELETE.
    pub write: bool,
    /// GET or HEAD.
    pub read: bool,
    /// The route is called by other servers ([`Event::server_to_server`]).
    pub server: bool,
}

impl Prepared {
    /// Fills the actor, client, IP and method facts from `ev`; the route facts come from
    /// the caller (see [`normalize_path`](crate::normalize::normalize_path) and
    /// [`is_probe_path`](crate::normalize::is_probe_path)).
    pub fn new(ev: &Event, route: u64, id: Option<u64>, probe: bool) -> Self {
        let method = ev.action.as_str();
        let is = |ms: &[&str]| ms.iter().any(|m| method.eq_ignore_ascii_case(m));
        Self {
            route,
            id,
            probe,
            actor: ev.actor_key(),
            client: ev.client_key(),
            ip: ev.client_ip(),
            write: is(&["POST", "PUT", "PATCH", "DELETE"]),
            read: is(&["GET", "HEAD"]),
            server: ev.server_to_server,
        }
    }
}

/// Response codes that count as a failed/abusive outcome.
pub fn is_failure(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 405 | 422 | 429)
}
