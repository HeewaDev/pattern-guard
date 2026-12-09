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
//!   counted towards IP bans (proxy/verdict/: a user's signal says nothing about the others
//!   behind the IP). `sensitivity = "high"` halves an endpoint's thresholds; so does a
//!   data-classification label of the route more sensitive than an e-mail address
//!   ([`classification_label`]).
//!
//! Users and objects are 64-bit SHA-256 hashes; every table is a capped LRU
//! (`store.rs`).

use std::sync::Arc;

use crate::config::BolaConfig;
use endpoint::Endpoint;
use names::Namespaces;
pub use store::{BolaState, Counted, Limits};

mod check;
mod endpoint;
pub mod learn;
pub mod names;
pub mod persist;
pub mod store;
mod ticket;

pub use check::BolaHit;
pub use endpoint::{Thresholds, classification_label};
pub use ticket::Ticket;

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
}

#[cfg(test)]
mod tests;
