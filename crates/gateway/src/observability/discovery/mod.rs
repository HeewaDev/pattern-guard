//! API discovery: what the application's API looks like from its traffic, compared with
//! its description (`[api] spec`).
//!
//! Per route (`METHOD /template`, see [`template()`]) the inventory keeps the methods,
//! parameter names with inferred types (never values), whether requests carry
//! credentials, status codes and first / last seen. With a spec loaded:
//!
//! - **shadow API**: a route the application serves that the spec doesn't document
//!   (reported once per route; a 404 is no evidence that a route exists);
//! - **zombie API**: a documented operation unused for `zombie_after_days`
//!   (`check_zombies`, once until it is used again);
//! - **API change**: a parameter or body field the documented operation doesn't declare,
//!   or, where the spec doesn't say (or for an undocumented route, or without a spec), a
//!   parameter that appears after the route's first `learn_requests` clean requests.
//!
//! Alerts never block. Each is counted in `pattern_guard_api_alerts_total{kind}` and
//! written to the decision log as an `event_type: "api"` line (at most 60 a minute).
//!
//! Only **evidence** of a real endpoint shapes the inventory: a clean request (allowed, no
//! WAF finding, no behavioural flag) that isn't a well-known scanner probe, answered by the
//! application with a 2xx or 304 (or, for methods other than `GET` and `HEAD`, any 3xx:
//! the redirect after a form post). An SPA that answers 200 to every path, or an
//! application that answers 401 before it routes, therefore can't turn a scanner's probes
//! into shadow APIs: a route is **confirmed** (kept, persisted, exported, alerted on) once
//! it is documented or evidence for it came from `[api] confirm_clients` distinct clients
//! or on as many distinct days; until then it is on probation in a small table that
//! forgets the least recently seen.
//! Parameters are learned from evidence on confirmed routes. A documented operation is
//! **used** (not a zombie) when a clean request gets a 2xx or 3xx, or when an allow-listed
//! client or an `allow` rule's request gets any answer of the application.

mod document;
mod infer;
mod openapi;
mod params;
mod record;
#[cfg(test)]
mod tests;

pub(crate) use document::inventory_document;
pub use document::inventory_json;
pub(crate) use infer::is_email;
pub use infer::{infer_json, infer_text};
pub use openapi::{draft_document, draft_openapi};
pub use params::{auth_flags, request_params, template};
pub(crate) use record::{Seen, check_zombies, record, record_trusted};
pub use record::{client_key, evidence, served};
