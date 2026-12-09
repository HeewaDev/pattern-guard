//! The layers' part of the request path: what each layer reads off a request, and the
//! signals it raises on the [`Verdict`](super::Verdict). No sockets: nothing here answers
//! or forwards. One file per group of layers: `gatekeeper.rs` (protocol, traps and decoys,
//! rules, geo, rate limits, operations and logins), `api.rs` (identity, BOLA, the OpenAPI
//! spec), `waf.rs` (the WAF and near-duplicates), `behaviour.rs` (the engine).

pub(super) mod api;
pub(super) mod behaviour;
pub(super) mod gatekeeper;
pub(super) mod waf;
