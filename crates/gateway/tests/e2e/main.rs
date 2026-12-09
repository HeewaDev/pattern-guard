//! End-to-end: real upstream app + gateway + HTTP client over TCP.
//!
//! One test binary: `harness` holds the upstreams, gateway starters and clients the
//! features share; every other module is one feature (or a folder, when its tests need
//! more than one file).

mod admin;
mod api;
mod authz;
mod bans;
mod behaviour;
mod block_response;
mod bola;
mod challenge;
mod deception;
mod detect_mode;
mod exploits;
mod gatekeeper;
mod harness;
mod identity;
mod intel;
mod lifecycle;
mod proxy;
mod responses;
mod sessions;
mod tls;
mod waf;
mod websocket;
