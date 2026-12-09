//! Resource limits end to end: real upstream + gateway over TCP, raw HTTP/1.1 so a test
//! can trickle, stall or oversize any part of a request.
//!
//! One test binary: `harness` holds the upstream app, the gateway starters and the raw
//! HTTP/1.1 client the limits share; every other module is one limit.

mod bodies;
mod decision_log;
mod harness;
mod inventory;
mod malformed;
mod reputation;
mod slow_headers;
mod slow_readers;
mod slow_upstream;
