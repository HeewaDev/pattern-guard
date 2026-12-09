//! Regression tests for WAF bypasses found in the 2026-11 security review. Each class
//! has attacks that must now block (score ≥ 7) and benign look-alikes that must not.
//!
//! One file per attack class; `harness.rs` holds what they share.

mod bodies;
mod harness;
mod headers;
mod limits;
mod multipart;
mod paranoia;
mod php;
mod shell;
mod sql;
mod traversal;
mod xss;
