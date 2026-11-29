//! Hardening: security headers, data-leak blocking, origin authentication, the
//! `[deception]` decoys, and sensitive-data classification (endpoint labels, decision-log
//! masking).

pub mod classify;
pub mod decoys;
pub mod exploit;
pub mod headers;
pub mod leaks;
pub mod origin_auth;
