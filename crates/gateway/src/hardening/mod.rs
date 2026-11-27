//! Response hardening: security headers, data-leak blocking, the `[deception]` decoys, and
//! sensitive-data classification (endpoint labels, decision-log masking).

pub mod classify;
pub mod decoys;
pub mod headers;
pub mod leaks;
