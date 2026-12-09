//! The `path` file's format: one save of the reputation entries, the `[deception]` marks
//! and a generated challenge key, as it is written to disk.

use serde::{Deserialize, Serialize};

use crate::policy::deception::MarkKind;

/// Format of the `path` file (the engine file carries the engine's own version).
pub(super) const FORMAT: u32 = 1;

#[derive(Serialize, Deserialize)]
pub(super) struct Persisted {
    pub(super) format: u32,
    /// Unix time of the save.
    pub(super) saved_at: u64,
    /// Hex; only a generated key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) challenge_secret: Option<String>,
    pub(super) intel: Vec<Reputation>,
    /// Absent from files of builds without `[deception]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) decoy_marks: Vec<DecoyMark>,
}

/// A `[deception]` mark (see `policy::deception::SavedMark`).
#[derive(Serialize, Deserialize)]
pub(super) struct DecoyMark {
    pub(super) kind: MarkKind,
    /// The subnet, or the hashes that identify a fingerprint or an account.
    pub(super) target: String,
    /// The client whose touch left it (`/bans/unban` of it lifts the mark).
    pub(super) by: String,
    /// Unix time.
    pub(super) expires: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Reputation {
    /// An address or a CIDR.
    pub(super) target: String,
    pub(super) action: Action,
    pub(super) source: String,
    pub(super) reason: String,
    /// Unix time; `None` = never.
    pub(super) expires: Option<u64>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Action {
    Ban,
    Challenge,
}
