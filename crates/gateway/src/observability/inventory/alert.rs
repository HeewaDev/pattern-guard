//! Alerts (shadow, zombie, change) and the use of spec operations they are judged by.

use super::route::ValueType;

/// Use of one spec operation, for zombie detection.
#[derive(Debug, Clone, Default)]
pub(crate) struct OpUse {
    /// When the operation was first seen in a loaded spec.
    pub since: u64,
    pub last_used: Option<u64>,
    /// A zombie alert was raised (cleared by the next use).
    pub zombie: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    /// Served by the application, not in the spec.
    Shadow,
    /// In the spec, unused for `zombie_after_days`.
    Zombie,
    /// A parameter the route didn't have, or the spec doesn't declare.
    Change,
}

impl AlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AlertKind::Shadow => "shadow",
            AlertKind::Zombie => "zombie",
            AlertKind::Change => "change",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub kind: AlertKind,
    /// `METHOD /template`, or for a zombie `METHOD /spec/path`.
    pub route: String,
    /// Change: the parameter key and its type.
    pub param: Option<(String, ValueType)>,
    /// The documenting spec operation's path (change on a documented route).
    pub spec_path: Option<String>,
    /// Zombie: when it was last used (`None`: never since it was first seen).
    pub last_used: Option<u64>,
    pub unused_days: u64,
    /// Within the alert-line budget (every alert is counted in the metric).
    pub logged: bool,
}

impl Alert {
    pub(super) fn new(kind: AlertKind, route: String) -> Self {
        Self {
            kind,
            route,
            param: None,
            spec_path: None,
            last_used: None,
            unused_days: 0,
            logged: false,
        }
    }
}
