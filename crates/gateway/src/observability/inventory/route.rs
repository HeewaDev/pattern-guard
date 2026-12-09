//! A route as the inventory keeps it: its counts, its parameters and their types.

use std::collections::BTreeMap;

use serde::Serialize;

use super::MAX_STATUSES;
use super::observe::Observation;
use crate::observability::apispec::ApiSpec;

/// What a parameter value looks like. The value itself is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Integer,
    Number,
    Boolean,
    Uuid,
    Email,
    Date,
    DateTime,
    String,
    Null,
    Object,
    Array,
}

pub const N_TYPES: usize = 11;

impl ValueType {
    pub const ALL: [ValueType; N_TYPES] = [
        ValueType::Integer,
        ValueType::Number,
        ValueType::Boolean,
        ValueType::Uuid,
        ValueType::Email,
        ValueType::Date,
        ValueType::DateTime,
        ValueType::String,
        ValueType::Null,
        ValueType::Object,
        ValueType::Array,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ValueType::Integer => "integer",
            ValueType::Number => "number",
            ValueType::Boolean => "boolean",
            ValueType::Uuid => "uuid",
            ValueType::Email => "email",
            ValueType::Date => "date",
            ValueType::DateTime => "date-time",
            ValueType::String => "string",
            ValueType::Null => "null",
            ValueType::Object => "object",
            ValueType::Array => "array",
        }
    }

    pub(super) fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct RouteStat {
    pub requests: u64,
    pub blocked: u64,
    pub statuses: BTreeMap<u16, u64>,
    pub first_seen: u64,
    pub last_seen: u64,
    /// Responses of the application itself: not blocked, and not 404, 405, 410, 501, 502
    /// or 504. A route that was never served may not exist (a scanner's probe).
    pub served: u64,
}

/// One parameter of a route: how often each type was seen, and when.
#[derive(Debug, Clone, Default)]
pub struct ParamStat {
    pub types: [u32; N_TYPES],
    /// Requests that carried it.
    pub seen: u64,
    pub first_seen: u64,
    pub last_seen: u64,
}

impl ParamStat {
    /// The most frequent type.
    pub fn main_type(&self) -> ValueType {
        let mut best = (ValueType::String, 0);
        for t in ValueType::ALL {
            if self.types[t.index()] > best.1 {
                best = (t, self.types[t.index()]);
            }
        }
        best.0
    }
}

#[derive(Debug, Clone, Default)]
pub struct Route {
    pub stats: RouteStat,
    /// Clean, served requests whose parameters and auth were recorded.
    pub sampled: u64,
    /// Of those, the ones that carried credentials, and which kinds.
    pub auth_with: u64,
    pub auth_schemes: u8,
    /// `query:<name>`, `form:<name>`, `json:<path>` (`user.email`, `items[].sku`).
    pub params: BTreeMap<String, ParamStat>,
    /// A shadow-API alert was raised for it.
    pub shadow_reported: bool,
    /// Sensitive data its sampled responses held (bits of [`Class`]), and how many were
    /// classified (`[api] classify_one_in`).
    ///
    /// [`Class`]: crate::hardening::classify::Class
    pub data_classes: u8,
    pub responses_classified: u64,
    /// The operation documenting it in the spec of this id, if any.
    pub(super) spec_match: Option<(u64, Option<usize>)>,
    /// Confirmed (documented, or evidence from enough clients), else on probation.
    pub confirmed: bool,
    /// On probation: the distinct clients evidence came from (hashed, see
    /// `discovery::client_key`), and the distinct days (UTC) it came on, at most
    /// `[api] confirm_clients` each.
    pub(super) clients: Vec<u64>,
    pub(super) days: Vec<u32>,
}

impl Route {
    pub(super) fn new(now: u64) -> Self {
        Self {
            stats: RouteStat {
                first_seen: now,
                last_seen: now,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub(super) fn count(&mut self, o: &Observation<'_>) {
        let s = &mut self.stats;
        s.requests += 1;
        s.blocked += o.blocked as u64;
        s.served += o.served as u64;
        s.last_seen = o.now;
        if s.statuses.len() < MAX_STATUSES || s.statuses.contains_key(&o.status) {
            *s.statuses.entry(o.status).or_default() += 1;
        }
    }

    /// The index of the operation of `spec` documenting this route.
    pub(crate) fn documented_by(
        &self,
        spec: &ApiSpec,
        method: &str,
        template: &str,
    ) -> Option<usize> {
        match self.spec_match {
            Some((id, i)) if id == spec.id => i,
            _ => spec.find(method, template),
        }
    }
}
