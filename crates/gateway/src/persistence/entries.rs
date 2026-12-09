//! The `path` file's entries across a restart: each reputation entry and `[deception]`
//! mark leaves the live state with its expiry as Unix time, and comes back with no more
//! time than it had left at the save, nor than its source can give now.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::config::{FeedKind, GatewayConfig};
use crate::intel::{IntelAction, IntelEntry, IntelStore};
use crate::ipnet::{Cidr, any_contains};
use crate::policy::bans;
use crate::policy::deception::{MarkKind, Marks, SavedMark};
use crate::state::{Compiled, State};
use crate::util::now_secs;

use super::format::{Action, DecoyMark, Reputation};

/// The longest a CrowdSec decision lasts (`intel::crowdsec` caps durations at a year).
const CROWDSEC_MAX_SECS: u64 = 365 * 86_400;

/// Longest `reason` kept from the file (the decision log cuts reasons at the same size).
pub(super) const MAX_REASON_BYTES: usize = 512;

/// `x` as Unix time, rounded up, so a restored entry never ends early.
fn unix_expiry(x: Instant, now: Instant, now_unix: u64) -> u64 {
    let left = x.saturating_duration_since(now);
    now_unix + left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

pub(super) fn export_intel(store: &IntelStore) -> Vec<Reputation> {
    let (now, now_unix) = (Instant::now(), now_secs());
    store
        .export()
        .into_iter()
        .map(|(target, e)| Reputation {
            target,
            action: match e.action {
                IntelAction::Ban => Action::Ban,
                IntelAction::Challenge => Action::Challenge,
            },
            source: e.source,
            reason: e.reason,
            expires: e.expires.map(|x| unix_expiry(x, now, now_unix)),
        })
        .collect()
}

pub(super) fn export_marks(marks: &Marks) -> Vec<DecoyMark> {
    let (now, now_unix) = (Instant::now(), now_secs());
    (marks.export(now).into_iter())
        .map(|m| DecoyMark {
            kind: m.kind,
            target: m.target,
            by: m.by.to_string(),
            expires: unix_expiry(m.until, now, now_unix),
        })
        .collect()
}

/// How long a restored entry of `source` may last, if the config produces that source:
/// `(longest expiry in seconds, whether it may never expire)`.
fn source_limit(cfg: &GatewayConfig, source: &str) -> Option<(u64, bool)> {
    if source == bans::SOURCE {
        let b = &cfg.bans;
        return Some((
            b.max_ban_secs.max(b.ban_secs).max(cfg.traps.ban_secs),
            false,
        ));
    }
    if source.starts_with("crowdsec:") {
        return cfg.crowdsec.enabled.then_some((CROWDSEC_MAX_SECS, true));
    }
    let kind = match source {
        "suricata" => FeedKind::Suricata,
        "wazuh" => FeedKind::Wazuh,
        _ => return None,
    };
    (cfg.feeds.iter())
        .filter(|f| f.kind == kind)
        .map(|f| f.block_secs)
        .max()
        .map(|secs| (secs, false))
}

/// A gateway ban names one host: an address, or the `/64` that merges one host's IPv6
/// addresses (`IntelStore::add_aggregated`). Never a wider range such as `0.0.0.0/0`.
fn is_host(c: Cidr) -> bool {
    c.is_single()
        || matches!(c.addr(), std::net::IpAddr::V6(a) if Cidr::parse(&format!("{a}/64")) == Some(c))
}

/// `s` cut to at most `max` bytes, at a character boundary.
fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// What restoring the reputation entries did.
#[derive(Default)]
pub(super) struct Counts {
    pub(super) restored: usize,
    pub(super) expired: usize,
    /// From a source the config doesn't produce (switched off, or unknown).
    pub(super) unconfigured: usize,
    /// Unparsable target, a gateway ban that isn't one host or never expires.
    pub(super) invalid: usize,
}

/// Puts the reputation entries of `saved` into the store (see the module docs).
pub(super) fn restore_intel(
    state: &State,
    cfg: &GatewayConfig,
    saved: Vec<Reputation>,
    saved_at: u64,
) -> Counts {
    let (now, now_unix) = (Instant::now(), now_secs());
    // time since the save; 0 if the clock is now behind it
    let since = now_unix.saturating_sub(saved_at);
    let mut n = Counts::default();
    for r in saved {
        let Some((max_secs, may_be_permanent)) = source_limit(cfg, &r.source) else {
            n.unconfigured += 1;
            continue;
        };
        let Some(target) = Cidr::parse(&r.target) else {
            n.invalid += 1;
            continue;
        };
        if r.source == bans::SOURCE && !is_host(target) {
            n.invalid += 1;
            continue;
        }
        let left = match r.expires {
            Some(t) => match remaining(t, saved_at, since) {
                Some(left) => Some(left.min(max_secs)),
                None => {
                    n.expired += 1;
                    continue;
                }
            },
            None if may_be_permanent => None,
            None => {
                n.invalid += 1;
                continue;
            }
        };
        let action = match r.action {
            Action::Ban => IntelAction::Ban,
            Action::Challenge => IntelAction::Challenge,
        };
        state.learned.intel.add(
            target,
            IntelEntry {
                action,
                source: r.source,
                reason: cut(r.reason, MAX_REASON_BYTES),
                expires: left.map(|s| now + Duration::from_secs(s)),
            },
        );
        n.restored += 1;
    }
    n
}

/// What was left of an entry that ends at `expires` (Unix time) at the save, minus the
/// time `since` the save: never more. `None` when that is nothing.
fn remaining(expires: u64, saved_at: u64, since: u64) -> Option<u64> {
    (expires.saturating_sub(saved_at).checked_sub(since)).filter(|&left| left > 0)
}

/// What restoring the decoy marks did.
#[derive(Default)]
pub(super) struct MarkCounts {
    pub(super) restored: usize,
    /// Expired, or of a kind `[deception]` doesn't use now.
    pub(super) dropped: usize,
    /// Unparsable target or client.
    pub(super) invalid: usize,
}

/// Puts the `[deception]` marks of `saved` back: only of the kinds `[deception]` uses
/// now, for at most what a gateway ban can last, and never a subnet mark left by a
/// client that is now a trusted proxy (the touch would not have left it).
pub(super) fn restore_marks(
    c: &Compiled,
    marks: &Marks,
    saved: Vec<DecoyMark>,
    saved_at: u64,
) -> MarkCounts {
    let mut n = MarkCounts::default();
    let Some(d) = &c.deception else {
        n.dropped = saved.len();
        return n;
    };
    let (now, now_unix) = (Instant::now(), now_secs());
    let since = now_unix.saturating_sub(saved_at);
    let max_secs = source_limit(&c.cfg, bans::SOURCE).map_or(0, |(secs, _)| secs);
    for m in saved {
        let Ok(by) = m.by.parse::<IpAddr>() else {
            n.invalid += 1;
            continue;
        };
        let used = match m.kind {
            MarkKind::Subnet => d.cfg.challenge_subnet && !any_contains(&c.trusted, by),
            MarkKind::Fingerprint => d.cfg.challenge_fingerprint,
            MarkKind::Account => d.cfg.ban_accounts,
        };
        let left = remaining(m.expires, saved_at, since).filter(|_| used);
        let Some(left) = left else {
            n.dropped += 1;
            continue;
        };
        let until = now + Duration::from_secs(left.min(max_secs));
        let (kind, target) = (m.kind, m.target);
        if marks.restore(SavedMark {
            kind,
            target,
            by,
            until,
        }) {
            n.restored += 1;
        } else {
            n.invalid += 1;
        }
    }
    n
}
