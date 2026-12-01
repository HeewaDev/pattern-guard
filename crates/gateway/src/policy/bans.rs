//! Escalating bans (fail2ban / CrowdSec style) and honeypot traps.
//!
//! Bans are written to the shared intel store with source `gateway:ban`, so they are
//! enforced like any other reputation entry, expire on their own and show up in
//! `/bans` on the admin port.
//!
//! The store keeps at most `limits.max_bans` of them (the one closest to expiry is
//! dropped first), and merges IPv6 bans that share a `/64` into one `/64` ban.
//!
//! [`Bans`] is the policy (`[bans]`, `[traps]`; compiled), [`Offenders`] the recent
//! blocks and ban counts per IP (learned).

use std::collections::VecDeque;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use lru::LruCache;

use crate::config::{BanConfig, TrapConfig};
use crate::intel::{IntelAction, IntelEntry, IntelStore};

pub const SOURCE: &str = "gateway:ban";

#[derive(Default)]
struct Offender {
    recent: VecDeque<Instant>,
    bans: u32,
    /// Blocks that were not enforced (detect mode, a layer in `detect_layers`): their
    /// recent ones, the bans they would have made, and until when the last of them would
    /// have lasted. Kept apart from `recent` and `bans`, so an unenforced block never
    /// brings a real ban closer or makes one longer. (At most `threshold` entries each.)
    would_recent: VecDeque<Instant>,
    would_bans: u32,
    would_until: Option<Instant>,
}

/// Counts a block at `now` in `recent`; whether it is the `threshold`-th within the
/// window (the count then starts again).
fn counts(recent: &mut VecDeque<Instant>, now: Instant, cfg: &BanConfig) -> bool {
    let window = Duration::from_secs(cfg.window_secs.max(1));
    while recent
        .front()
        .is_some_and(|t| now.duration_since(*t) > window)
    {
        recent.pop_front();
    }
    recent.push_back(now);
    if (recent.len() as u32) < cfg.threshold {
        return false;
    }
    recent.clear();
    true
}

/// The ban and trap policy (compiled; rebuilt on reload).
pub struct Bans {
    cfg: BanConfig,
    traps: TrapConfig,
}

/// Recent blocks and earlier bans per IP, for the threshold and the escalation
/// (learned; kept across reloads).
pub struct Offenders(Mutex<LruCache<IpAddr, Offender>>);

impl Default for Offenders {
    fn default() -> Self {
        Self(Mutex::new(LruCache::new(
            NonZeroUsize::new(100_000).unwrap(),
        )))
    }
}

impl Offenders {
    fn lock(&self) -> std::sync::MutexGuard<'_, LruCache<IpAddr, Offender>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Bans {
    pub fn new(cfg: BanConfig, traps: TrapConfig) -> Self {
        Self { cfg, traps }
    }

    /// The trap prefix this path hits, if any.
    pub fn trap(&self, path: &str) -> Option<&str> {
        let path = crate::policy::path::PathView::new(path);
        self.traps
            .paths
            .iter()
            .find(|p| path.protects_prefix(p))
            .map(String::as_str)
    }

    /// Records an enforced block; returns the ban length if this block triggered a ban.
    pub fn record_block(
        &self,
        offenders: &Offenders,
        ip: IpAddr,
        intel: &IntelStore,
    ) -> Option<Duration> {
        self.record_block_at(offenders, ip, intel, Instant::now())
    }

    fn record_block_at(
        &self,
        offenders: &Offenders,
        ip: IpAddr,
        intel: &IntelStore,
        now: Instant,
    ) -> Option<Duration> {
        if !self.cfg.enabled {
            return None;
        }
        let mut g = offenders.lock();
        let o = g.get_or_insert_mut(ip, Offender::default);
        if !counts(&mut o.recent, now, &self.cfg) {
            return None;
        }
        let secs = self.duration_for(o.bans, self.cfg.ban_secs);
        o.bans += 1;
        let reason = format!(
            "{} blocks within {}s (ban #{})",
            self.cfg.threshold, self.cfg.window_secs, o.bans
        );
        drop(g);
        add_ban(intel, ip, secs, reason, now);
        Some(Duration::from_secs(secs))
    }

    /// A block that is not enforced (detect mode, or a layer in `detect_layers`): counts
    /// it, and returns the length of the ban it would have triggered. Nothing is banned:
    /// no entry reaches the intel store or `[crowdsec] push`, so nothing is enforced here
    /// or elsewhere, now or after a switch to prevent mode, and the count is kept apart
    /// from the enforced blocks'. While that ban would have lasted, further blocks count
    /// towards nothing, as a banned client's requests are refused by the ban itself.
    pub fn would_ban(&self, offenders: &Offenders, ip: IpAddr) -> Option<Duration> {
        self.would_ban_at(offenders, ip, Instant::now())
    }

    fn would_ban_at(&self, offenders: &Offenders, ip: IpAddr, now: Instant) -> Option<Duration> {
        if !self.cfg.enabled {
            return None;
        }
        let mut g = offenders.lock();
        let o = g.get_or_insert_mut(ip, Offender::default);
        if o.would_until.is_some_and(|until| now < until) {
            return None;
        }
        if !counts(&mut o.would_recent, now, &self.cfg) {
            return None;
        }
        let secs = self.duration_for(o.would_bans, self.cfg.ban_secs);
        o.would_bans += 1;
        o.would_until = Some(now + Duration::from_secs(secs));
        Some(Duration::from_secs(secs))
    }

    /// Bans immediately (traps); counts towards escalation.
    pub fn ban_now(
        &self,
        offenders: &Offenders,
        ip: IpAddr,
        intel: &IntelStore,
        reason: String,
    ) -> Duration {
        let now = Instant::now();
        let mut g = offenders.lock();
        let o = g.get_or_insert_mut(ip, Offender::default);
        let secs = self.duration_for(o.bans, self.traps.ban_secs);
        o.bans += 1;
        drop(g);
        add_ban(intel, ip, secs, reason, now);
        Duration::from_secs(secs)
    }

    /// Bans immediately for `ban_secs`, escalating like a repeat-offender ban (e.g. on
    /// near-duplicate payloads); `None` when `[bans]` is disabled.
    pub fn ban_offender(
        &self,
        offenders: &Offenders,
        ip: IpAddr,
        intel: &IntelStore,
        reason: String,
    ) -> Option<Duration> {
        if !self.cfg.enabled {
            return None;
        }
        let now = Instant::now();
        let mut g = offenders.lock();
        let o = g.get_or_insert_mut(ip, Offender::default);
        o.recent.clear();
        let secs = self.duration_for(o.bans, self.cfg.ban_secs);
        o.bans += 1;
        drop(g);
        add_ban(intel, ip, secs, reason, now);
        Some(Duration::from_secs(secs))
    }

    fn duration_for(&self, previous_bans: u32, base: u64) -> u64 {
        let factor = self.cfg.escalation.powi(previous_bans.min(32) as i32);
        ((base as f64 * factor) as u64).min(self.cfg.max_ban_secs.max(base))
    }
}

/// Bounded by `limits.max_bans` (the store evicts the ban closest to expiry), and IPv6
/// bans of one `/64` are merged into a single `/64` ban (see `IntelStore::add_aggregated`),
/// so a client rotating addresses can't grow the store one entry per request.
fn add_ban(intel: &IntelStore, ip: IpAddr, secs: u64, reason: String, now: Instant) {
    // `[crowdsec] push`: shared, so CrowdSec's bouncers enforce it too
    intel.queue_push(crate::intel::PushedBan {
        ip,
        secs,
        reason: reason.clone(),
        at: std::time::SystemTime::now(),
    });
    intel.add_aggregated(
        ip,
        IntelEntry {
            action: IntelAction::Ban,
            source: SOURCE.into(),
            reason,
            expires: Some(now + Duration::from_secs(secs)),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bans(toml: &str) -> Bans {
        let cfg = crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n{toml}"
        ))
        .unwrap();
        Bans::new(cfg.bans, cfg.traps)
    }

    #[test]
    fn threshold_window_and_escalation() {
        let b = bans(
            "[bans]\nthreshold = 3\nwindow_secs = 10\nban_secs = 60\nescalation = 2.0\nmax_ban_secs = 200\n",
        );
        let intel = IntelStore::default();
        let o = Offenders::default();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = Instant::now();
        assert!(b.record_block_at(&o, ip, &intel, t0).is_none());
        assert!(
            b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(1))
                .is_none()
        );
        // a block outside the window doesn't count with the old ones
        assert!(
            b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(20))
                .is_none()
        );
        assert!(
            b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(21))
                .is_none()
        );
        let first = b
            .record_block_at(&o, ip, &intel, t0 + Duration::from_secs(22))
            .unwrap();
        assert_eq!(first.as_secs(), 60);
        let e = intel.lookup(ip).unwrap();
        assert_eq!((e.action, e.source.as_str()), (IntelAction::Ban, SOURCE));
        for i in 0..2 {
            assert!(
                b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(30 + i))
                    .is_none()
            );
        }
        assert_eq!(
            b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(33))
                .unwrap()
                .as_secs(),
            120
        );
        for i in 0..2 {
            b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(40 + i));
        }
        assert_eq!(
            b.record_block_at(&o, ip, &intel, t0 + Duration::from_secs(43))
                .unwrap()
                .as_secs(),
            200,
            "capped"
        );
    }

    #[test]
    fn detect_mode_counts_the_bans_it_would_make_and_makes_none() {
        let b = bans(
            "[bans]\nthreshold = 3\nwindow_secs = 10\nban_secs = 60\nescalation = 2.0\nmax_ban_secs = 200\n",
        );
        let intel = IntelStore::default();
        let o = Offenders::default();
        let ip: IpAddr = "203.0.113.8".parse().unwrap();
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        assert!(b.would_ban_at(&o, ip, at(0)).is_none());
        assert!(b.would_ban_at(&o, ip, at(1)).is_none());
        assert_eq!(b.would_ban_at(&o, ip, at(2)).unwrap().as_secs(), 60);
        assert!(intel.lookup(ip).is_none(), "nothing is banned");
        // while it would have lasted, a banned client's requests count towards nothing
        for s in 3..60 {
            assert!(b.would_ban_at(&o, ip, at(s)).is_none(), "second {s}");
        }
        // after it: the count starts again, and the next would be longer
        assert!(b.would_ban_at(&o, ip, at(62)).is_none());
        assert!(b.would_ban_at(&o, ip, at(63)).is_none());
        assert_eq!(b.would_ban_at(&o, ip, at(64)).unwrap().as_secs(), 120);
        // switched to prevent mode: the first real ban is a first ban
        for s in 300..302 {
            assert!(b.record_block_at(&o, ip, &intel, at(s)).is_none());
        }
        assert_eq!(
            b.record_block_at(&o, ip, &intel, at(302))
                .unwrap()
                .as_secs(),
            60
        );
        assert!(intel.lookup(ip).is_some());
        // `detect_layers`: one client's watched blocks and enforced blocks, interleaved,
        // count apart: two of each make neither ban, the third enforced one bans
        let mixed: IpAddr = "203.0.113.10".parse().unwrap();
        for s in [400, 401] {
            assert!(b.would_ban_at(&o, mixed, at(s)).is_none());
            assert!(b.record_block_at(&o, mixed, &intel, at(s)).is_none());
        }
        assert!(intel.lookup(mixed).is_none());
        assert_eq!(
            b.record_block_at(&o, mixed, &intel, at(402))
                .unwrap()
                .as_secs(),
            60
        );
        assert!(intel.lookup(mixed).is_some());
        assert_eq!(b.would_ban_at(&o, mixed, at(402)).unwrap().as_secs(), 60);
        // disabled: nothing is counted
        let off = bans("[bans]\nenabled = false\n");
        for _ in 0..50 {
            assert!(off.would_ban(&o, "203.0.113.9".parse().unwrap()).is_none());
        }
    }

    #[test]
    fn traps_and_disabled() {
        let b = bans(
            "[bans]\nenabled = false\n[traps]\npaths = [\"/wp-login.php\", \"/.env\"]\nban_secs = 900\n",
        );
        let intel = IntelStore::default();
        let o = Offenders::default();
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        for _ in 0..50 {
            assert!(
                b.record_block(&o, ip, &intel).is_none(),
                "automatic bans disabled"
            );
        }
        assert_eq!(b.trap("/wp-login.php?x=1"), Some("/wp-login.php"));
        assert_eq!(b.trap("/shop"), None);
        assert_eq!(b.ban_now(&o, ip, &intel, "trap".into()).as_secs(), 900);
        assert!(intel.lookup(ip).is_some());
    }
}
