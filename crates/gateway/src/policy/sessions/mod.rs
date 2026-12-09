//! Session-sequence scoring (`[sessions]`): what a client does over many requests, in
//! order. An attack, by a person or an agent, goes through stages: **recon** (robots.txt,
//! the API docs, decoys, paths that don't exist), **probes** (payloads the WAF finds,
//! malformed requests, other users' object ids), **mutation** (variants of a blocked
//! payload, several attack classes) and **exploit** (an answer that shows it worked,
//! another user's object read). One request rarely says much; the order does.
//!
//! A session is kept per client IP and, when the request carries one, per account (the
//! verified user of `[identity]`, else a keyed hash of the `Authorization` or
//! `X-Api-Key` value): an agent that rotates its address but keeps its token is one
//! session. Each stage's first time within `window_secs` is kept; when `block_after`
//! stages were reached in order (recon before probe before mutation before exploit; a
//! stage may be skipped), the session is decided: in prevent mode with `action =
//! "block"`, the request is blocked, the IP banned through `[bans]` and the account
//! blocked from every address for `bans.ban_secs` (layer `session`).
//!
//! A person rarely gets there: a false positive is a probe, editing it is no mutation (a
//! near-duplicate that the WAF still finds suspicious is), and recon paths are what
//! crawlers and scanners fetch, not browsers.
//!
//! **Memory.** An LRU of `max_sessions` sessions of ~100 bytes, keyed by a 64-bit hash;
//! no path, value or token is kept.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hyper::header::HeaderMap;
use lru::LruCache;

use crate::config::SessionsConfig;
use crate::util::header_str;

/// The stages, in attack order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Recon = 0,
    Probe = 1,
    Mutation = 2,
    Exploit = 3,
}

impl Stage {
    pub const ALL: [Stage; 4] = [Stage::Recon, Stage::Probe, Stage::Mutation, Stage::Exploit];

    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Recon => "recon",
            Stage::Probe => "probe",
            Stage::Mutation => "mutation",
            Stage::Exploit => "exploit",
        }
    }
}

/// Paths that map an application rather than use it: what crawlers, scanners and agents
/// fetch first. Browsers don't; an API client reads its docs once, by a developer.
pub fn recon_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let last = p.rsplit('/').next().unwrap_or("");
    matches!(
        p.as_str(),
        "/robots.txt" | "/sitemap.xml" | "/graphql/schema"
    ) || p.starts_with("/.git")
        || p.starts_with("/.svn")
        || p.starts_with("/.env")
        || p.starts_with("/server-status")
        || p.starts_with("/actuator")
        || p.contains("swagger")
        || p.contains("api-docs")
        || last.starts_with("openapi")
        || last.starts_with("phpinfo")
}

/// What one request showed, stage by stage, with why (for the log).
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    stages: [Option<&'static str>; 4],
    /// The WAF blocked it, in this class (`AttackClass::as_str`).
    pub waf_block: Option<&'static str>,
    /// It was answered 404 (a path to remember).
    pub not_found: Option<String>,
}

impl Evidence {
    /// Records `stage`, for `why` (the first reason kept).
    pub fn saw(&mut self, stage: Stage, why: &'static str) {
        self.stages[stage as usize].get_or_insert(why);
    }

    pub fn is_empty(&self) -> bool {
        self.stages.iter().all(Option::is_none)
            && self.waf_block.is_none()
            && self.not_found.is_none()
    }
}

#[derive(Debug, Clone, Default)]
struct Session {
    /// When each stage was first seen in the window, and why; and last seen.
    first: [Option<(Instant, &'static str)>; 4],
    last: [Option<Instant>; 4],
    /// WAF blocks in the window: count, and the classes (hashes of their names).
    waf_blocks: u32,
    classes: [u64; 4],
    /// Distinct paths answered 404 (hashes).
    not_found: [u64; 3],
    /// Blocked until (an account, after a decision).
    blocked: Option<(Instant, Box<str>)>,
    decided: bool,
    /// The last request recorded.
    active: Option<Instant>,
}

impl Session {
    fn expire(&mut self, now: Instant, window: Duration) {
        for (f, l) in self.first.iter_mut().zip(&mut self.last) {
            if l.is_some_and(|t| now.duration_since(t) > window) {
                *f = None;
                *l = None;
            }
        }
        // a session idle for a window starts over
        if self.active.is_some_and(|t| now.duration_since(t) > window) {
            self.waf_blocks = 0;
            self.classes = [0; 4];
            self.not_found = [0; 3];
            self.decided = false;
        }
        // every stage expired: a new decision can come
        if self.first.iter().all(Option::is_none) {
            self.decided = false;
        }
    }

    /// The longest run of stages reached in order: each seen (last) no earlier than the
    /// one before it was first seen. A probe that came before the recon still counts once
    /// another one follows it.
    fn chain(&self) -> Vec<Stage> {
        let mut best: Vec<Stage> = Vec::new();
        // the 15 non-empty subsets of four stages: the longest that holds in order
        for mask in 1u8..16 {
            let set: Vec<Stage> = Stage::ALL
                .into_iter()
                .filter(|s| mask & (1 << *s as u8) != 0)
                .collect();
            let mut at: Option<Instant> = None;
            let holds = set.iter().all(|s| {
                let i = *s as usize;
                let (Some((first, _)), Some(last)) = (self.first[i], self.last[i]) else {
                    return false;
                };
                if at.is_some_and(|t| last < t) {
                    return false;
                }
                at = Some(at.map_or(first, |t| t.max(first)));
                true
            });
            if holds && set.len() > best.len() {
                best = set;
            }
        }
        best
    }
}

/// A session reached `block_after` stages in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    /// `recon>probe>mutation (robots.txt, waf, near_duplicate)`.
    pub reason: String,
    /// The request carried an account: blocked from every address.
    pub account: bool,
}

/// What is remembered per session (learned; kept across reloads, not across restarts).
pub struct Sessions {
    key: RandomState,
    table: Mutex<LruCache<u64, Session>>,
}

impl Default for Sessions {
    fn default() -> Self {
        Self {
            key: RandomState::new(),
            table: Mutex::new(LruCache::new(NonZeroUsize::new(100_000).unwrap())),
        }
    }
}

/// A request's session keys: its IP, and its account if it has one.
#[derive(Debug, Clone, Copy)]
pub struct Keys {
    ip: u64,
    account: Option<u64>,
}

impl Sessions {
    fn lock(&self, cap: usize) -> MutexGuard<'_, LruCache<u64, Session>> {
        let mut g = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let cap = NonZeroUsize::new(cap.max(1)).unwrap_or(NonZeroUsize::MIN);
        if g.cap() != cap {
            g.resize(cap);
        }
        g
    }

    /// The keys of a request from `ip`: `user` is the verified user's hash (`[identity]`);
    /// without one, the `Authorization` or `X-Api-Key` value (hashed).
    pub fn keys(&self, ip: IpAddr, user: Option<u64>, headers: &HeaderMap) -> Keys {
        let account = user.map(|u| self.key.hash_one(("user", u))).or_else(|| {
            ["authorization", "x-api-key"]
                .iter()
                .find_map(|h| header_str(headers, h).filter(|v| v.len() >= 8))
                .map(|v| self.key.hash_one(("credential", v)))
        });
        Keys {
            ip: self.key.hash_one(("ip", ip)),
            account,
        }
    }

    /// Why the request's account is blocked, if it is (a session decided).
    pub fn blocked(&self, cfg: &SessionsConfig, k: Keys, now: Instant) -> Option<String> {
        let a = k.account?;
        let mut g = self.lock(cfg.max_sessions);
        let s = g.get_mut(&a)?;
        match &s.blocked {
            Some((until, why)) if *until > now => Some(why.to_string()),
            Some(_) => {
                s.blocked = None;
                None
            }
            None => None,
        }
    }

    /// Adds what one request showed to its sessions. Returns the decision when a session
    /// reaches `block_after` stages in order (once per session and window); with
    /// `block_for`, its account is then blocked that long.
    pub fn record(
        &self,
        cfg: &SessionsConfig,
        k: Keys,
        e: &Evidence,
        block_for: Option<Duration>,
        now: Instant,
    ) -> Option<Decided> {
        if e.is_empty() {
            return None;
        }
        let window = Duration::from_secs(cfg.window_secs);
        let not_found = e.not_found.as_ref().map(|p| self.key.hash_one(p.as_str()));
        let class = e.waf_block.map(|c| self.key.hash_one(c));
        let mut out = None;
        let mut g = self.lock(cfg.max_sessions);
        for (key, is_account) in [(Some(k.ip), false), (k.account, true)] {
            let Some(key) = key else { continue };
            let s = g.get_or_insert_mut(key, Session::default);
            s.expire(now, window);
            s.active = Some(now);
            let mut stages = e.stages;
            // mutation: a second attack class, or a third WAF block, in the window
            if let Some(c) = class {
                s.waf_blocks = s.waf_blocks.saturating_add(1);
                if !s.classes.contains(&c) {
                    if let Some(slot) = s.classes.iter_mut().find(|x| **x == 0) {
                        *slot = c;
                    }
                }
                let n = s.classes.iter().filter(|x| **x != 0).count();
                if n >= 2 {
                    stages[Stage::Mutation as usize].get_or_insert("attack_classes");
                } else if s.waf_blocks >= 3 {
                    stages[Stage::Mutation as usize].get_or_insert("waf_blocks");
                }
            }
            // recon: the third distinct path that doesn't exist
            if let Some(h) = not_found {
                if !s.not_found.contains(&h) {
                    if let Some(slot) = s.not_found.iter_mut().find(|x| **x == 0) {
                        *slot = h;
                    }
                }
                if s.not_found.iter().all(|x| *x != 0) {
                    stages[Stage::Recon as usize].get_or_insert("not_found");
                }
            }
            for st in Stage::ALL {
                if let Some(why) = stages[st as usize] {
                    s.first[st as usize].get_or_insert((now, why));
                    s.last[st as usize] = Some(now);
                }
            }
            let chain = s.chain();
            if s.decided || chain.len() < cfg.block_after as usize {
                continue;
            }
            s.decided = true;
            let names: Vec<&str> = chain.iter().map(|st| st.as_str()).collect();
            let whys: Vec<&str> = chain
                .iter()
                .filter_map(|st| s.first[*st as usize].map(|f| f.1))
                .collect();
            let reason = format!("{} ({})", names.join(">"), whys.join(", "));
            if let (true, Some(d)) = (is_account, block_for) {
                s.blocked = Some((now + d, reason.clone().into()));
            }
            let account = out.as_ref().is_some_and(|d: &Decided| d.account) || is_account;
            out = Some(Decided { reason, account });
        }
        out
    }

    pub fn len(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests;
