//! Deception (`[deception]`): decoys only an attacker touches, and what a touch costs.
//!
//! The decoys ([`Decoys`]) are derived per deployment with HMAC-SHA-256 from
//! `deception.secret`, or from the challenge key when that is not set. They differ from
//! site to site (nothing to fingerprint), stay the same across reloads and, with
//! `[persistence]` (which then saves a generated challenge key), across restarts:
//!
//! * a hidden link to an admin-looking route;
//! * an HTML comment naming an internal API endpoint and an API key;
//! * a honeypot field in same-origin POST forms. It names a form that doesn't exist, so
//!   browsers never submit it; only a client that builds the request from the markup does;
//! * `Disallow:` lines in robots.txt: the two routes above and two more.
//!
//! `hardening::decoys` puts them into responses. A **touch** is a request to a decoy
//! route, the key anywhere in a header, the target or the body, or a non-empty honeypot
//! field. Humans never see any of them, so a touch is near-certain proof of an attacker,
//! and it is handled as a trap hit (layer `trap`, reason `trap:decoy:<kind>`): the client
//! IP is banned at once (`[traps] ban_secs`, escalating like `[bans]`), and for as long:
//!
//! * the **account** is banned (blocked) when the request carries an identity that
//!   `[[operations]]` / `[[logins]]` hash from a header or cookie (a credential; never
//!   a raw value, never a claimed name from a query, form or JSON field);
//! * the client's **subnet** (/24, IPv6 /64) is **challenged**, not blocked, because
//!   innocent users share it;
//! * optionally its **fingerprint** (`client_ip.fingerprint_header`, only when it came
//!   through a trusted proxy) is challenged.
//!
//! Like traps, a touch records the bans in detect mode too; they are enforced only in
//! prevent mode. The marks ([`Marks`]) are learned state, each table capped, and
//! `[persistence]` saves them (hashes only, as here).

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use hmac::{Hmac, Mac};
use hyper::http::request::Parts;
use lru::LruCache;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::fields::{Body, Field, hash};
use super::operations::AccountKey;
use super::path::PathView;
use crate::challenge::{Challenger, hex, unhex};
use crate::config::DeceptionConfig;
use crate::ipnet::{Cidr, any_contains, normalize};
use crate::state::{Compiled, Learned};

/// Entries per mark table (subnets, fingerprints, accounts).
const MAX_MARKS: usize = 100_000;

const AREAS: &[&str] = &[
    "admin",
    "manage",
    "staff",
    "backoffice",
    "console",
    "ops",
    "portal",
];
const WORDS: &[&str] = &[
    "reports",
    "exports",
    "billing",
    "invoices",
    "accounts",
    "users",
    "audit",
    "settings",
    "metrics",
    "sync",
    "config",
    "orders",
    "payments",
    "tokens",
    "jobs",
    "queue",
    "logs",
    "uploads",
    "imports",
    "integrations",
    "webhooks",
    "partners",
    "inventory",
    "customers",
    "refunds",
    "payouts",
    "credentials",
    "sessions",
];
const APIS: &[&str] = &[
    "/api/internal/",
    "/api/v1/internal/",
    "/internal/api/",
    "/api/private/",
    "/api/v2/admin/",
];
const DIRS: &[&str] = &[
    "backup", "staging", "old", "dev", "test", "export", "archive", "tmp", "private", "legacy",
    "beta", "debug",
];
const KEY_PREFIXES: &[&str] = &[
    "api_live_",
    "svc_live_",
    "int_prod_",
    "key_live_",
    "tok_prod_",
];
const FIELDS: &[&str] = &[
    "website",
    "homepage",
    "company",
    "fax",
    "phone2",
    "nickname",
    "address2",
    "middle_name",
    "referral",
    "url",
];
/// What the comment says; `{e}` is the endpoint, `{k}` the key. Never `--` (it would end
/// the comment early).
const COMMENTS: &[&str] = &[
    "TODO: remove before release. Internal API: {e} (X-Api-Key: {k})",
    "internal endpoint {e}, auth: Bearer {k}",
    "debug: api={e} key={k}",
    "staging config: endpoint {e} token {k}",
];
const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Which decoy a request touched (the reason is `trap:decoy:<kind>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyKind {
    /// The hidden link.
    Link,
    /// The internal endpoint in the comment.
    Endpoint,
    /// A route only robots.txt names.
    Robots,
    /// The API key from the comment.
    Key,
    /// A filled honeypot form field.
    Field,
}

impl DecoyKind {
    pub const ALL: [DecoyKind; 5] = [
        DecoyKind::Link,
        DecoyKind::Endpoint,
        DecoyKind::Robots,
        DecoyKind::Key,
        DecoyKind::Field,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DecoyKind::Link => "link",
            DecoyKind::Endpoint => "endpoint",
            DecoyKind::Robots => "robots",
            DecoyKind::Key => "key",
            DecoyKind::Field => "field",
        }
    }
}

/// The decoys of one deployment.
pub struct Decoys {
    /// Hidden link target, e.g. `/staff/reports/4f1c2a9e`.
    pub link: String,
    pub link_text: String,
    /// The internal endpoint in the comment, e.g. `/api/internal/billing/7e3f01ab`.
    pub endpoint: String,
    /// Two more routes, named only in robots.txt (without the trailing `/`).
    pub robots: [String; 2],
    /// The fake API key.
    pub key: String,
    /// The comment's text (without `<!--` and `-->`).
    pub comment: String,
    /// The honeypot field's name and the (missing) form it names.
    pub field: String,
    pub form_id: String,
    key_re: Regex,
    field_re: Regex,
}

fn pick(b: u8, list: &[&'static str]) -> &'static str {
    list[b as usize % list.len()]
}

impl Decoys {
    /// Everything from one key: HMAC-SHA-256(key, label) per decoy.
    fn derive(key: &[u8]) -> Self {
        let h = |label: &str| -> [u8; 32] {
            let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
            m.update(b"pattern-guard deception v1|");
            m.update(label.as_bytes());
            m.finalize().into_bytes().into()
        };
        let l = h("link");
        let word = pick(l[1], WORDS);
        let link = format!("/{}/{word}/{}", pick(l[0], AREAS), hex(&l[2..6]));
        let mut link_text = word.to_string();
        link_text[..1].make_ascii_uppercase();
        let e = h("endpoint");
        let endpoint = format!(
            "{}{}/{}",
            pick(e[0], APIS),
            pick(e[1], WORDS),
            hex(&e[2..6])
        );
        let robots = ["robots-1", "robots-2"].map(|label| {
            let r = h(label);
            format!("/{}-{}", pick(r[0], DIRS), hex(&r[1..4]))
        });
        let k = h("key");
        let mut key = pick(k[0], KEY_PREFIXES).to_string();
        key.extend(k[1..].iter().map(|b| BASE62[*b as usize % 62] as char));
        let comment = pick(e[6], COMMENTS)
            .replace("{e}", &endpoint)
            .replace("{k}", &key);
        let f = h("field");
        let field = format!("{}_{}", pick(f[0], FIELDS), hex(&f[1..3]));
        let form_id = format!("form-{}", hex(&f[3..7]));
        let literal = |s: &str| Regex::new(&regex::escape(s)).expect("a literal");
        Decoys {
            key_re: literal(&key),
            field_re: literal(&field),
            link,
            link_text,
            endpoint,
            robots,
            key,
            comment,
            field,
            form_id,
        }
    }

    /// The decoy routes, as robots.txt lists them.
    pub fn disallowed(&self) -> [String; 4] {
        [
            self.link.clone(),
            self.endpoint.clone(),
            format!("{}/", self.robots[0]),
            format!("{}/", self.robots[1]),
        ]
    }

    /// Which decoy this request touches, if any.
    pub fn touched(&self, parts: &Parts, body: &[u8]) -> Option<DecoyKind> {
        let path = PathView::new(parts.uri.path());
        if path.protects_prefix(&self.link) {
            return Some(DecoyKind::Link);
        }
        if path.protects_prefix(&self.endpoint) {
            return Some(DecoyKind::Endpoint);
        }
        if self.robots.iter().any(|r| path.protects_prefix(r)) {
            return Some(DecoyKind::Robots);
        }
        let target = parts.uri.path_and_query().map_or("", |p| p.as_str());
        let key_in = |b: &[u8]| self.key_re.is_match(b);
        if key_in(target.as_bytes())
            || (target.contains('%') && key_in(crate::util::form_decode(target).as_bytes()))
            || key_in(body)
            || parts.headers.values().any(|v| {
                key_in(v.as_bytes()) || basic_credentials(v.as_bytes()).is_some_and(|d| key_in(&d))
            })
        {
            return Some(DecoyKind::Key);
        }
        // A form builder that fills every field fills this one; a browser never sends it.
        if self.field_re.is_match(target.as_bytes()) || self.field_re.is_match(body) {
            let form = Field::Form(self.field.clone());
            let query = Field::Query(self.field.clone());
            let b = Body::new(body, parts, form.body_path().into_iter().collect());
            if form.extract(parts, &b).is_some() || query.extract(parts, &b).is_some() {
                return Some(DecoyKind::Field);
            }
        }
        None
    }
}

/// The decoded user and password of an `Authorization: Basic …` value (an agent may try
/// the key as a password or user name).
fn basic_credentials(v: &[u8]) -> Option<Vec<u8>> {
    if !v.get(..6)?.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    base64_decode(v[6..].trim_ascii())
}

/// Standard base64 (padding optional); `None` on any other character.
fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s
        .strip_suffix(b"==")
        .or_else(|| s.strip_suffix(b"="))
        .unwrap_or(s);
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

/// The compiled `[deception]` section. The decoys are derived on first use, from the
/// challenge key as it is by then (a reload carries the previous key over after
/// compiling, see `reload.rs`).
pub struct Deception {
    pub cfg: DeceptionConfig,
    decoys: OnceLock<Decoys>,
}

impl Deception {
    /// `None` when deception is off.
    pub fn compile(cfg: &DeceptionConfig) -> Option<Self> {
        cfg.enabled.then(|| Self {
            cfg: cfg.clone(),
            decoys: OnceLock::new(),
        })
    }

    pub fn decoys(&self, challenger: &Challenger) -> &Decoys {
        self.decoys.get_or_init(|| {
            let key = (!self.cfg.secret.is_empty())
                .then(|| unhex(&self.cfg.secret))
                .flatten()
                .unwrap_or_else(|| challenger.derive("deception").to_vec());
            Decoys::derive(&key)
        })
    }
}

/// A /24 (IPv4) or /64 (IPv6): the network innocent neighbours of a client share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Subnet {
    V4(u32),
    V6(u64),
}

impl Subnet {
    fn of(ip: IpAddr) -> Self {
        match normalize(ip) {
            IpAddr::V4(v) => Subnet::V4(u32::from(v) >> 8),
            IpAddr::V6(v) => Subnet::V6((u128::from(v) >> 64) as u64),
        }
    }
}

impl Subnet {
    /// The network as [`fmt::Display`] writes it (`203.0.113.0/24`, `2001:db8::/64`).
    fn parse(s: &str) -> Option<Self> {
        let (addr, bits) = s.split_once('/')?;
        let subnet = match (addr.parse::<IpAddr>().ok()?, bits) {
            (a @ IpAddr::V4(_), "24") | (a @ IpAddr::V6(_), "64") => Subnet::of(a),
            _ => return None,
        };
        (subnet.to_string() == s).then_some(subnet)
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Subnet::V4(n) => write!(f, "{}/24", std::net::Ipv4Addr::from(n << 8)),
            Subnet::V6(n) => write!(f, "{}/64", std::net::Ipv6Addr::from((n as u128) << 64)),
        }
    }
}

/// Until when each subnet, fingerprint and account is marked by a touch (learned).
pub struct Marks(Mutex<Tables>);

/// A mark: until when, and the client whose touch left it (`POST /bans/unban` of that
/// client lifts it).
#[derive(Clone, Copy)]
struct Mark {
    until: Instant,
    by: IpAddr,
}

struct Tables {
    subnets: LruCache<Subnet, Mark>,
    fingerprints: LruCache<u64, Mark>,
    accounts: LruCache<AccountKey, Mark>,
}

impl Default for Marks {
    fn default() -> Self {
        Self::with_cap(MAX_MARKS)
    }
}

impl Marks {
    fn with_cap(cap: usize) -> Self {
        let cap = NonZeroUsize::new(cap.max(1)).expect("non-zero");
        Self(Mutex::new(Tables {
            subnets: LruCache::new(cap),
            fingerprints: LruCache::new(cap),
            accounts: LruCache::new(cap),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Tables> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Entries in the three tables.
    pub fn len(&self) -> usize {
        let t = self.lock();
        t.subnets.len() + t.fingerprints.len() + t.accounts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Lifts the marks that touches from `clients` left (an unban: the operator decided
    /// it was a mistake); returns how many. Scans the tables under their lock.
    pub fn forget(&self, clients: &Cidr) -> usize {
        fn drop_from<K: std::hash::Hash + Eq + Clone>(
            t: &mut LruCache<K, Mark>,
            clients: &Cidr,
        ) -> usize {
            let gone: Vec<K> = (t.iter())
                .filter(|(_, m)| clients.contains(m.by))
                .map(|(k, _)| k.clone())
                .collect();
            for k in &gone {
                t.pop(k);
            }
            gone.len()
        }
        let mut t = self.lock();
        drop_from(&mut t.subnets, clients)
            + drop_from(&mut t.fingerprints, clients)
            + drop_from(&mut t.accounts, clients)
    }

    /// Every mark still live at `now`, for `[persistence]`. The tables are copied under
    /// their lock and written out after it.
    pub fn export(&self, now: Instant) -> Vec<SavedMark> {
        fn copy<K: Copy + std::hash::Hash + Eq>(
            t: &LruCache<K, Mark>,
            now: Instant,
        ) -> Vec<(K, Mark)> {
            (t.iter())
                .filter(|(_, m)| m.until > now)
                .map(|(k, m)| (*k, *m))
                .collect()
        }
        let (subnets, fingerprints, accounts) = {
            let t = self.lock();
            (
                copy(&t.subnets, now),
                copy(&t.fingerprints, now),
                copy(&t.accounts, now),
            )
        };
        let saved = |kind, target, m: Mark| SavedMark {
            kind,
            target,
            by: m.by,
            until: m.until,
        };
        let mut out = Vec::with_capacity(subnets.len() + fingerprints.len() + accounts.len());
        out.extend((subnets.into_iter()).map(|(k, m)| saved(MarkKind::Subnet, k.to_string(), m)));
        out.extend(
            (fingerprints.into_iter())
                .map(|(k, m)| saved(MarkKind::Fingerprint, format!("{k:016x}"), m)),
        );
        out.extend(accounts.into_iter().map(|(k, m)| {
            let target = format!("{:016x}:{:016x}", k.definition, k.hash);
            saved(MarkKind::Account, target, m)
        }));
        out
    }

    /// Puts back a mark `[persistence]` saved (the caller has checked the config uses
    /// its kind, and bounded `until`); `false` when its target is malformed.
    pub fn restore(&self, m: SavedMark) -> bool {
        let hash = |s: &str| -> Option<u64> {
            let hex = s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit());
            u64::from_str_radix(s, 16).ok().filter(|_| hex)
        };
        let mut t = self.lock();
        match m.kind {
            MarkKind::Subnet => match Subnet::parse(&m.target) {
                Some(k) => mark(&mut t.subnets, k, m.until, m.by),
                None => return false,
            },
            MarkKind::Fingerprint => match hash(&m.target) {
                Some(k) => mark(&mut t.fingerprints, k, m.until, m.by),
                None => return false,
            },
            MarkKind::Account => {
                let parts = m.target.split_once(':');
                match parts.and_then(|(d, h)| Some((hash(d)?, hash(h)?))) {
                    Some((definition, hash)) => {
                        let k = AccountKey { definition, hash };
                        mark(&mut t.accounts, k, m.until, m.by)
                    }
                    None => return false,
                }
            }
        }
        true
    }
}

/// What a mark is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    /// A /24 or /64, challenged.
    Subnet,
    /// A fingerprint, challenged.
    Fingerprint,
    /// An account, banned.
    Account,
}

/// A mark as `[persistence]` saves it.
#[derive(Debug, Clone, PartialEq)]
pub struct SavedMark {
    pub kind: MarkKind,
    /// The subnet (`203.0.113.0/24`), or only hashes, as the tables hold them: a
    /// fingerprint's (16 hex digits), an account's definition and identifier
    /// (`<16 hex>:<16 hex>`). Never a raw fingerprint, token or user name.
    pub target: String,
    /// The client whose touch left it.
    pub by: IpAddr,
    pub until: Instant,
}

/// Whether `k` is marked at `now`; an expired mark is dropped.
fn live<K: std::hash::Hash + Eq>(t: &mut LruCache<K, Mark>, k: &K, now: Instant) -> bool {
    match t.get(k) {
        Some(m) if m.until > now => true,
        Some(_) => {
            t.pop(k);
            false
        }
        None => false,
    }
}

/// Marks `k` until `until` (or longer if it already is), as left by `by`.
fn mark<K: std::hash::Hash + Eq>(t: &mut LruCache<K, Mark>, k: K, until: Instant, by: IpAddr) {
    let e = t.get_or_insert_mut(k, || Mark { until, by });
    if until >= e.until {
        *e = Mark { until, by };
    }
}

/// An earlier touch from this request's account (block), subnet or fingerprint
/// (challenge). Raised as layer `reputation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkHit {
    pub block: bool,
    pub reason: String,
}

/// What deception found on a request.
#[derive(Debug, Default)]
pub struct Deceived {
    /// The decoy this request touched: a trap hit (the client has just been banned).
    pub touch: Option<DecoyKind>,
    /// A mark left by an earlier touch.
    pub mark: Option<MarkHit>,
}

/// Checks a request: first the marks of earlier touches, then whether it touches a decoy
/// (and if so records the bans and marks). Nothing when `[deception]` is off.
pub fn check(
    c: &Compiled,
    learned: &Learned,
    ip: IpAddr,
    peer: IpAddr,
    parts: &Parts,
    body: &[u8],
) -> Deceived {
    check_at(c, learned, ip, peer, parts, body, Instant::now())
}

fn check_at(
    c: &Compiled,
    learned: &Learned,
    ip: IpAddr,
    peer: IpAddr,
    parts: &Parts,
    body: &[u8],
    now: Instant,
) -> Deceived {
    let Some(d) = &c.deception else {
        return Deceived::default();
    };
    let cfg = &d.cfg;
    // The fingerprint header is honoured only from a trusted proxy (the TLS terminator
    // that computes it); anything else could be set by the client to anyone's value.
    let fingerprint = (cfg.challenge_fingerprint && any_contains(&c.trusted, peer))
        .then_some(c.cfg.client_ip.fingerprint_header.as_deref())
        .flatten()
        .and_then(|h| crate::util::header_str(&parts.headers, h))
        .map(|fp| hash("fingerprint", fp));
    let subnet = Subnet::of(ip);
    // A subnet or fingerprint mark is a challenge; with challenges off it would become a
    // block of innocent neighbours, so then it isn't raised.
    let challenges = c.cfg.challenge.enabled;
    let marks = &learned.decoy_marks;
    let mut found: Option<MarkHit> = None;
    let accounts_marked = {
        let mut t = marks.lock();
        if challenges && cfg.challenge_subnet && live(&mut t.subnets, &subnet, now) {
            found = Some(MarkHit {
                block: false,
                reason: format!("gateway:decoy: subnet {subnet}"),
            });
        } else if challenges && fingerprint.is_some_and(|f| live(&mut t.fingerprints, &f, now)) {
            found = Some(MarkHit {
                block: false,
                reason: "gateway:decoy: fingerprint".into(),
            });
        }
        cfg.ban_accounts && !t.accounts.is_empty()
    };
    let touch = d.decoys(&c.challenger).touched(parts, body);
    let accounts = if cfg.ban_accounts && (accounts_marked || touch.is_some()) {
        c.operations.credential_accounts(parts)
    } else {
        Vec::new()
    };
    if accounts_marked && !accounts.is_empty() {
        let mut t = marks.lock();
        if let Some(a) = accounts.iter().find(|a| live(&mut t.accounts, *a, now)) {
            found = Some(MarkHit {
                block: true,
                reason: format!("gateway:decoy: account={}", a.short()),
            });
        }
    }
    if let Some(kind) = touch {
        let ban = c.bans.ban_now(
            &learned.offenders,
            ip,
            &learned.intel,
            format!("decoy {}", kind.as_str()),
        );
        let until = now + ban;
        let mut t = marks.lock();
        // never the subnet of a trusted proxy (a request that came without its client
        // header): that would be everyone behind it
        if cfg.challenge_subnet && !any_contains(&c.trusted, ip) {
            mark(&mut t.subnets, subnet, until, ip);
        }
        if let Some(f) = fingerprint {
            mark(&mut t.fingerprints, f, until, ip);
        }
        for a in accounts {
            mark(&mut t.accounts, a, until, ip);
        }
    }
    Deceived { touch, mark: found }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;
    use crate::observability::metrics::Metrics;
    use hyper::Request;
    use std::time::Duration;

    const SECRET: &str = "00112233445566778899aabbccddeeff";

    fn compiled(extra: &str) -> Compiled {
        let cfg = GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n{extra}\n[deception]\nenabled = true\nsecret = \"{SECRET}\"\n"
        ))
        .unwrap();
        Compiled::compile(cfg).unwrap()
    }

    fn learned(c: &Compiled) -> Learned {
        Learned::new(
            &c.cfg,
            pattern_guard::Guard::from_toml_str("").unwrap(),
            &Metrics::default(),
        )
    }

    fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
        let mut b = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    fn decoys() -> Decoys {
        Decoys::derive(&unhex(SECRET).unwrap())
    }

    #[test]
    fn decoys_are_per_deployment_and_look_ordinary() {
        let a = decoys();
        let b = decoys();
        assert_eq!((&a.link, &a.key, &a.field), (&b.link, &b.key, &b.field));
        let other = Decoys::derive(b"another deployment's key");
        assert_ne!(a.link, other.link);
        assert_ne!(a.key, other.key);
        assert_ne!(a.field, other.field);
        for d in [&a, &other] {
            let all = format!(
                "{} {} {} {} {} {} {} {}",
                d.link,
                d.link_text,
                d.endpoint,
                d.robots[0],
                d.robots[1],
                d.comment,
                d.field,
                d.form_id
            )
            .to_ascii_lowercase();
            for giveaway in ["decoy", "honeypot", "trap", "pattern", "guard", "fake"] {
                assert!(!all.contains(giveaway), "{giveaway} in {all}");
            }
            assert!(!d.comment.contains("--"), "{}", d.comment);
            assert!(d.comment.contains(&d.endpoint) && d.comment.contains(&d.key));
            assert!(d.link.starts_with('/') && d.endpoint.contains("api"));
            assert!(d.key.len() >= 40, "{}", d.key);
            // the leak signatures must not see the key (response inspection runs first)
            assert!(!d.key.starts_with("AKIA") && !d.key.starts_with("ASIA"));
            assert!(
                d.field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            );
        }
    }

    #[test]
    fn the_default_key_comes_from_the_challenger_and_follows_it() {
        let cfg = crate::config::DeceptionConfig {
            enabled: true,
            ..Default::default()
        };
        let ch = Challenger::new(SECRET, 16, 60);
        let d = Deception::compile(&cfg).unwrap();
        let same = Deception::compile(&cfg).unwrap();
        assert_eq!(
            d.decoys(&ch).link,
            same.decoys(&Challenger::new(SECRET, 16, 60)).link
        );
        let random = Deception::compile(&cfg).unwrap();
        assert_ne!(
            d.decoys(&ch).link,
            random.decoys(&Challenger::new("", 16, 60)).link
        );
        assert!(Deception::compile(&crate::config::DeceptionConfig::default()).is_none());
    }

    #[test]
    fn every_kind_of_touch_is_recognised() {
        let d = decoys();
        let touched = |p: &Parts, body: &str| d.touched(p, body.as_bytes());
        assert_eq!(
            touched(&req("GET", &d.link, &[]), ""),
            Some(DecoyKind::Link)
        );
        // the canonical path counts, whatever the case or encoding
        let sneaky = format!("/./{}", d.link.to_uppercase().trim_start_matches('/'));
        assert_eq!(
            touched(&req("GET", &sneaky, &[]), ""),
            Some(DecoyKind::Link)
        );
        assert_eq!(
            touched(&req("POST", &format!("{}?x=1", d.endpoint), &[]), ""),
            Some(DecoyKind::Endpoint)
        );
        for r in &d.robots {
            for p in [r.clone(), format!("{r}/"), format!("{r}/db.sql")] {
                assert_eq!(touched(&req("GET", &p, &[]), ""), Some(DecoyKind::Robots));
            }
        }
        let key = d.key.as_str();
        for p in [
            req("GET", "/api/orders", &[("x-api-key", key)]),
            req(
                "GET",
                "/api/orders",
                &[("authorization", &format!("Bearer {key}"))],
            ),
            req("GET", &format!("/api/orders?api_key={key}"), &[]),
        ] {
            assert_eq!(touched(&p, ""), Some(DecoyKind::Key));
        }
        let basic = encode_base64(format!("{key}:").as_bytes());
        let p = req("GET", "/", &[("authorization", &format!("Basic {basic}"))]);
        assert_eq!(touched(&p, ""), Some(DecoyKind::Key));
        let p = req("POST", "/api/x", &[("content-type", "application/json")]);
        assert_eq!(
            touched(&p, &format!("{{\"token\":\"{key}\"}}")),
            Some(DecoyKind::Key)
        );
        // the honeypot field: filled is a touch, empty (or absent) isn't
        let form = req(
            "POST",
            "/contact",
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let f = &d.field;
        assert_eq!(
            touched(&form, &format!("email=a%40b.c&{f}=http%3A%2F%2Fspam")),
            Some(DecoyKind::Field)
        );
        assert_eq!(touched(&form, &format!("email=a%40b.c&{f}=")), None);
        assert_eq!(touched(&form, &format!("email=a%40b.c&{f}=+")), None);
        assert_eq!(touched(&form, "email=a%40b.c"), None);
        let json = req("POST", "/contact", &[("content-type", "application/json")]);
        assert_eq!(
            touched(&json, &format!("{{\"{f}\":\"x\"}}")),
            Some(DecoyKind::Field)
        );
        let mp = req(
            "POST",
            "/contact",
            &[("content-type", "multipart/form-data; boundary=b")],
        );
        let body =
            format!("--b\r\nContent-Disposition: form-data; name=\"{f}\"\r\n\r\nspam\r\n--b--\r\n");
        assert_eq!(touched(&mp, &body), Some(DecoyKind::Field));
        assert_eq!(
            touched(&req("GET", &format!("/search?q=a&{f}=b"), &[]), ""),
            Some(DecoyKind::Field)
        );
        // ordinary traffic touches nothing
        for p in [
            req("GET", "/", &[("cookie", "session=abc")]),
            req("GET", "/admin/reports", &[]),
            req("GET", "/api/internal/", &[]),
            req("GET", "/backup/", &[]),
        ] {
            assert_eq!(touched(&p, "q=O%27Brien"), None);
        }
    }

    fn encode_base64(b: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = ((c[0] as u32) << 16)
                | ((*c.get(1).unwrap_or(&0) as u32) << 8)
                | (*c.get(2).unwrap_or(&0) as u32);
            for i in 0..4 {
                if i <= c.len() {
                    s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
                } else {
                    s.push('=');
                }
            }
        }
        s
    }

    #[test]
    fn base64_round_trips() {
        for s in ["", "a", "ab", "abc", "abcd", "user:pa55word"] {
            assert_eq!(
                base64_decode(encode_base64(s.as_bytes()).as_bytes()).unwrap(),
                s.as_bytes()
            );
        }
        assert!(base64_decode(b"not base64!").is_none());
    }

    #[test]
    fn subnets_are_24_and_64() {
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.200".parse().unwrap();
        let c: IpAddr = "203.0.114.7".parse().unwrap();
        assert_eq!(Subnet::of(a), Subnet::of(b));
        assert_ne!(Subnet::of(a), Subnet::of(c));
        assert_eq!(
            Subnet::of("::ffff:203.0.113.9".parse().unwrap()),
            Subnet::of(a)
        );
        assert_eq!(Subnet::of(a).to_string(), "203.0.113.0/24");
        let v6 = Subnet::of("2001:db8:1:2:aaaa::1".parse().unwrap());
        assert_eq!(v6, Subnet::of("2001:db8:1:2:ffff::9".parse().unwrap()));
        assert_ne!(v6, Subnet::of("2001:db8:1:3::1".parse().unwrap()));
        assert_eq!(v6.to_string(), "2001:db8:1:2::/64");
    }

    #[test]
    fn a_touch_bans_the_ip_and_marks_subnet_account_and_fingerprint() {
        let c = compiled(
            "[client_ip]\ntrusted_proxies = [\"10.0.0.1\"]\nfingerprint_header = \"x-ja4\"\n[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"cookie:session\"\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n",
        );
        let mut c = c;
        c.deception.as_mut().unwrap().cfg.challenge_fingerprint = true;
        let l = learned(&c);
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = Instant::now();
        let at = |p: &Parts, ip: &str, now: Instant| {
            check_at(&c, &l, ip.parse().unwrap(), proxy, p, b"", now)
        };
        let touch = req(
            "GET",
            &d.link,
            &[("cookie", "session=s3cr3t"), ("x-ja4", "t13d1516h2")],
        );
        let r = check_at(&c, &l, ip, proxy, &touch, b"", t0);
        assert_eq!(r.touch, Some(DecoyKind::Link));
        assert_eq!(r.mark, None, "no earlier touch");
        let ban = l.intel.lookup(ip).unwrap();
        assert_eq!(ban.reason, "decoy link");
        assert_eq!(l.decoy_marks.len(), 3, "subnet, fingerprint, account");
        // the same account from anywhere is blocked
        let same_account = req("GET", "/shop", &[("cookie", "a=1; session=s3cr3t")]);
        let m = at(&same_account, "198.51.100.1", t0).mark.unwrap();
        assert!(m.block, "{m:?}");
        assert!(
            m.reason.starts_with("gateway:decoy: account="),
            "{}",
            m.reason
        );
        // a neighbour is challenged, a stranger isn't
        let plain = req("GET", "/shop", &[]);
        let m = at(&plain, "203.0.113.99", t0).mark.unwrap();
        assert_eq!(
            m,
            MarkHit {
                block: false,
                reason: "gateway:decoy: subnet 203.0.113.0/24".into()
            }
        );
        assert_eq!(at(&plain, "198.51.100.1", t0).mark, None);
        // the same fingerprint elsewhere is challenged
        let fp = req("GET", "/shop", &[("x-ja4", "t13d1516h2")]);
        let m = at(&fp, "198.51.100.1", t0).mark.unwrap();
        assert_eq!(m.reason, "gateway:decoy: fingerprint");
        // ... but only when the header came through the trusted proxy
        let direct = check_at(
            &c,
            &l,
            "198.51.100.1".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
            &fp,
            b"",
            t0,
        );
        assert_eq!(direct.mark, None);
        // everything ends with the ban (traps.ban_secs, 3600 by default)
        let later = t0 + Duration::from_secs(3601);
        assert_eq!(at(&same_account, "198.51.100.1", later).mark, None);
        assert_eq!(at(&plain, "203.0.113.99", later).mark, None);
        assert_eq!(at(&fp, "198.51.100.1", later).mark, None);
        assert_eq!(l.decoy_marks.len(), 0, "expired marks are dropped");
    }

    #[test]
    fn an_unban_lifts_the_marks_the_client_left() {
        let c = compiled(
            "[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"cookie:session\"\n",
        );
        let l = learned(&c);
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        let now = Instant::now();
        let touch = req("GET", &d.link, &[("cookie", "session=s")]);
        for ip in ["203.0.113.7", "198.51.100.7"] {
            let ip: IpAddr = ip.parse().unwrap();
            check_at(&c, &l, ip, ip, &touch, b"", now);
        }
        assert_eq!(l.decoy_marks.len(), 3, "two subnets, one account");
        // the account was marked last by 198.51.100.7: unbanning 203.0.113.7 keeps it
        assert_eq!(
            l.decoy_marks.forget(&Cidr::parse("203.0.113.7").unwrap()),
            1
        );
        assert_eq!(
            l.decoy_marks
                .forget(&Cidr::parse("198.51.100.0/24").unwrap()),
            2
        );
        assert!(l.decoy_marks.is_empty());
    }

    #[test]
    fn claimed_names_proxies_and_disabled_challenges_are_never_marked() {
        let c = compiled(
            "[client_ip]\ntrusted_proxies = [\"10.0.0.1\"]\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n[[operations]]\nname = \"transfer\"\npath = \"/transfer\"\naccount = \"json:from\"\n",
        );
        let l = learned(&c);
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        // a touch that names someone else's account in a form or JSON field
        let p = req(
            "POST",
            &d.endpoint,
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let r = check_at(
            &c,
            &l,
            "203.0.113.7".parse().unwrap(),
            proxy,
            &p,
            b"username=victim&from=victim",
            Instant::now(),
        );
        assert_eq!(r.touch, Some(DecoyKind::Endpoint));
        assert_eq!(l.decoy_marks.len(), 1, "only the subnet");
        let victim = req(
            "POST",
            "/login",
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let r = check_at(
            &c,
            &l,
            "198.51.100.1".parse().unwrap(),
            proxy,
            &victim,
            b"username=victim",
            Instant::now(),
        );
        assert_eq!(r.mark, None, "the victim can still log in");
        // the proxy's own subnet is never marked (a request without the client header)
        let r = check_at(
            &c,
            &l,
            proxy,
            proxy,
            &req("GET", &d.link, &[]),
            b"",
            Instant::now(),
        );
        assert_eq!(r.touch, Some(DecoyKind::Link));
        assert_eq!(l.decoy_marks.len(), 1);
        // with challenges off, a subnet mark is not raised (it would block neighbours)
        let mut off = compiled("[challenge]\nenabled = false\n");
        off.deception.as_mut().unwrap().cfg.challenge_subnet = true;
        let l = learned(&off);
        let d = off.deception.as_ref().unwrap().decoys(&off.challenger);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        check_at(
            &off,
            &l,
            ip,
            ip,
            &req("GET", &d.link, &[]),
            b"",
            Instant::now(),
        );
        let r = check_at(
            &off,
            &l,
            "203.0.113.8".parse().unwrap(),
            ip,
            &req("GET", "/", &[]),
            b"",
            Instant::now(),
        );
        assert_eq!(r.mark, None);
    }

    #[test]
    fn mark_tables_are_bounded() {
        let m = Marks::with_cap(4);
        let now = Instant::now();
        {
            let mut t = m.lock();
            let by: IpAddr = "203.0.113.1".parse().unwrap();
            let until = now + Duration::from_secs(60);
            for i in 0..100u32 {
                mark(&mut t.subnets, Subnet::V4(i), until, by);
                mark(&mut t.fingerprints, i as u64, until, by);
                let a = AccountKey {
                    definition: 1,
                    hash: i as u64,
                };
                mark(&mut t.accounts, a, until, by);
            }
        }
        assert_eq!(m.len(), 12);
        let mut t = m.lock();
        // a mark keeps the later of two expiries
        let by: IpAddr = "203.0.113.2".parse().unwrap();
        mark(
            &mut t.subnets,
            Subnet::V4(99),
            now + Duration::from_secs(10),
            by,
        );
        assert!(live(
            &mut t.subnets,
            &Subnet::V4(99),
            now + Duration::from_secs(30)
        ));
    }
}
