//! Deception (`[deception]`): decoys only an attacker touches, and what a touch costs.
//!
//! The decoys ([`Decoys`]) are derived per deployment with HMAC-SHA-256 from
//! `deception.secret`, or from the challenge key when that is not set. Their values
//! (routes, key, field name) and some of their shape (path layout, key prefix and length,
//! comment wording and place, attribute order) differ from site to site, so they can't be
//! listed. They are not invisible to a tool that knows what to look for: a hidden link, a
//! comment with an API key and a field naming a missing form are recognisable as such.
//! They stay the same across reloads and, with `[persistence]` (which then saves a
//! generated challenge key), across restarts:
//!
//! * a hidden link to an admin-looking route;
//! * an HTML comment naming an internal API endpoint and an API key;
//! * a honeypot field in same-origin POST forms. It names a form that doesn't exist, so
//!   browsers never submit it; only a client that builds the request from the markup does;
//! * `Disallow:` lines in robots.txt: the two routes above and two more.
//!
//! `hardening::decoys` puts them into responses. A **touch** is a request to a decoy
//! route (the route or below it, by whole path segments), the key used as a whole value
//! (a header such as `X-Api-Key: <key>` or `Authorization: Bearer <key>`, also one of
//! several comma-joined values, a query, form or JSON value, a path segment; never part of
//! a longer text, and never in `Cookie`, `Referer` or `Origin`), or a non-empty honeypot
//! field. Names in `waf.exclude_params` are not looked at for the key or the field. The
//! target and the body are not looked at when `waf.exclude_paths` or a `skip_waf` rule
//! exempts a request (that is where echoes of a page arrive); headers always are.
//!
//! What a touch costs depends on who made the request
//! ([`made_for_a_page`]). A browser fetching for a page
//! (an image a comment embeds, a prefetch, a link someone clicked, even in another
//! application) or a link previewer says so, and a third party can make a victim's
//! browser do all of that: such a touch is only logged. Otherwise (curl, a script, an
//! agent's HTTP tool) it is handled as a trap hit (layer `trap`, reason
//! `trap:decoy:<kind>`): the client IP is banned at once (`[traps] ban_secs`, escalating
//! like `[bans]`), and for as long:
//!
//! * the **account** is banned (blocked) when the request carries an identity that
//!   `[[operations]]` / `[[logins]]` hash from a header or cookie. A header token a browser
//!   never sends on its own (a bearer token, an API key header) always counts; a cookie or
//!   cached Basic / Digest / Negotiate / NTLM credentials only when the key came in a
//!   request header only the client's own code sets ([`Touch::in_header`]), because a
//!   browser attaches them to requests a third party causes too. Never a claimed name
//!   from a query, form or JSON field;
//! * the client's **subnet** (/24, IPv6 /64) is **challenged**, not blocked, because
//!   innocent users share it;
//! * optionally its **fingerprint** (`client_ip.fingerprint_header`, only when it came
//!   through a trusted proxy) is challenged.
//!
//! Like traps, a touch records the bans in detect mode too; they are enforced only in
//! prevent mode. The marks ([`Marks`]) are learned state, each table capped, and
//! `[persistence]` saves them (hashes only, as here).

use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Instant;

use hyper::http::request::Parts;

use super::browser::made_for_a_page;
use super::fields::hash;
use crate::challenge::{Challenger, unhex};
use crate::config::DeceptionConfig;
use crate::ipnet::any_contains;
use crate::state::{Compiled, Learned};
use crate::util::header_str;
use marks::{Subnet, live, mark};

mod decoys;
mod marks;
#[cfg(test)]
mod tests;
mod touch;
mod words;

pub use decoys::{CommentAt, DecoyKind, Decoys};
pub use marks::{MarkHit, MarkKind, Marks, SavedMark};
pub use touch::Touch;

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

/// What deception found on a request.
#[derive(Debug, Default)]
pub struct Deceived {
    /// The decoy this request touched: a trap hit (the client has just been banned).
    pub touch: Option<DecoyKind>,
    /// The decoy a browser touched for a page, and why it looks so
    /// ([`made_for_a_page`]): logged, nothing banned or
    /// marked.
    pub logged: Option<(DecoyKind, &'static str)>,
    /// A mark left by an earlier touch.
    pub mark: Option<MarkHit>,
}

/// Checks a request: first the marks of earlier touches, then whether it touches a decoy
/// (and if so records the bans and marks). `payload`: whether the request's target and
/// body are inspected for the key and the honeypot field (not when `waf.exclude_paths`
/// or a `skip_waf` rule exempts it; headers always are). Nothing when `[deception]` is
/// off.
pub fn check(
    c: &Compiled,
    learned: &Learned,
    ip: IpAddr,
    peer: IpAddr,
    parts: &Parts,
    body: &[u8],
    payload: bool,
) -> Deceived {
    check_at(c, learned, ip, peer, parts, body, payload, Instant::now())
}

#[allow(clippy::too_many_arguments)]
fn check_at(
    c: &Compiled,
    learned: &Learned,
    ip: IpAddr,
    peer: IpAddr,
    parts: &Parts,
    body: &[u8],
    payload: bool,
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
        .and_then(|h| header_str(&parts.headers, h))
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
    let excluded = &c.cfg.waf.exclude_params;
    let touched = (d.decoys(&c.challenger)).touched(parts, body, payload, excluded);
    // a browser fetching for a page may do so for someone else: log it, ban nothing
    let (touch, logged) = match touched.map(|t| (t, made_for_a_page(parts))) {
        Some((t, None)) => (Some(t), None),
        Some((t, Some(why))) => (None, Some((t.kind, why))),
        None => (None, None),
    };
    // every identity the request presents, and whether a browser attaches it by itself
    let accounts = if cfg.ban_accounts && (accounts_marked || touch.is_some()) {
        c.operations.credential_accounts(parts)
    } else {
        Vec::new()
    };
    if accounts_marked && !accounts.is_empty() {
        let mut t = marks.lock();
        if let Some((a, _)) = accounts.iter().find(|(a, _)| live(&mut t.accounts, a, now)) {
            found = Some(MarkHit {
                block: true,
                reason: format!("gateway:decoy: account={}", a.short()),
            });
        }
    }
    if let Some(Touch { kind, in_header }) = touch {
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
        // a cookie or cached credentials only when the client sent the key itself
        for (a, ambient) in accounts {
            if !ambient || in_header {
                mark(&mut t.accounts, a, until, ip);
            }
        }
    }
    Deceived {
        touch: touch.map(|t| t.kind),
        logged,
        mark: found,
    }
}
