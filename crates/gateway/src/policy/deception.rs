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

use std::cell::Cell;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use hmac::{Hmac, Mac};
use hyper::http::request::Parts;
use lru::LruCache;
use pattern_guard::waf::{body_text, form_fields};
use regex::bytes::Regex;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::browser::made_for_a_page;
use super::fields::{AMBIENT_AUTH, Body, Field, hash};
use super::operations::AccountKey;
use super::path::PathView;
use crate::challenge::{Challenger, hex, unhex};
use crate::config::DeceptionConfig;
use crate::ipnet::{Cidr, any_contains, normalize};
use crate::state::{Compiled, Learned};
use crate::util::{form_decode, header_str};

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
/// The key starts with a service and an environment (`svc_live_`, `int-prod-`): no real
/// provider's prefix, so secret scanners don't take it for one.
const KEY_SERVICES: &[&str] = &[
    "api", "svc", "int", "key", "tok", "app", "srv", "sys", "core", "gw", "acct", "data",
];
const KEY_ENVS: &[&str] = &["live", "prod", "prd", "main"];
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
const FORM_IDS: &[&str] = &["form-", "frm-", "f-", "form_", "newsletter-", "signup-"];
/// The comment is a lead, an endpoint phrase (`{e}`) and a key phrase (`{k}`). Never
/// `--` (it would end the comment early).
const COMMENT_LEADS: &[&str] = &[
    "TODO: remove before release.",
    "FIXME:",
    "NOTE:",
    "debug:",
    "staging config:",
    "internal:",
    "temp:",
];
const COMMENT_ENDPOINTS: &[&str] = &[
    "Internal API: {e}",
    "internal endpoint {e}",
    "api={e}",
    "endpoint {e}",
    "base url {e}",
];
const COMMENT_KEYS: &[&str] = &[
    "(X-Api-Key: {k})",
    "auth: Bearer {k}",
    "key={k}",
    "token {k}",
    "Authorization: Bearer {k}",
    "api_key={k}",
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

/// Where the comment goes in a page (per deployment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentAt {
    /// Right after the hidden link.
    Link,
    /// Before `</head>`.
    Head,
    /// Right after the `<body>` start tag.
    BodyStart,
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
    /// Where the comment goes.
    pub comment_at: CommentAt,
    /// The honeypot field's name and the (missing) form it names.
    pub field: String,
    pub form_id: String,
    /// The link's attributes and the field's whole tag, in this deployment's order.
    link_attrs: String,
    field_tag: String,
    key_re: Regex,
    field_re: Regex,
}

fn pick(b: u8, list: &[&'static str]) -> &'static str {
    list[b as usize % list.len()]
}

/// `n` hex digits from `bytes` (which must hold at least `n / 2 + 1` bytes).
fn hex_digits(bytes: &[u8], n: usize) -> String {
    let mut s = hex(&bytes[..n.div_ceil(2)]);
    s.truncate(n);
    s
}

/// Shuffles `v` with the bytes of `seed` (Fisher-Yates).
fn shuffle<T>(v: &mut [T], seed: &[u8]) {
    for i in (1..v.len()).rev() {
        v.swap(i, seed[i % seed.len()] as usize % (i + 1));
    }
}

impl Decoys {
    /// Everything from one key: HMAC-SHA-256(key, label) per decoy.
    pub(crate) fn derive(key: &[u8]) -> Self {
        let h = |label: &str| -> [u8; 32] {
            let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
            m.update(b"pattern-guard deception v1|");
            m.update(label.as_bytes());
            m.finalize().into_bytes().into()
        };
        let l = h("link");
        let (area, word) = (pick(l[0], AREAS), pick(l[1], WORDS));
        let id = hex_digits(&l[2..8], 8 + l[8] as usize % 5);
        let link = match l[9] % 3 {
            0 => format!("/{area}/{word}/{id}"),
            1 => format!("/{area}/{word}-{id}"),
            _ => format!("/{area}/{id}/{word}"),
        };
        let mut link_text = word.to_string();
        link_text[..1].make_ascii_uppercase();
        let e = h("endpoint");
        let endpoint = format!(
            "{}{}/{}",
            pick(e[0], APIS),
            pick(e[1], WORDS),
            hex_digits(&e[2..8], 8 + e[8] as usize % 5)
        );
        let robots = ["robots-1", "robots-2"].map(|label| {
            let r = h(label);
            let sep = if r[8] % 2 == 0 { '-' } else { '_' };
            format!(
                "/{}{sep}{}",
                pick(r[0], DIRS),
                hex_digits(&r[1..7], 8 + r[7] as usize % 5)
            )
        });
        let k = h("key");
        let sep = if k[2] % 2 == 0 { '_' } else { '-' };
        let mut key = format!(
            "{}{sep}{}{sep}",
            pick(k[0], KEY_SERVICES),
            pick(k[1], KEY_ENVS)
        );
        let len = 24 + k[3] as usize % 17;
        key.extend(
            k[4..4 + len.min(28)]
                .iter()
                .map(|b| BASE62[*b as usize % 62] as char),
        );
        let k2 = h("key-2");
        key.extend(
            (k2.iter().take(len.saturating_sub(28))).map(|b| BASE62[*b as usize % 62] as char),
        );
        let c = h("comment");
        let comment = format!(
            "{} {}{}{}",
            pick(c[0], COMMENT_LEADS),
            pick(c[1], COMMENT_ENDPOINTS).replace("{e}", &endpoint),
            if c[2] % 2 == 0 { " " } else { ", " },
            pick(c[3], COMMENT_KEYS).replace("{k}", &key),
        );
        let comment_at = match c[4] % 3 {
            0 => CommentAt::Link,
            1 => CommentAt::Head,
            _ => CommentAt::BodyStart,
        };
        let f = h("field");
        let field = format!(
            "{}_{}",
            pick(f[0], FIELDS),
            hex_digits(&f[1..5], 3 + f[5] as usize % 4)
        );
        let form_id = format!(
            "{}{}",
            pick(f[6], FORM_IDS),
            hex_digits(&f[7..12], 6 + f[12] as usize % 3)
        );
        // the same attributes everywhere, in an order of this deployment's
        let m = h("markup");
        let href = format!("href=\"{link}\"");
        let mut attrs = [
            href.as_str(),
            "hidden",
            "aria-hidden=\"true\"",
            "tabindex=\"-1\"",
            "rel=\"nofollow\"",
        ];
        shuffle(&mut attrs, &m[..8]);
        let link_attrs = attrs.join(" ");
        let (name, form) = (format!("name=\"{field}\""), format!("form=\"{form_id}\""));
        let mut attrs = [
            "type=\"text\"",
            name.as_str(),
            form.as_str(),
            "value=\"\"",
            "hidden",
            "aria-hidden=\"true\"",
            "tabindex=\"-1\"",
            "autocomplete=\"off\"",
        ];
        shuffle(&mut attrs, &m[8..16]);
        let field_tag = format!("<input {}>", attrs.join(" "));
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
            comment_at,
            field,
            form_id,
            link_attrs,
            field_tag,
        }
    }

    /// The hidden link (`astro`: also `data-astro-prefetch="false"`, which Astro's
    /// `prefetchAll` honours).
    pub fn link_html(&self, astro: bool) -> String {
        let extra = if astro {
            " data-astro-prefetch=\"false\""
        } else {
            ""
        };
        format!("<a {}{extra}>{}</a>", self.link_attrs, self.link_text)
    }

    /// The honeypot field.
    pub fn field_html(&self) -> &str {
        &self.field_tag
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

    /// Which decoy this request touches, if any. Names in `excluded`
    /// (`waf.exclude_params`) are not looked at for the key or the field. `payload`:
    /// whether the target and the body are inspected; not when `waf.exclude_paths` or a
    /// `skip_waf` rule exempts the request (their echoes of a page are what operators
    /// exempt). The decoy routes and the key in a request header count either way.
    pub fn touched(
        &self,
        parts: &Parts,
        body: &[u8],
        payload: bool,
        excluded: &[String],
    ) -> Option<Touch> {
        let touch = |kind| {
            Some(Touch {
                kind,
                in_header: false,
            })
        };
        let path = PathView::new(parts.uri.path());
        if path.protects_route(&self.link) {
            return touch(DecoyKind::Link);
        }
        if path.protects_route(&self.endpoint) {
            return touch(DecoyKind::Endpoint);
        }
        if self.robots.iter().any(|r| path.protects_route(r)) {
            return touch(DecoyKind::Robots);
        }
        let skip = |name: &str| excluded.iter().any(|x| x.eq_ignore_ascii_case(name));
        if let Some(deliberate) = self.key_in_headers(parts, &skip) {
            return Some(Touch {
                kind: DecoyKind::Key,
                in_header: deliberate,
            });
        }
        if !payload {
            return None;
        }
        if self.key_in_target(parts, &skip) || self.body_carries(parts, body, &skip) {
            return touch(DecoyKind::Key);
        }
        // A form builder that fills every field fills this one; a browser never sends it.
        let target = parts.uri.path_and_query().map_or("", |p| p.as_str());
        if !skip(&self.field)
            && (self.field_re.is_match(target.as_bytes()) || self.field_re.is_match(body))
        {
            let form = Field::Form(self.field.clone());
            let query = Field::Query(self.field.clone());
            let b = Body::new(body, parts, form.body_path().into_iter().collect());
            if form.extract(parts, &b).is_some() || query.extract(parts, &b).is_some() {
                return touch(DecoyKind::Field);
            }
        }
        None
    }

    /// The key as a path segment, a query value, or a bare `?<key>`: whole values, the
    /// way a client that read the comment would send it.
    fn key_in_target(&self, parts: &Parts, skip: &dyn Fn(&str) -> bool) -> bool {
        let is_key = |v: &str| unquote(v.trim()) == self.key;
        let target = parts.uri.path_and_query().map_or("", |p| p.as_str());
        if !target.contains(self.key.as_str()) && !target.contains('%') {
            return false;
        }
        let segment = |s: &str| s == self.key || (s.contains('%') && form_decode(s) == self.key);
        if parts.uri.path().split('/').any(segment) {
            return true;
        }
        parts
            .uri
            .query()
            .unwrap_or("")
            .split('&')
            .any(|pair| match pair.split_once('=') {
                Some((k, v)) => !skip(&form_decode(k)) && is_key(&form_decode(v)),
                None => is_key(&form_decode(pair)),
            })
    }

    /// Whether a request header carries the key, and if so whether the client's own code
    /// must have set it (`true`: any header but `Authorization` with a scheme a browser
    /// fills in from its cache). Never a header a browser fills in by itself from what a
    /// page or another site chose: a cookie (attribution scripts copy landing URLs into
    /// them), the referrer, the origin.
    fn key_in_headers(&self, parts: &Parts, skip: &dyn Fn(&str) -> bool) -> Option<bool> {
        for (name, v) in &parts.headers {
            let name = name.as_str();
            if matches!(name, "cookie" | "referer" | "origin") || skip(name) {
                continue;
            }
            let v = String::from_utf8_lossy(v.as_bytes());
            // a proxy may have joined several values with commas
            let found = (self.value_carries(&v))
                .or_else(|| v.split(',').find_map(|part| self.value_carries(part)));
            if let Some(scheme) = found {
                let auth = name == "authorization" || name == "proxy-authorization";
                let cached =
                    scheme.is_some_and(|s| AMBIENT_AUTH.iter().any(|a| s.eq_ignore_ascii_case(a)));
                return Some(!(auth && cached));
            }
        }
        None
    }

    /// Whether a header value carries the key, and the auth scheme in front of it:
    /// `<key>`, `<scheme> <key>` (`Bearer <key>`), an auth parameter (`Token
    /// token="<key>"`), or Basic credentials whose user or password is the key.
    fn value_carries<'v>(&self, v: &'v str) -> Option<Option<&'v str>> {
        let key = self.key.as_str();
        let v = v.trim();
        if unquote(v) == key {
            return Some(None);
        }
        let (scheme, rest) = v.split_once(|c: char| c.is_ascii_whitespace())?;
        // a name: `Bearer`, `token` (not `Mozilla/5.0`, `/a?b`)
        let name = |n: &str| {
            !n.is_empty()
                && (n.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        };
        if !name(scheme) {
            return None;
        }
        let rest = rest.trim();
        let param = |p: &str| {
            p.split_once('=')
                .is_some_and(|(n, val)| name(n.trim()) && unquote(val.trim()) == key)
        };
        let basic = || {
            scheme.eq_ignore_ascii_case("basic")
                && base64_decode(rest.as_bytes()).is_some_and(|d| {
                    let s = String::from_utf8_lossy(&d);
                    let (user, password) = s.split_once(':').unwrap_or((&s, ""));
                    user == key || password == key
                })
        };
        (unquote(rest) == key || rest.split(',').any(param) || basic()).then_some(Some(scheme))
    }

    /// The key as a form field (URL-encoded or a multipart text part; never a file), a
    /// JSON string, or the whole body.
    fn body_carries(&self, parts: &Parts, body: &[u8], skip: &dyn Fn(&str) -> bool) -> bool {
        if !self.key_re.is_match(body) {
            return false;
        }
        let ct = header_str(&parts.headers, "content-type").unwrap_or("");
        let lower = ct.trim_start().to_ascii_lowercase();
        if lower.starts_with("multipart/") || lower.starts_with("application/x-www-form-urlencoded")
        {
            return (form_fields(body, ct).iter())
                .any(|(k, v)| !skip(k) && unquote(v.trim()) == self.key);
        }
        let text = body_text(body, ct);
        let t = text.trim();
        if unquote(t) == self.key {
            return true;
        }
        let json = lower.contains("json") || t.starts_with('{') || t.starts_with('[');
        json && {
            // what was found before a syntax error counts (an application reads it too)
            let found = Cell::new(false);
            let mut de = serde_json::Deserializer::from_str(t);
            let find = FindKey {
                key: &self.key,
                skip,
                found: &found,
            };
            let _ = find.deserialize(&mut de);
            found.get()
        }
    }
}

/// A decoy touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Touch {
    pub kind: DecoyKind,
    /// The key came in a request header that only the client's own code sets
    /// (`X-Api-Key`, `Authorization: Bearer`; not a cookie, the referrer, the origin or
    /// cached HTTP authentication). A page on another site can't add one without a CORS
    /// preflight, so the client chose to send it, with every credential on the request.
    pub in_header: bool,
}

/// `v` without one pair of surrounding double quotes.
fn unquote(v: &str) -> &str {
    v.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(v)
}

/// Looks for a JSON string that is the key (values only, not under a key `skip` names),
/// anywhere in the document; `found` is set when it is. After a match the rest of each
/// open object and array is read past (a parser checks it ends properly).
#[derive(Clone, Copy)]
struct FindKey<'a> {
    key: &'a str,
    skip: &'a dyn Fn(&str) -> bool,
    found: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for FindKey<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for FindKey<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E>(self, v: &str) -> Result<bool, E> {
        let hit = v.trim() == self.key;
        if hit {
            self.found.set(true);
        }
        Ok(hit)
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        while let Some(k) = map.next_key::<String>()? {
            if (self.skip)(&k) {
                map.next_value::<IgnoredAny>()?;
            } else if map.next_value_seed(self)? {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        while let Some(found) = seq.next_element_seed(self)? {
            if found {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(true);
            }
        }
        Ok(false)
    }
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

    /// What `touched` finds with the payload inspected and nothing excluded.
    fn kind(d: &Decoys, p: &Parts, body: &[u8]) -> Option<DecoyKind> {
        d.touched(p, body, true, &[]).map(|t| t.kind)
    }

    #[test]
    fn decoys_are_per_deployment_and_look_ordinary() {
        let a = decoys();
        let b = decoys();
        assert_eq!((&a.link, &a.key, &a.field), (&b.link, &b.key, &b.field));
        assert_eq!(
            (a.link_html(false), a.field_html()),
            (b.link_html(false), b.field_html())
        );
        let other = Decoys::derive(b"another deployment's key");
        assert_ne!(a.link, other.link);
        assert_ne!(a.key, other.key);
        assert_ne!(a.field, other.field);
        for d in [&a, &other] {
            let all = format!(
                "{} {} {} {} {} {} {} {} {} {}",
                d.link,
                d.link_text,
                d.endpoint,
                d.robots[0],
                d.robots[1],
                d.comment,
                d.field,
                d.form_id,
                d.link_html(true),
                d.field_html(),
            )
            .to_ascii_lowercase();
            for giveaway in ["decoy", "honeypot", "trap", "pattern", "guard", "fake"] {
                assert!(!all.contains(giveaway), "{giveaway} in {all}");
            }
            assert!(!d.comment.contains("--"), "{}", d.comment);
            assert!(d.comment.contains(&d.endpoint) && d.comment.contains(&d.key));
            assert!(d.link.starts_with('/') && d.endpoint.contains("api"));
            assert!(d.key.len() >= 30, "{}", d.key);
            // the leak signatures must not see the key (response inspection runs first)
            assert!(!d.key.starts_with("AKIA") && !d.key.starts_with("ASIA"));
            assert!(
                d.field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            );
            // the link and the field keep every attribute that hides them
            let link = d.link_html(false);
            let field = d.field_html();
            for attr in [
                "hidden",
                "aria-hidden=\"true\"",
                "tabindex=\"-1\"",
                "rel=\"nofollow\"",
            ] {
                assert!(link.contains(attr), "{link}");
            }
            assert!(link.contains(&format!("href=\"{}\"", d.link)));
            assert!(link.ends_with(&format!(">{}</a>", d.link_text)), "{link}");
            for attr in ["hidden", "aria-hidden=\"true\"", "autocomplete=\"off\""] {
                assert!(field.contains(attr), "{field}");
            }
            assert!(field.contains(&format!("form=\"{}\"", d.form_id)));
            assert!(field.contains(&format!("name=\"{}\"", d.field)));
            assert!(field.starts_with("<input ") && field.ends_with('>'));
            assert!(
                d.link_html(true)
                    .contains(" data-astro-prefetch=\"false\">")
            );
        }
        // the shape varies too, not only the values: path layout, key prefix and length,
        // comment wording and place, attribute order
        let many: Vec<Decoys> = (0u8..40).map(|i| Decoys::derive(&[i; 16])).collect();
        let distinct = |f: &dyn Fn(&Decoys) -> String| {
            let mut v: Vec<String> = many.iter().map(f).collect();
            v.sort();
            v.dedup();
            v.len()
        };
        let layout = |d: &Decoys| {
            let last = d.link.rsplit('/').next().unwrap_or("");
            if d.link.contains('-') {
                "word-id"
            } else if last.bytes().all(|b| b.is_ascii_hexdigit()) {
                "word/id"
            } else {
                "id/word"
            }
            .to_string()
        };
        assert_eq!(distinct(&layout), 3);
        assert!(distinct(&|d| d.key.len().to_string()) >= 5);
        assert!(
            distinct(&|d| d.key[..d.key.len() - 24]
                .chars()
                .filter(|c| !c.is_ascii_alphanumeric())
                .collect())
                >= 2
        );
        assert!(distinct(&|d| format!("{:?}", d.comment_at)) == 3);
        assert!(distinct(&|d| d.comment.split(' ').next().unwrap().to_string()) >= 4);
        assert!(distinct(&|d| d.link_html(false).replace(&d.link, "")) >= 10);
        assert!(distinct(&|d| d.field_html().replace(&d.field, "").replace(&d.form_id, "")) >= 10);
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
        let touched = |p: &Parts, body: &str| kind(&d, p, body.as_bytes());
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
                &[("x-api-key", &format!(" \"{key}\" "))],
            ),
            req(
                "GET",
                "/api/orders",
                &[("authorization", &format!("Bearer {key}"))],
            ),
            req(
                "GET",
                "/api/orders",
                &[("authorization", &format!("Token token=\"{key}\""))],
            ),
            req("GET", &format!("/api/orders?api_key={key}"), &[]),
            req("GET", &format!("/api/orders?a=1&token={key}&b=2"), &[]),
            req("GET", &format!("/api/orders?{key}"), &[]),
            req("GET", &format!("/api/keys/{key}/orders"), &[]),
        ] {
            assert_eq!(touched(&p, ""), Some(DecoyKind::Key), "{p:?}");
        }
        for userinfo in [format!("{key}:"), format!("admin:{key}")] {
            let basic = encode_base64(userinfo.as_bytes());
            let p = req("GET", "/", &[("authorization", &format!("Basic {basic}"))]);
            assert_eq!(touched(&p, ""), Some(DecoyKind::Key), "{userinfo}");
        }
        // a whole value in a body: a JSON string, a form field, a text part, the body
        let json = req("POST", "/api/x", &[("content-type", "application/json")]);
        assert_eq!(
            touched(&json, &format!("{{\"token\":\"{key}\"}}")),
            Some(DecoyKind::Key)
        );
        assert_eq!(
            touched(&json, &format!("{{\"a\":[1,{{\"b\":[\"x\",\"{key}\"]}}]}}")),
            Some(DecoyKind::Key)
        );
        let urlencoded = req(
            "POST",
            "/login",
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        assert_eq!(
            touched(&urlencoded, &format!("user=admin&password={key}")),
            Some(DecoyKind::Key)
        );
        let mp = req(
            "POST",
            "/contact",
            &[("content-type", "multipart/form-data; boundary=b")],
        );
        let part =
            format!("--b\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n{key}\r\n--b--\r\n");
        assert_eq!(touched(&mp, &part), Some(DecoyKind::Key));
        let plain = req("POST", "/auth", &[("content-type", "text/plain")]);
        assert_eq!(touched(&plain, &format!("{key}\n")), Some(DecoyKind::Key));

        // the honeypot field: filled is a touch, empty (or absent) isn't
        let form = urlencoded;
        let f = &d.field;
        assert_eq!(
            touched(&form, &format!("email=a%40b.c&{f}=http%3A%2F%2Fspam")),
            Some(DecoyKind::Field)
        );
        assert_eq!(touched(&form, &format!("email=a%40b.c&{f}=")), None);
        assert_eq!(touched(&form, &format!("email=a%40b.c&{f}=+")), None);
        assert_eq!(touched(&form, "email=a%40b.c"), None);
        assert_eq!(
            touched(&json, &format!("{{\"{f}\":\"x\"}}")),
            Some(DecoyKind::Field)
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

    /// What real flows send back to the site: the page itself (with the comment, the
    /// link and the field in it), a HAR file, an editor's HTML, a quote. None is a touch.
    #[test]
    fn the_key_inside_a_longer_text_or_a_browser_header_is_not_a_touch() {
        let d = decoys();
        let key = d.key.as_str();
        let page = format!(
            "<!doctype html><html><body><p>O'Brien's shop</p>{}<!-- {} --><form method=post>{}</form></body></html>",
            d.link_html(false),
            d.comment,
            d.field_html()
        );
        let quoted = |s: &str| serde_json::to_string(s).unwrap();
        let har = format!(
            "{{\"log\":{{\"version\":\"1.2\",\"entries\":[{{\"request\":{{\"url\":\"https://shop.example/\"}},\"response\":{{\"status\":200,\"content\":{{\"mimeType\":\"text/html\",\"text\":{}}}}}}}]}}}}",
            quoted(&page)
        );
        let json = req(
            "POST",
            "/support/upload",
            &[("content-type", "application/json")],
        );
        assert_eq!(kind(&d, &json, har.as_bytes()), None, "a HAR");
        let cms = format!(
            "{{\"title\":\"About\",\"html\":{},\"blocks\":[{{\"type\":\"comment\",\"text\":{}}}]}}",
            quoted(&page),
            quoted(&format!(" {} ", d.comment))
        );
        assert_eq!(kind(&d, &json, cms.as_bytes()), None, "innerHTML");
        let form = req(
            "POST",
            "/forum/reply",
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let reply = format!(
            "message={}&quote={}",
            urlencode("Thanks! See below"),
            urlencode(&format!("> {}\n> {}", d.comment, page))
        );
        assert_eq!(kind(&d, &form, reply.as_bytes()), None, "a quote");
        // a saved page uploaded as a file, and pasted into a text part
        let mp = req(
            "POST",
            "/support/ticket",
            &[("content-type", "multipart/form-data; boundary=b")],
        );
        let upload = format!(
            "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"page.html\"\r\nContent-Type: text/html\r\n\r\n{page}\r\n--b\r\nContent-Disposition: form-data; name=\"notes\"\r\n\r\n{page}\r\n--b--\r\n"
        );
        assert_eq!(kind(&d, &mp, upload.as_bytes()), None, "an upload");
        let text = req("POST", "/notes", &[("content-type", "text/html")]);
        assert_eq!(kind(&d, &text, page.as_bytes()), None, "raw HTML");
        // a search for a few words, the key among them
        let q = format!("/search?q={}", urlencode(&format!("what is {key}")));
        assert_eq!(kind(&d, &req("GET", &q, &[]), b""), None);
        // headers a browser fills in itself from what a page or another site chose
        let landing = format!("https://shop.example/?utm_term={key}");
        for (h, v) in [
            ("referer", landing.as_str()),
            ("referer", key),
            ("origin", key),
            (
                "cookie",
                &format!("utm_term={key}; landing={}", urlencode(&landing)),
            ),
            ("cookie", &format!("session={key}")),
            ("x-forwarded-uri", &format!("/?q={key}")),
            ("user-agent", &format!("Mozilla/5.0 {key}")),
        ] {
            let p = req("GET", "/", &[(h, v)]);
            assert_eq!(kind(&d, &p, b""), None, "{h}: {v}");
        }
    }

    #[test]
    fn exempted_payloads_and_names_are_not_looked_at() {
        let d = decoys();
        let key = d.key.as_str();
        let form = req(
            "POST",
            "/hook",
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let at = |p: &Parts, body: &str, payload: bool, excluded: &[String]| {
            d.touched(p, body.as_bytes(), payload, excluded)
                .map(|t| t.kind)
        };
        let body = format!("note={key}");
        assert_eq!(at(&form, &body, true, &[]), Some(DecoyKind::Key));
        // `waf.exclude_paths` / `skip_waf`: not in the body or the target, where a page's
        // echoes arrive
        assert_eq!(at(&form, &body, false, &[]), None);
        let field = format!("{}=spam", d.field);
        assert_eq!(at(&form, &field, true, &[]), Some(DecoyKind::Field));
        assert_eq!(at(&form, &field, false, &[]), None);
        let q = req("GET", &format!("/hook?token={key}"), &[]);
        assert_eq!(at(&q, "", false, &[]), None);
        // ... but a request header still counts (the comment says to send it there), and
        // so do the decoy routes, like traps
        for h in [
            ("x-api-key", key.to_string()),
            ("authorization", format!("Bearer {key}")),
        ] {
            let p = req("GET", "/api/v1/users", &[(h.0, &h.1)]);
            assert_eq!(at(&p, "", false, &[]), Some(DecoyKind::Key), "{h:?}");
        }
        assert_eq!(
            at(&req("GET", &d.link, &[]), "", false, &[]),
            Some(DecoyKind::Link)
        );
        // `waf.exclude_params`: that name, in a query, a form, JSON or a header; the
        // honeypot field too
        let excluded = [
            "note".to_string(),
            "x-signature".to_string(),
            d.field.clone(),
        ];
        assert_eq!(at(&form, &body, true, &excluded), None);
        assert_eq!(at(&form, &field, true, &excluded), None);
        let json = req("POST", "/hook", &[("content-type", "application/json")]);
        let nested = format!("{{\"a\":{{\"note\":\"{key}\"}}}}");
        assert_eq!(at(&json, &nested, true, &excluded), None);
        let p = req("GET", &format!("/hook?Note={key}"), &[("x-signature", key)]);
        assert_eq!(at(&p, "", true, &excluded), None);
        let other = format!("{{\"a\":{{\"other\":\"{key}\"}}}}");
        assert_eq!(at(&json, &other, true, &excluded), Some(DecoyKind::Key));
    }

    #[test]
    fn the_key_counts_anywhere_in_json() {
        let d = decoys();
        let key = d.key.as_str();
        let json = req(
            "POST",
            "/api/orders",
            &[("content-type", "application/json")],
        );
        for body in [
            format!("{{\"api_key\":\"{key}\",\"limit\":10}}"),
            format!("{{\"user\":\"bob\",\"token\":\"{key}\",\"limit\":10}}"),
            format!("{{\"variables\":{{\"token\":\"{key}\"}},\"operationName\":\"x\"}}"),
            format!("[\"{key}\",1,{{\"a\":[2,3]}}]"),
            format!("[[{{\"a\":[\"x\",\"{key}\",\"y\"],\"b\":{{\"c\":1}}}}],{{\"d\":true}}]"),
            format!("{{\"headers\":{{\"X-Api-Key\":\"{key}\",\"Accept\":\"*/*\"}}}}"),
            format!("{{\"a\":{{\"b\":{{\"c\":\" {key} \"}},\"d\":null}},\"e\":[]}}"),
            // read past by an application too: what came before a syntax error counts
            format!("{{\"token\":\"{key}\",\"limit\":}}"),
            format!("{{\"token\":\"{key}\""),
        ] {
            assert_eq!(
                kind(&d, &json, body.as_bytes()),
                Some(DecoyKind::Key),
                "{body}"
            );
        }
        for body in [
            format!("{{\"text\":\"see {key} here\",\"n\":1}}"),
            format!("{{\"{key}\":1,\"n\":2}}"),
            format!("[\"x\",1,{{\"a\":\"{key}x\"}}]"),
        ] {
            assert_eq!(kind(&d, &json, body.as_bytes()), None, "{body}");
        }
    }

    #[test]
    fn comma_joined_header_values_and_where_the_key_came_from() {
        let d = decoys();
        let key = d.key.as_str();
        let header =
            |name: &str, v: &str| d.touched(&req("GET", "/", &[(name, v)]), b"", true, &[]);
        let in_header = |t: Option<Touch>| t.map(|t| (t.kind, t.in_header));
        for v in [
            format!("{key}, {key}"),
            format!("other, {key}"),
            format!("\"{key}\",x"),
        ] {
            let found = in_header(header("x-api-key", &v));
            assert_eq!(found, Some((DecoyKind::Key, true)), "{v}");
        }
        // a client's own code set these
        for (name, v) in [
            ("x-api-key", key.to_string()),
            ("authorization", format!("Bearer {key}")),
            ("authorization", key.to_string()),
            ("x-auth", format!("Token token=\"{key}\"")),
        ] {
            let found = in_header(header(name, &v));
            assert_eq!(found, Some((DecoyKind::Key, true)), "{name}: {v}");
        }
        // a browser sends cached Basic or Digest credentials by itself
        let basic = encode_base64(format!("{key}:").as_bytes());
        for v in [
            format!("Basic {basic}"),
            format!("Digest username=\"{key}\", realm=\"x\""),
        ] {
            let found = in_header(header("authorization", &v));
            assert_eq!(found, Some((DecoyKind::Key, false)), "{v}");
        }
        // the target and the body aren't headers
        let q = d.touched(&req("GET", &format!("/?k={key}"), &[]), b"", true, &[]);
        assert_eq!(in_header(q), Some((DecoyKind::Key, false)));
        // a comma inside a URL a proxy forwards is no list of keys
        assert_eq!(header("x-forwarded-uri", &format!("/x?a=1,q={key}")), None);
    }

    #[test]
    fn decoy_routes_match_whole_segments() {
        let d = decoys();
        for r in [&d.link, &d.endpoint, &d.robots[0], &d.robots[1]] {
            let id = (r.split(['/', '-', '_']))
                .find(|s| s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .unwrap_or_else(|| panic!("an id of 8 or more hex digits in {r}"));
            assert!(id.len() <= 12, "{r}");
            for hit in [
                r.clone(),
                format!("{r}/"),
                format!("{r}/x.sql"),
                format!("{r};jsessionid=1"),
            ] {
                assert!(kind(&d, &req("GET", &hit, &[]), b"").is_some(), "{hit}");
            }
            for miss in [format!("{r}7"), format!("{r}-old"), format!("{r}.bak")] {
                assert_eq!(kind(&d, &req("GET", &miss, &[]), b""), None, "{miss}");
            }
        }
        // longer ids for every deployment
        for i in 0u8..40 {
            let d = Decoys::derive(&[i; 16]);
            for r in [&d.link, &d.endpoint, &d.robots[0], &d.robots[1]] {
                let id = (r.split(['/', '-', '_'])).find(|s| {
                    (8..=12).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
                });
                assert!(id.is_some(), "{r}");
            }
        }
    }

    #[test]
    fn a_touch_a_browser_makes_for_a_page_is_logged_and_bans_nothing() {
        let c = compiled(
            "[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:authorization\"\n",
        );
        let l = learned(&c);
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let now = Instant::now();
        let bearer = "Bearer victim-token";
        // `![](/staff/reports/…)` in a comment: every viewer's browser fetches it
        let embed = req(
            "GET",
            &d.link,
            &[
                ("authorization", bearer),
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-dest", "image"),
            ],
        );
        let r = check_at(&c, &l, ip, ip, &embed, b"", true, now);
        assert_eq!(r.touch, None);
        assert_eq!(
            r.logged,
            Some((DecoyKind::Link, "sec-fetch-site=same-origin"))
        );
        // a link to `/?q=<key>` on another site, clicked
        let link = req(
            "GET",
            &format!("/?q={}", d.key),
            &[("sec-fetch-site", "cross-site"), ("sec-fetch-user", "?1")],
        );
        let r = check_at(&c, &l, ip, ip, &link, b"", true, now);
        assert_eq!(r.logged.map(|(k, _)| k), Some(DecoyKind::Key));
        assert!(l.intel.lookup(ip).is_none(), "not banned");
        assert!(l.decoy_marks.is_empty(), "nothing marked");
        // the same touch from curl bans
        let curl = req("GET", &d.link, &[("authorization", bearer)]);
        let r = check_at(&c, &l, ip, ip, &curl, b"", true, now);
        assert_eq!((r.touch, r.logged), (Some(DecoyKind::Link), None));
        assert!(l.intel.lookup(ip).is_some());
        assert_eq!(l.decoy_marks.len(), 2, "subnet and account");
        // a payload that isn't inspected (waf.exclude_paths, skip_waf): no key touch in
        // the target
        let other: IpAddr = "198.51.100.9".parse().unwrap();
        let key = req("GET", &format!("/hook?token={}", d.key), &[]);
        let r = check_at(&c, &l, other, other, &key, b"", false, now);
        assert_eq!((r.touch, r.logged), (None, None));
        assert!(l.intel.lookup(other).is_none());
        // a link previewer fetching a decoy link someone posted: logged
        let slack = req(
            "GET",
            &d.link,
            &[(
                "user-agent",
                "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            )],
        );
        let r = check_at(&c, &l, other, other, &slack, b"", true, now);
        assert_eq!(r.logged, Some((DecoyKind::Link, "previewer")));
        assert!(l.intel.lookup(other).is_none());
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

    fn urlencode(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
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
            "[client_ip]\ntrusted_proxies = [\"10.0.0.1\"]\nfingerprint_header = \"x-ja4\"\n[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:authorization\"\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n",
        );
        let mut c = c;
        c.deception.as_mut().unwrap().cfg.challenge_fingerprint = true;
        let l = learned(&c);
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        let proxy: IpAddr = "10.0.0.1".parse().unwrap();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = Instant::now();
        let at = |p: &Parts, ip: &str, now: Instant| {
            check_at(&c, &l, ip.parse().unwrap(), proxy, p, b"", true, now)
        };
        let token = ("authorization", "Bearer s3cr3t");
        let touch = req("GET", &d.link, &[token, ("x-ja4", "t13d1516h2")]);
        let r = check_at(&c, &l, ip, proxy, &touch, b"", true, t0);
        assert_eq!(r.touch, Some(DecoyKind::Link));
        assert_eq!(r.mark, None, "no earlier touch");
        let ban = l.intel.lookup(ip).unwrap();
        assert_eq!(ban.reason, "decoy link");
        assert_eq!(l.decoy_marks.len(), 3, "subnet, fingerprint, account");
        // the same token from anywhere is blocked
        let same_account = req("GET", "/shop", &[token]);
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
            true,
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
    fn cookie_and_basic_accounts_are_marked_only_when_the_client_sent_the_key() {
        // a cookie and cached Basic credentials go with any request a browser makes, also
        // one a third party causes; a bearer token or an API key header doesn't, and
        // neither does a key in a request header no page can add without a preflight
        let c = compiled(
            "[[operations]]\nname = \"shop\"\npath = \"/shop\"\naccount = \"cookie:session\"\n[[operations]]\nname = \"intranet\"\npath = \"/intranet\"\naccount = \"header:authorization\"\n[[operations]]\nname = \"api\"\npath = \"/api\"\naccount = \"header:x-api-token\"\n",
        );
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        let now = Instant::now();
        let key = d.key.as_str();
        let basic_key = format!("Basic {}", encode_base64(format!("{key}:").as_bytes()));
        let cookie = ("cookie", "session=attacker");
        let basic = ("authorization", "Basic YXR0YWNrZXI6cHc=");
        let accounts = |target: &str, headers: &[(&str, &str)]| {
            let l = learned(&c);
            let ip: IpAddr = "192.0.2.1".parse().unwrap();
            let r = check_at(&c, &l, ip, ip, &req("GET", target, headers), b"", true, now);
            assert!(r.touch.is_some(), "{target} {headers:?}");
            l.decoy_marks.len() - 1 // without the subnet
        };
        // the hidden link (a third party can make a browser fetch it), the key in the
        // query or in cached Basic credentials: no cookie or Basic account
        assert_eq!(accounts(&d.link, &[cookie]), 0);
        assert_eq!(accounts(&d.link, &[basic]), 0);
        assert_eq!(accounts(&format!("/?k={key}"), &[cookie]), 0);
        assert_eq!(accounts("/", &[cookie, ("authorization", &basic_key)]), 0);
        // the key in a header the client's own code set: every account on the request
        assert_eq!(accounts("/", &[cookie, ("x-api-key", key)]), 1);
        // (the bearer header is an identity of its own here: `header:authorization`)
        let bearer = format!("Bearer {key}");
        assert_eq!(accounts("/", &[cookie, ("authorization", &bearer)]), 2);
        assert_eq!(accounts("/", &[basic, ("x-api-key", key)]), 1);
        // header tokens always
        for h in [
            ("authorization", "Bearer agent-token"),
            ("x-api-token", "agent-key"),
        ] {
            assert_eq!(accounts(&d.link, &[h]), 1, "{h:?}");
        }
        // a marked cookie account is blocked from anywhere
        let l = learned(&c);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        check_at(
            &c,
            &l,
            ip,
            ip,
            &req("GET", "/", &[cookie, ("x-api-key", key)]),
            b"",
            true,
            now,
        );
        let elsewhere: IpAddr = "198.51.100.1".parse().unwrap();
        let r = check_at(
            &c,
            &l,
            elsewhere,
            elsewhere,
            &req("GET", "/shop", &[cookie]),
            b"",
            true,
            now,
        );
        assert!(r.mark.as_ref().is_some_and(|m| m.block), "{r:?}");
    }

    #[test]
    fn an_unban_lifts_the_marks_the_client_left() {
        let c = compiled(
            "[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:x-api-token\"\n",
        );
        let l = learned(&c);
        let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
        let now = Instant::now();
        let touch = req("GET", &d.link, &[("x-api-token", "s")]);
        for ip in ["203.0.113.7", "198.51.100.7"] {
            let ip: IpAddr = ip.parse().unwrap();
            check_at(&c, &l, ip, ip, &touch, b"", true, now);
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
            true,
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
            true,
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
            true,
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
            true,
            Instant::now(),
        );
        let r = check_at(
            &off,
            &l,
            "203.0.113.8".parse().unwrap(),
            ip,
            &req("GET", "/", &[]),
            b"",
            true,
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
