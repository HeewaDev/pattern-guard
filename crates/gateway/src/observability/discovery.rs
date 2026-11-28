//! API discovery: what the application's API looks like from its traffic, compared with
//! its description (`[api] spec`).
//!
//! Per route (`METHOD /template`, see [`template()`]) the inventory keeps the methods,
//! parameter names with inferred types (never values), whether requests carry
//! credentials, status codes and first / last seen. With a spec loaded:
//!
//! - **shadow API**: a route the application serves that the spec doesn't document
//!   (reported once per route; a 404 is no evidence that a route exists);
//! - **zombie API**: a documented operation unused for `zombie_after_days`
//!   (`check_zombies`, once until it is used again);
//! - **API change**: a parameter or body field the documented operation doesn't declare,
//!   or, where the spec doesn't say (or for an undocumented route, or without a spec), a
//!   parameter that appears after the route's first `learn_requests` clean requests.
//!
//! Alerts never block. Each is counted in `pattern_guard_api_alerts_total{kind}` and
//! written to the decision log as an `event_type: "api"` line (at most 60 a minute).
//!
//! Only **evidence** of a real endpoint shapes the inventory: a clean request (allowed, no
//! WAF finding, no behavioural flag) that isn't a well-known scanner probe, answered by the
//! application with a 2xx or 304 (or, for methods other than `GET` and `HEAD`, any 3xx:
//! the redirect after a form post). An SPA that answers 200 to every path, or an
//! application that answers 401 before it routes, therefore can't turn a scanner's probes
//! into shadow APIs: a route is **confirmed** (kept, persisted, exported, alerted on) once
//! it is documented or evidence for it came from `[api] confirm_clients` distinct clients
//! or on as many distinct days; until then it is on probation in a small table that
//! forgets the least recently seen.
//! Parameters are learned from evidence on confirmed routes. A documented operation is
//! **used** (not a zombie) when a clean request gets a 2xx or 3xx, or when an allow-listed
//! client or an `allow` rule's request gets any answer of the application.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::header::HeaderMap;
use hyper::http::request::Parts;
use serde_json::{Map, Value, json};

use crate::hardening::classify::Class;
use crate::observability::apispec::ApiSpec;
use crate::observability::eventlog::rfc3339_now;
use crate::observability::inventory::{
    Alert, AlertKind, Inventory, Learning, N_TYPES, Observation, ParamStat, Route, ValueType, auth,
};
use crate::observability::jsonwalk::{self, Limits};
use crate::observability::template;
use crate::state::{Compiled, State};
use crate::util::{form_decode, header_str, now_secs};

/// Most parameters read from one request.
const MAX_REQUEST_PARAMS: usize = 64;
/// Values longer than this are typed `string` without a closer look.
const MAX_TYPED_VALUE: usize = 256;
/// Request JSON bodies are read this deep (deeper containers are typed, not entered);
/// keys that are values become placeholders (see [`name_part`]): a map keyed by ids,
/// e-mail addresses or dates is one field, and never names a value.
const BODY_LIMITS: Limits = Limits {
    depth: 4,
    nodes: 512,
    key_bytes: 64,
    keys: name_part,
};
const MAX_HOST: usize = 256;

/// The discovery template of a path (a request target; the query is dropped): the
/// engine's route template
/// (`pattern_guard::normalize`: numbers, UUIDs, hex and tokens become `{n}`, `{uuid}`,
/// `{hex}`, `{token}`), except that API version segments (`v1`, `V2`, `v10`) are kept,
/// so `/api/v1/…` and `/api/v2/…` stay apart, e-mail addresses (also with `%40`) become
/// `{email}`, and segments that look generated (`V1StGXR8_Z5jdHi6B-myT`, `9DbyByTvJ0`,
/// see [`template::generated`] and [`template::short_token`]) become `{token}`, so a
/// route never names one. The query string is dropped. The inventory also templates
/// documented requests from their operation and collapses literal segments by their number
/// ([`template::Collapse`], see `Inventory::prepare`).
pub fn template(path_and_query: &str) -> String {
    let path = path_and_query.split(['?', '#']).next().unwrap_or("");
    let t = pattern_guard::normalize::normalize_path(path).template;
    let email = |s: &str| {
        (s.contains('@') && is_email(s)) || (s.contains("%40") && is_email(&s.replace("%40", "@")))
    };
    let token = |s: &str| template::generated(s) || template::short_token(s);
    if !path
        .split('/')
        .any(|s| template::is_version(s) || email(s) || token(s))
    {
        return t;
    }
    path.split('/')
        .zip(t.split('/'))
        .map(|(raw, tm)| {
            if template::is_version(raw) {
                raw
            } else if email(raw) {
                "{email}"
            } else if token(raw) {
                "{token}"
            } else {
                tm
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// A key or name part that is a value (a number, UUID, e-mail address, date, hex string,
/// generated token or short id) as its placeholder (`{n}`, `{uuid}`, `{email}`, `{date}`,
/// `{hex}`, `{token}`, `{id}`), else itself.
fn name_part(k: &str) -> Cow<'_, str> {
    if template::short_token(k) {
        return "{token}".into();
    }
    if !k.bytes().any(|b| b.is_ascii_digit() || b == b'@') {
        return k.into();
    }
    let placeholder = if k.len() <= 19 && k.bytes().all(|b| b.is_ascii_digit()) {
        "{n}"
    } else if is_uuid(k) {
        "{uuid}"
    } else if is_email(k) {
        "{email}"
    } else if is_date(k) || is_datetime(k) {
        "{date}"
    } else if k.len() >= 16 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
        "{hex}"
    } else if (k.len() >= 24 && k.bytes().any(|b| b.is_ascii_digit())) || template::generated(k) {
        "{token}"
    } else if template::short_id(k) {
        "{id}"
    } else {
        return k.into();
    };
    placeholder.into()
}

/// A query or form name with its values replaced: numeric indexes become `[]`
/// (`items[0][sku]` → `items[][sku]`), other value-like parts their placeholder
/// (`filter[2024-01-31]` → `filter[{date}]`).
fn field_name(name: &str) -> Cow<'_, str> {
    if !name.bytes().any(|b| b.is_ascii_digit() || b == b'@') {
        return name.into();
    }
    let (head, mut rest) = name.split_at(name.find('[').unwrap_or(name.len()));
    let mut out = name_part(head).into_owned();
    while let Some(open) = rest.strip_prefix('[') {
        let Some(close) = open.find(']') else {
            break;
        };
        let inner = &open[..close];
        if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
            out.push_str("[]");
        } else {
            out.push('[');
            out.push_str(&name_part(inner));
            out.push(']');
        }
        rest = &open[close + 1..];
    }
    out.push_str(rest);
    out.into()
}

/// Whether the application itself answered: not blocked by the gateway, not a sign that
/// the route doesn't exist (404, 405, 410, 501), not an upstream failure (502, 504).
pub fn served(status: u16, blocked: bool) -> bool {
    !blocked && !matches!(status, 404 | 405 | 410 | 501 | 502 | 504)
}

/// Whether an answer of the application to a clean request is evidence that the route
/// exists: a 2xx or a 304. A 401, a 403 or a redirect is not, whatever the method: an
/// application that checks credentials before it routes (an SSO proxy, auth middleware
/// mounted before the routes) answers so for any path, also to a `POST`. A redirect counts
/// only for an operation the spec documents with a 3xx (see `record`).
pub fn evidence(status: u16) -> bool {
    (200..300).contains(&status) || status == 304
}

/// The client a request counts for when routes are confirmed: its address, or for IPv6
/// its /48. A subscriber is usually given a /56 or a /48 (256 to 65 536 /64s), so one
/// host could otherwise count as many clients; clients that share a /48 count once.
pub fn client_key(ip: IpAddr) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match ip {
        IpAddr::V4(v4) => v4.octets().hash(&mut h),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.octets().hash(&mut h),
            None => v6.octets()[..6].hash(&mut h),
        },
    }
    h.finish()
}

/// The type of a query or form value (`None` for an empty one).
pub fn infer_text(v: &str) -> Option<ValueType> {
    if v.is_empty() {
        return None;
    }
    if v.len() > MAX_TYPED_VALUE {
        return Some(ValueType::String);
    }
    Some(if is_integer(v) {
        ValueType::Integer
    } else if is_number(v) {
        ValueType::Number
    } else if v == "true" || v == "false" {
        ValueType::Boolean
    } else {
        string_format(v)
    })
}

/// The type of a JSON value. A string keeps its format (`uuid`, `email`, `date`,
/// `date-time`) but is never an integer or a boolean.
pub fn infer_json(v: &jsonwalk::Value<'_>) -> ValueType {
    match v {
        jsonwalk::Value::Object => ValueType::Object,
        jsonwalk::Value::Array => ValueType::Array,
        jsonwalk::Value::Bool(_) => ValueType::Boolean,
        jsonwalk::Value::Null => ValueType::Null,
        jsonwalk::Value::Num(n) if n.contains(['.', 'e', 'E']) => ValueType::Number,
        jsonwalk::Value::Num(_) => ValueType::Integer,
        jsonwalk::Value::Str(s) if s.len() > MAX_TYPED_VALUE => ValueType::String,
        jsonwalk::Value::Str(s) => string_format(s),
    }
}

fn string_format(v: &str) -> ValueType {
    if is_uuid(v) {
        ValueType::Uuid
    } else if is_email(v) {
        ValueType::Email
    } else if is_date(v) {
        ValueType::Date
    } else if is_datetime(v) {
        ValueType::DateTime
    } else {
        ValueType::String
    }
}

/// `-?[0-9]{1,18}` without leading zeros (`007` is a code, not a number).
fn is_integer(v: &str) -> bool {
    let d = v.strip_prefix('-').unwrap_or(v);
    (1..=18).contains(&d.len())
        && d.bytes().all(|b| b.is_ascii_digit())
        && (d.len() == 1 || !d.starts_with('0'))
}

/// `-?[0-9]+.[0-9]+` with an optional exponent, or `[0-9]+e[0-9]+`; not `1.2.3`.
fn is_number(v: &str) -> bool {
    if v.len() > 32 {
        return false;
    }
    let d = v.strip_prefix('-').unwrap_or(v);
    let (mantissa, exp) = match d.find(['e', 'E']) {
        Some(i) => (&d[..i], Some(&d[i + 1..])),
        None => (d, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mantissa_ok = match mantissa.split_once('.') {
        Some((a, b)) => digits(a) && digits(b),
        None => exp.is_some() && digits(mantissa),
    };
    mantissa_ok && exp.is_none_or(|e| digits(e.strip_prefix(['+', '-']).unwrap_or(e)))
}

pub(crate) fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// `local@domain.tld`: a dotted domain of letters, digits and hyphens, and a top-level
/// domain of letters that isn't a file extension (`logo@2x.png` is an image).
pub(crate) fn is_email(s: &str) -> bool {
    const FILE_TYPES: [&str; 12] = [
        "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "pdf", "avif", "bmp",
    ];
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    (1..=64).contains(&local.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b))
        && !local.starts_with('.')
        && (3..=253).contains(&domain.len())
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && (2..=24).contains(&tld.len())
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && !FILE_TYPES.contains(&tld.to_ascii_lowercase().as_str())
}

/// `YYYY-MM-DD` with a real month and day.
fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let p = &s[r];
        p.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| p.parse().ok())
            .flatten()
    };
    matches!((num(0..4), num(5..7), num(8..10)), (Some(_), Some(m), Some(d)) if (1..=12).contains(&m) && (1..=31).contains(&d))
}

/// A date, `T` or a space, `HH:MM`, optional `:SS` and fraction, optional `Z` or offset.
fn is_datetime(s: &str) -> bool {
    if s.len() < 16 || s.len() > 35 || !s.is_char_boundary(10) || !is_date(&s[..10]) {
        return false;
    }
    let rest = &s.as_bytes()[10..];
    if !matches!(rest[0], b'T' | b't' | b' ') {
        return false;
    }
    let two = |i: usize, max: u8| -> bool {
        rest.get(i..i + 2).is_some_and(|d| {
            d.iter().all(u8::is_ascii_digit) && (d[0] - b'0') * 10 + (d[1] - b'0') <= max
        })
    };
    if !(two(1, 23) && rest.get(3) == Some(&b':') && two(4, 59)) {
        return false;
    }
    let mut i = 6;
    if rest.get(i) == Some(&b':') {
        if !two(i + 1, 60) {
            return false;
        }
        i += 3;
        if rest.get(i) == Some(&b'.') {
            i += 1;
            let start = i;
            while rest.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == start {
                return false;
            }
        }
    }
    match rest.get(i) {
        None => true,
        Some(b'Z' | b'z') => i + 1 == rest.len(),
        Some(b'+' | b'-') => {
            let off = &rest[i + 1..];
            two(i + 1, 23)
                && match off.len() {
                    2 => true,
                    4 => two(i + 3, 59),
                    5 => off[2] == b':' && two(i + 4, 59),
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Parameters that aren't part of an API: campaign and click trackers, cache busters.
fn ignored(name: &str) -> bool {
    name.starts_with("utm_")
        || matches!(
            name,
            "_" | "fbclid" | "gclid" | "dclid" | "msclkid" | "yclid" | "mc_cid" | "mc_eid"
        )
}

fn usable_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && !name.chars().any(char::is_control)
}

/// The parameters of a request with their types: query parameters (`query:<name>`),
/// URL-encoded and multipart form fields (`form:<name>`) and JSON body fields
/// (`json:<path>`), at most `MAX_REQUEST_PARAMS`, each key once. `body` is cut to
/// `body_cap` bytes; a cut JSON body still yields the fields before the cut.
pub fn request_params(parts: &Parts, body: &[u8], body_cap: usize) -> Vec<(String, ValueType)> {
    let mut out: Vec<(String, ValueType)> = Vec::new();
    let add = |out: &mut Vec<(String, ValueType)>, key: String, t: ValueType| {
        if out.len() < MAX_REQUEST_PARAMS && !out.iter().any(|(k, _)| *k == key) {
            out.push((key, t));
        }
    };
    if let Some(q) = parts.uri.query() {
        for pair in q
            .split('&')
            .filter(|p| !p.is_empty())
            .take(MAX_REQUEST_PARAMS)
        {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let name = form_decode(k);
            if !usable_name(&name) || ignored(&name) {
                continue;
            }
            let t = infer_text(&form_decode(v)).unwrap_or(ValueType::String);
            add(&mut out, format!("query:{}", field_name(&name)), t);
        }
    }
    let body = &body[..body.len().min(body_cap)];
    if body.is_empty() {
        return out;
    }
    let ct = header_str(&parts.headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let first = body.iter().find(|b| !b.is_ascii_whitespace()).copied();
    if ct.contains("json") || (ct.is_empty() && matches!(first, Some(b'{' | b'['))) {
        jsonwalk::walk(body, BODY_LIMITS, |path, v| {
            if !path.is_empty() && path.len() <= 120 && !path.chars().any(char::is_control) {
                add(&mut out, format!("json:{path}"), infer_json(v));
            }
            out.len() < MAX_REQUEST_PARAMS
        });
    } else if ct.starts_with("application/x-www-form-urlencoded")
        || ct.starts_with("multipart/form-data")
    {
        let ctype = header_str(&parts.headers, "content-type").unwrap_or("");
        for (name, value) in pattern_guard::waf::form_fields(body, ctype)
            .into_iter()
            .take(MAX_REQUEST_PARAMS)
        {
            if usable_name(&name) {
                let t = infer_text(&value).unwrap_or(ValueType::String);
                add(&mut out, format!("form:{}", field_name(&name)), t);
            }
        }
    }
    out
}

/// The kinds of credentials a request carries (see [`auth`]); 0 for none.
pub fn auth_flags(h: &HeaderMap) -> u8 {
    let mut f = 0;
    if let Some(a) = h.get("authorization") {
        let scheme = a
            .as_bytes()
            .split(|b| *b == b' ')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        f |= match scheme.as_slice() {
            b"bearer" => auth::BEARER,
            b"basic" => auth::BASIC,
            b"digest" => auth::DIGEST,
            _ => auth::OTHER,
        };
    }
    for (name, flag) in [
        ("x-api-key", auth::X_API_KEY),
        ("api-key", auth::API_KEY),
        ("x-auth-token", auth::X_AUTH_TOKEN),
    ] {
        if h.contains_key(name) {
            f |= flag;
        }
    }
    f
}

/// The request as discovery sees it.
pub(crate) struct Seen<'a> {
    pub parts: &'a Parts,
    pub body: &'a [u8],
    pub ip: IpAddr,
    pub id: &'a str,
    /// Allowed without WAF findings or a behavioural flag.
    pub clean: bool,
}

/// Records one request in the inventory and reports the alerts it raises.
pub(crate) fn record(
    state: &Arc<State>,
    c: &Compiled,
    seen: &Seen<'_>,
    status: u16,
    blocked: bool,
) {
    let path_q = seen
        .parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let method = seen.parts.method.as_str();
    let probe = pattern_guard::normalize::is_probe_path(seen.parts.uri.path(), &[]);
    let clean = seen.clean && !blocked;
    let inv = &state.learned.inventory;
    let spec = c.api_spec.as_deref();
    // the template and the spec match, found outside the lock
    let (template, op) = inv.prepare(method, path_q, spec);
    let redirects = op
        .and_then(|i| spec?.operation(i))
        .is_some_and(|o| o.redirects());
    // an OPTIONS preflight is answered by CORS middleware for any path: never evidence,
    // never a use
    let evidence = clean
        && !probe
        && method != "OPTIONS"
        && (evidence(status) || (redirects && (300..400).contains(&status)));
    let served = served(status, blocked);
    let params =
        evidence.then(|| request_params(seen.parts, seen.body, c.cfg.waf.inspect_body_bytes));
    let o = Observation {
        method,
        template: &template,
        status,
        blocked,
        served,
        evidence,
        used: evidence,
        client: client_key(seen.ip),
        op,
        params: params
            .as_deref()
            .map(|p| (p, auth_flags(&seen.parts.headers))),
        now: now_secs(),
    };
    let learn = Learning {
        requests: c.cfg.api.learn_requests,
        clients: c.cfg.api.confirm_clients,
    };
    let alerts = inv.observe(&o, spec, learn);
    state
        .runtime
        .metrics
        .api_routes
        .store(inv.len() as u64, Relaxed);
    emit(state, &alerts, Some((seen, status)), c.cfg.log.mask);
}

/// A request that skipped inspection (the allow list, an `allow` rule): it marks the
/// documented operation it calls as used when the answer is evidence (a 2xx or 304, or a
/// 3xx the operation documents), and is otherwise not recorded (it is no evidence about
/// the rest of the inventory). Allow rules can match what a client controls (a path, a user
/// agent), so a scanner's 400s and 401s on an allow-ruled webhook don't keep a retired one
/// alive.
pub(crate) fn record_trusted(state: &State, c: &Compiled, method: &str, path_q: &str, status: u16) {
    let Some(spec) = c.api_spec.as_deref() else {
        return;
    };
    if method == "OPTIONS" || !served(status, false) {
        return;
    }
    let inv = &state.learned.inventory;
    let (_, op) = inv.prepare(method, path_q, Some(spec));
    let Some(op) = op.and_then(|i| spec.operation(i)) else {
        return;
    };
    if evidence(status) || (op.redirects() && (300..400).contains(&status)) {
        inv.mark_used(op, now_secs());
    }
}

/// Raises the zombie alerts due at `now` (run every minute, see `start_background`).
pub(crate) fn check_zombies(state: &State, now: u64) {
    let c = state.compiled();
    let Some(spec) = c.api_spec.as_deref() else {
        return;
    };
    let after = c.cfg.api.zombie_after_days.saturating_mul(86_400);
    let alerts = state.learned.inventory.zombies(spec, now, after);
    emit(state, &alerts, None, c.cfg.log.mask);
}

fn emit(state: &State, alerts: &[Alert], req: Option<(&Seen<'_>, u16)>, mask: bool) {
    for a in alerts {
        state.runtime.metrics.inc_api_alert(a.kind);
        if let (true, Some(log)) = (a.logged, &state.runtime.log) {
            log.log(alert_line(a, req, mask));
        }
    }
}

/// `query:page` → `("query", "page")`.
fn split_key(key: &str) -> (&str, &str) {
    key.split_once(':').unwrap_or(("", key))
}

/// The decision-log line of an alert (`event_type: "api"`). It names the route and the
/// parameter, never a value: no URL, no query. With `[log] mask`, whatever of a value might
/// still be in a template or a parameter name (a card number, an e-mail address, a key of
/// a known format) is masked like the rest of the log.
fn alert_line(a: &Alert, req: Option<(&Seen<'_>, u16)>, mask: bool) -> String {
    let shown = |s: &str| -> String {
        if mask {
            crate::hardening::classify::mask_text(s).into_owned()
        } else {
            s.to_string()
        }
    };
    let (method, template) = a.route.split_once(' ').unwrap_or(("", a.route.as_str()));
    let mut api = json!({
        "kind": a.kind.as_str(),
        "route": shown(&a.route),
        "method": method,
        "template": shown(template),
    });
    if let Some((key, t)) = &a.param {
        let (loc, name) = split_key(key);
        api["param"] = shown(name).into();
        api["in"] = loc.into();
        api["type"] = t.as_str().into();
    }
    if let Some(p) = &a.spec_path {
        api["spec_path"] = p.as_str().into();
    }
    if a.kind == AlertKind::Zombie {
        api["unused_days"] = a.unused_days.into();
        api["last_used"] = a.last_used.into();
    }
    let mut line = json!({
        "timestamp": rfc3339_now(),
        "event_type": "api",
        "pattern_guard": {"api": api},
    });
    if let Some((s, status)) = req {
        let ip = s.ip.to_string();
        line["src_ip"] = ip.clone().into();
        line["srcip"] = ip.into();
        line["http"] = json!({
            "hostname": header_str(&s.parts.headers, "host").map(|h| clip(h, MAX_HOST)),
            "http_method": method,
            "status": status,
        });
        line["pattern_guard"]["request_id"] = s.id.into();
    }
    line.to_string()
}

fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

// ------------------------------------------------------------------- documents

/// The `/inventory` document.
pub fn inventory_json(state: &State) -> String {
    let c = state.compiled();
    inventory_document(&state.learned.inventory, c.api_spec.as_deref()).to_string()
}

fn param_json(key: &str, p: &ParamStat) -> Value {
    let (loc, name) = split_key(key);
    let types: Map<String, Value> = ValueType::ALL
        .iter()
        .zip(p.types)
        .filter(|(_, n)| *n > 0)
        .map(|(t, n)| (t.as_str().to_string(), n.into()))
        .collect();
    json!({
        "name": name, "in": loc, "type": p.main_type().as_str(), "types": types,
        "seen": p.seen, "first_seen": p.first_seen, "last_seen": p.last_seen,
    })
}

/// What the sampled responses of a route held: `classified` responses, the `classes`
/// found (least sensitive first) and the most sensitive one (`sensitivity`, or null).
fn data_json(r: &Route) -> Value {
    let classes: Vec<&str> = Class::in_bits(r.data_classes)
        .into_iter()
        .map(Class::as_str)
        .collect();
    json!({
        "classified": r.responses_classified,
        "classes": classes,
        "sensitivity": Class::most_sensitive(r.data_classes).map(Class::as_str),
    })
}

/// The inventory as JSON: `routes` (confirmed ones first, each tier most requested
/// first), `count`, `confirmed` and `probation`, and with a spec, each route's `spec`
/// status and the spec's operations and zombies.
pub(crate) fn inventory_document(inv: &Inventory, spec: Option<&ApiSpec>) -> Value {
    let mut routes = inv.snapshot();
    routes.sort_by_key(|(_, r)| (!r.confirmed, std::cmp::Reverse(r.stats.requests)));
    let count = routes.len();
    let confirmed = routes.iter().filter(|(_, r)| r.confirmed).count();
    let items: Vec<Value> = routes
        .iter()
        .map(|(key, r)| {
            let (method, template) = key.split_once(' ').unwrap_or(("", key.as_str()));
            let mut item = json!({
                "route": key,
                "method": method,
                "template": template,
                "confirmed": r.confirmed,
                "stats": r.stats,
                "auth": {
                    "with": r.auth_with,
                    "without": r.sampled - r.auth_with.min(r.sampled),
                    "schemes": auth::names(r.auth_schemes),
                },
                "params": r.params.iter().map(|(k, p)| param_json(k, p)).collect::<Vec<_>>(),
                "data": data_json(r),
            });
            if let Some(spec) = spec {
                let op = r
                    .documented_by(spec, method, template)
                    .and_then(|i| spec.operation(i));
                item["spec"] = match op {
                    Some(op) => json!({"status": "documented", "path": op.path}),
                    None if r.confirmed => json!({"status": "shadow"}),
                    None if r.stats.served == 0 => json!({"status": "unserved"}),
                    None => json!({"status": "unconfirmed"}),
                };
            }
            item
        })
        .collect();
    let mut doc = json!({
        "routes": items,
        "count": count,
        "confirmed": confirmed,
        "probation": count - confirmed,
        "observing_since": inv.observing_since(),
    });
    if let Some(spec) = spec {
        let uses = inv.operations();
        let mut zombies: Vec<String> = spec
            .operations()
            .iter()
            .map(|op| op.key())
            .filter(|k| uses.get(k).is_some_and(|u| u.zombie))
            .collect();
        zombies.sort();
        let used = spec
            .operations()
            .iter()
            .filter(|op| uses.get(&op.key()).is_some_and(|u| u.last_used.is_some()))
            .count();
        doc["spec"] = json!({
            "version": spec.version,
            "operations": spec.operations().len(),
            "used": used,
            "zombies": zombies,
        });
    }
    doc
}

/// `/inventory/openapi.json`: a draft OpenAPI 3.0 document of the confirmed routes the
/// application served (see [`draft_document`]).
pub fn draft_openapi(state: &State) -> String {
    let c = state.compiled();
    let inv = &state.learned.inventory;
    draft_document(
        &inv.snapshot(),
        c.api_spec.as_deref(),
        inv.observing_since(),
    )
    .to_string()
}

/// An OpenAPI path for a template, with its path parameters named after the
/// placeholders (`{n}`, `{n2}`, `{uuid}`, …). `None` for a cut template or one with braces
/// of its own.
fn openapi_path(template: &str) -> Option<(String, Vec<(String, Value)>)> {
    if template.contains('…') {
        return None;
    }
    let mut out = String::with_capacity(template.len());
    let mut params: Vec<(String, Value)> = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let (kind, schema) = [
            ("{n}", json!({"type": "integer"})),
            ("{uuid}", json!({"type": "string", "format": "uuid"})),
            ("{email}", json!({"type": "string", "format": "email"})),
            (
                "{hex}",
                json!({"type": "string", "pattern": "^[0-9a-fA-F]+$"}),
            ),
            ("{token}", json!({"type": "string"})),
            ("{param}", json!({"type": "string"})),
        ]
        .into_iter()
        .find(|(k, _)| tail.starts_with(k))?;
        let base = &kind[1..kind.len() - 1];
        let same = params.iter().filter(|(n, _)| n.starts_with(base)).count();
        let name = if same == 0 {
            base.to_string()
        } else {
            format!("{base}{}", same + 1)
        };
        out.push('{');
        out.push_str(&name);
        out.push('}');
        params.push((name, schema));
        rest = &tail[kind.len()..];
    }
    out.push_str(rest);
    Some((out, params))
}

/// The schema of a value seen with these types. Query and form values are strings on
/// the wire, so a mix of types there is a string; a mix in JSON has no type.
fn type_schema(types: &[u32; N_TYPES], text: bool) -> Value {
    let seen: Vec<ValueType> = ValueType::ALL
        .into_iter()
        .filter(|t| *t != ValueType::Null && types[*t as usize] > 0)
        .collect();
    let stringish = |t: &ValueType| {
        matches!(
            t,
            ValueType::String
                | ValueType::Uuid
                | ValueType::Email
                | ValueType::Date
                | ValueType::DateTime
        )
    };
    let mut s = match seen.as_slice() {
        [] => json!({}),
        [ValueType::Integer] => json!({"type": "integer"}),
        [ValueType::Integer, ValueType::Number] | [ValueType::Number] => {
            json!({"type": "number"})
        }
        [ValueType::Boolean] => json!({"type": "boolean"}),
        [ValueType::Object] => json!({"type": "object"}),
        [ValueType::Array] => json!({"type": "array", "items": {}}),
        [one] if stringish(one) && *one != ValueType::String => {
            json!({"type": "string", "format": one.as_str()})
        }
        many if text || many.iter().all(stringish) => json!({"type": "string"}),
        _ => json!({}),
    };
    if types[ValueType::Null as usize] > 0 {
        s["nullable"] = true.into();
    }
    s
}

/// A body schema built from dotted field paths (`user.name`, `items[].sku`).
#[derive(Default)]
struct Node<'a> {
    stat: Option<&'a ParamStat>,
    children: std::collections::BTreeMap<&'a str, Node<'a>>,
    items: Option<Box<Node<'a>>>,
}

impl<'a> Node<'a> {
    fn insert(&mut self, path: &'a str, stat: &'a ParamStat) {
        let mut node = self;
        for seg in path.split('.') {
            let name = seg.trim_end_matches("[]");
            let arrays = (seg.len() - name.len()) / 2;
            if !name.is_empty() {
                node = node.children.entry(name).or_default();
            }
            for _ in 0..arrays {
                node = node.items.get_or_insert_with(Default::default);
            }
        }
        node.stat = Some(stat);
    }

    /// `seen`: how often this node was seen, to tell required children.
    fn schema(&self, seen: u64, text: bool) -> Value {
        let seen = self.stat.map_or(seen, |s| s.seen);
        if !self.children.is_empty() {
            // keys that were values (`{n}`, `{email}`, …): a map, not named properties
            let (map, named): (Vec<_>, Vec<_>) =
                self.children.iter().partition(|(k, _)| k.starts_with('{'));
            let props: Map<String, Value> = named
                .iter()
                .map(|(k, n)| (k.to_string(), n.schema(seen, text)))
                .collect();
            let required: Vec<&str> = named
                .iter()
                .filter(|(_, n)| seen >= 3 && n.stat.is_some_and(|s| s.seen >= seen))
                .map(|(k, _)| **k)
                .collect();
            let mut s = json!({"type": "object"});
            if !props.is_empty() {
                s["properties"] = props.into();
            }
            if let [(_, n)] = map.as_slice() {
                s["additionalProperties"] = n.schema(seen, text);
            } else if !map.is_empty() {
                s["additionalProperties"] = true.into();
            }
            if !required.is_empty() {
                s["required"] = required.into();
            }
            return s;
        }
        if let Some(items) = &self.items {
            return json!({"type": "array", "items": items.schema(seen, text)});
        }
        self.stat
            .map_or_else(|| json!({}), |s| type_schema(&s.types, text))
    }
}

fn operation(
    key: &str,
    r: &Route,
    spec: Option<&ApiSpec>,
    path_params: &[(String, Value)],
) -> Value {
    let (method, template) = key.split_once(' ').unwrap_or(("", key));
    let mut params: Vec<Value> = path_params
        .iter()
        .map(|(name, schema)| json!({"name": name, "in": "path", "required": true, "schema": schema}))
        .collect();
    let mut json_body = Node::default();
    let mut form_body = Node::default();
    for (k, p) in &r.params {
        match split_key(k) {
            ("query", name) => params.push(json!({
                "name": name,
                "in": "query",
                "required": r.sampled >= 3 && p.seen >= r.sampled,
                "schema": type_schema(&p.types, true),
            })),
            ("json", path) => json_body.insert(path, p),
            ("form", name) => form_body.insert(name, p),
            _ => {}
        }
    }
    let mut op = json!({
        "summary": format!("Observed {method} {template}"),
        "responses": r.stats.statuses.iter()
            .map(|(s, n)| (s.to_string(), json!({"description": format!("Observed {n} times")})))
            .collect::<Map<String, Value>>(),
        "x-pattern-guard": {
            "requests": r.stats.requests,
            "first_seen": r.stats.first_seen,
            "last_seen": r.stats.last_seen,
        },
    });
    if !params.is_empty() {
        op["parameters"] = params.into();
    }
    let mut content = Map::new();
    if !json_body.children.is_empty() || json_body.items.is_some() {
        content.insert(
            "application/json".into(),
            json!({"schema": json_body.schema(r.sampled, false)}),
        );
    }
    if !form_body.children.is_empty() {
        content.insert(
            "application/x-www-form-urlencoded".into(),
            json!({"schema": form_body.schema(r.sampled, true)}),
        );
    }
    if !content.is_empty() {
        op["requestBody"] = json!({"content": content});
    }
    if r.data_classes != 0 {
        op["x-pattern-guard"]["data"] = data_json(r);
    }
    if r.auth_with > 0 {
        let mut security: Vec<Value> = auth::names(r.auth_schemes)
            .into_iter()
            .map(|n| {
                let mut requirement = Map::new();
                requirement.insert(n.to_string(), json!([]));
                Value::Object(requirement)
            })
            .collect();
        if r.auth_with < r.sampled {
            security.push(json!({})); // seen without credentials too
        }
        op["security"] = security.into();
    }
    if let Some(spec) = spec {
        let documented = r
            .documented_by(spec, method, template)
            .and_then(|i| spec.operation(i))
            .map(|o| o.path.clone());
        op["x-pattern-guard"]["documented"] = documented.is_some().into();
        if let Some(p) = documented {
            op["x-pattern-guard"]["spec_path"] = p.into();
        }
    }
    op
}

fn security_scheme(name: &str) -> Value {
    match name {
        "bearer" => json!({"type": "http", "scheme": "bearer"}),
        "basic" => json!({"type": "http", "scheme": "basic"}),
        "digest" => json!({"type": "http", "scheme": "digest"}),
        "authorization" => json!({"type": "apiKey", "in": "header", "name": "Authorization"}),
        "x-api-key" => json!({"type": "apiKey", "in": "header", "name": "X-API-Key"}),
        "api-key" => json!({"type": "apiKey", "in": "header", "name": "Api-Key"}),
        _ => json!({"type": "apiKey", "in": "header", "name": "X-Auth-Token"}),
    }
}

/// A draft OpenAPI 3.0.3 document of the confirmed routes in `routes` that the
/// application served:
/// paths from the templates, path, query and body parameters with their inferred types
/// (required when every sampled request had them), the status codes seen, and security
/// where requests carried credentials. Routes with a cut template, braces in the path or
/// a method OpenAPI doesn't know are left out.
pub fn draft_document(routes: &[(String, Route)], spec: Option<&ApiSpec>, since: u64) -> Value {
    const METHODS: [&str; 8] = [
        "get", "put", "post", "delete", "options", "head", "patch", "trace",
    ];
    let mut paths: std::collections::BTreeMap<String, Map<String, Value>> = Default::default();
    let mut schemes = std::collections::BTreeSet::new();
    let mut listed = 0usize;
    for (key, r) in routes {
        if !r.confirmed || r.stats.served == 0 {
            continue;
        }
        let (method, template) = key.split_once(' ').unwrap_or(("", key.as_str()));
        let m = method.to_ascii_lowercase();
        if !METHODS.contains(&m.as_str()) {
            continue;
        }
        let Some((path, path_params)) = openapi_path(template) else {
            continue;
        };
        schemes.extend(auth::names(r.auth_schemes));
        paths
            .entry(path)
            .or_default()
            .insert(m, operation(key, r, spec, &path_params));
        listed += 1;
    }
    let mut doc = json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Draft API from observed traffic",
            "version": "draft",
            "description": format!(
                "Generated by Pattern-Guard from {listed} confirmed operations the application \
                 served (observed since Unix time {since}). Types are inferred from the \
                 requests seen; review before using it as the API description."
            ),
        },
        "paths": paths,
    });
    if !schemes.is_empty() {
        let defs: Map<String, Value> = schemes
            .into_iter()
            .map(|n| (n.to_string(), security_scheme(n)))
            .collect();
        doc["components"] = json!({"securitySchemes": defs});
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::inventory::Inventory;

    #[test]
    fn templates_keep_api_versions() {
        assert_eq!(template("/api/v2/orders/17?x=1"), "/api/v2/orders/{n}");
        assert_eq!(template("/V1/a"), "/V1/a");
        assert_eq!(template("/v2024/a"), "/v{n}/a", "not a version");
        assert_eq!(template("/img/1001_3.jpg"), "/img/{n}_{n}.jpg");
        assert_eq!(template("/"), "/");
        assert_eq!(template(""), "/");
        assert_eq!(template("/a/"), "/a/");
        assert_eq!(
            template("/users/jane.doe@example.com/orders"),
            "/users/{email}/orders"
        );
        assert_eq!(template("/users/jane%40example.com"), "/users/{email}");
        assert_eq!(
            template("/img/logo@2x.png"),
            "/img/logo@{n}x.png",
            "not an address"
        );
        // generated values become `{token}`, names with digits stay
        assert_eq!(template("/s/V1StGXR8_Z5jdHi6B-myT"), "/s/{token}");
        assert_eq!(
            template("/reset/aB3dE5fG7hI9/confirm"),
            "/reset/{token}/confirm"
        );
        assert_eq!(template("/apis/v1beta1/pods"), "/apis/v{n}beta{n}/pods");
        assert_eq!(template("/oauth2callback"), "/oauth{n}callback");
    }

    #[test]
    fn alert_lines_are_masked() {
        let mut a = Alert {
            kind: AlertKind::Change,
            route: "GET /pay/4111111111111111".into(),
            param: Some(("query:jane@example.com".into(), ValueType::String)),
            spec_path: None,
            last_used: None,
            unused_days: 0,
            logged: true,
        };
        let v: Value = serde_json::from_str(&alert_line(&a, None, true)).unwrap();
        let api = &v["pattern_guard"]["api"];
        assert_eq!(api["route"], "GET /pay/4111********1111");
        assert_eq!(api["template"], "/pay/4111********1111");
        assert_eq!(api["param"], "j***@example.com");
        assert_eq!(api["in"], "query");
        let v: Value = serde_json::from_str(&alert_line(&a, None, false)).unwrap();
        assert_eq!(
            v["pattern_guard"]["api"]["template"],
            "/pay/4111111111111111"
        );
        a.param = None;
        a.route = "GET /api/orders/{n}".into();
        let v: Value = serde_json::from_str(&alert_line(&a, None, true)).unwrap();
        assert_eq!(v["pattern_guard"]["api"]["route"], "GET /api/orders/{n}");
    }

    #[test]
    fn evidence_of_an_endpoint() {
        for (s, want) in [
            (200, true),
            (204, true),
            (304, true),
            (302, false),
            (301, false),
            (303, false), // a POST redirected to a login page proves nothing either
            (401, false),
            (403, false),
            (404, false),
            (500, false),
        ] {
            assert_eq!(evidence(s), want, "{s}");
        }
        let ip = |s: &str| client_key(s.parse().unwrap());
        assert_ne!(ip("198.51.100.1"), ip("198.51.100.2"));
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"), "one /64");
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:ff00::1"), "one /48");
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:2:2::1"));
        assert_eq!(ip("::ffff:198.51.100.1"), ip("198.51.100.1"));
    }

    #[test]
    fn names_never_carry_values() {
        assert_eq!(field_name("page"), "page");
        assert_eq!(field_name("items[0][sku]"), "items[][sku]");
        assert_eq!(field_name("filter[2024-01-31]"), "filter[{date}]");
        assert_eq!(field_name("address_line2"), "address_line2");
        assert_eq!(field_name("4111111111111111"), "{n}");
        assert_eq!(field_name("a[b"), "a[b");
        assert_eq!(name_part("jane@example.com"), "{email}");
        assert_eq!(name_part("2024-01-31T10:00:00Z"), "{date}");
        assert_eq!(name_part("123e4567-e89b-12d3-a456-426614174000"), "{uuid}");
        assert_eq!(name_part("sku2"), "sku2");
        // tokens and short ids are values too
        assert_eq!(name_part("aB3dE5fG7hI9"), "{token}");
        assert_eq!(name_part("abc123"), "{id}");
        assert_eq!(name_part("sha256"), "sha256");
        assert_eq!(
            field_name("tokens[V1StGXR8_Z5jdHi6B-myT]"),
            "tokens[{token}]"
        );
        let p = parts(
            "/x?aB3dE5fG7hI9&page=1",
            &[("content-type", "application/json")],
        );
        let got = request_params(
            &p,
            br#"{"abc123": {"sha256": "x"}, "by": {"k3j5h2l9m8": 1}}"#,
            1 << 16,
        );
        let keys: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "query:{token}",
                "query:page",
                "json:{id}",
                "json:{id}.sha256",
                "json:by",
                "json:by.{token}"
            ]
        );
        let p = parts(
            "/x?ids[0]=1&ids[1]=2",
            &[("content-type", "application/json")],
        );
        let got = request_params(
            &p,
            br#"{"scores": {"17": 1, "18": 2}, "2024-01-01": true, "by": {"jane@example.com": {"n2": 1}}}"#,
            1 << 16,
        );
        let keys: Vec<&str> = got.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "query:ids[]",
                "json:scores",
                "json:scores.{n}",
                "json:{date}",
                "json:by",
                "json:by.{email}",
                "json:by.{email}.n2"
            ]
        );
    }

    #[test]
    fn value_types() {
        use ValueType::*;
        for (v, t) in [
            ("42", Integer),
            ("-7", Integer),
            ("0", Integer),
            ("007", String),
            ("12345678901234567890", String),
            ("1.5", Number),
            ("-0.25", Number),
            ("2e10", Number),
            ("1.2.3", String),
            (".5", String),
            ("1e", String),
            ("true", Boolean),
            ("True", String),
            ("123e4567-e89b-12d3-a456-426614174000", Uuid),
            ("123e4567-e89b-12d3-a456-42661417400g", String),
            ("jane.doe+shop@example.co.uk", Email),
            ("logo@2x.png", String),
            ("a@b", String),
            ("@example.com", String),
            ("2024-02-29", Date),
            ("2024-13-01", String),
            ("2024-1-01", String),
            ("2024-02-29T13:45:00Z", DateTime),
            ("2024-02-29T13:45:00.123+02:00", DateTime),
            ("2024-02-29 13:45", DateTime),
            ("2024-02-29T25:00:00Z", String),
            ("2024-02-29T13:45:00X", String),
            ("hello world", String),
        ] {
            assert_eq!(infer_text(v), Some(t), "{v}");
        }
        assert_eq!(infer_text(""), None);
        assert_eq!(infer_text(&"9".repeat(300)), Some(String));
        let j = |v: jsonwalk::Value| infer_json(&v);
        assert_eq!(j(jsonwalk::Value::Num("12")), Integer);
        assert_eq!(j(jsonwalk::Value::Num("1.0")), Number);
        assert_eq!(
            j(jsonwalk::Value::Str("42".into())),
            String,
            "a JSON string stays one"
        );
        assert_eq!(j(jsonwalk::Value::Str("2024-01-02".into())), Date);
        assert_eq!(j(jsonwalk::Value::Null), Null);
    }

    fn parts(uri: &str, headers: &[(&str, &str)]) -> Parts {
        let mut b = hyper::Request::post(uri);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(()).unwrap().into_parts().0
    }

    #[test]
    fn request_parameters() {
        let p = parts(
            "/orders?page=2&sort=asc&utm_source=x&_=123&page=3&e%6Dail=a%40b.io",
            &[("content-type", "application/json")],
        );
        let got = request_params(
            &p,
            br#"{"sku": "A-1", "qty": 2, "gift": null, "to": {"name": "J", "zip": "007"}, "items": [{"id": 1}]}"#,
            1 << 16,
        );
        let keys: Vec<(&str, &str)> = got.iter().map(|(k, t)| (k.as_str(), t.as_str())).collect();
        assert_eq!(
            keys,
            vec![
                ("query:page", "integer"),
                ("query:sort", "string"),
                ("query:email", "email"),
                ("json:sku", "string"),
                ("json:qty", "integer"),
                ("json:gift", "null"),
                ("json:to", "object"),
                ("json:to.name", "string"),
                ("json:to.zip", "string"),
                ("json:items", "array"),
                ("json:items[]", "object"),
                ("json:items[].id", "integer"),
            ]
        );
        // forms, multipart, and a JSON body without a content type
        let p = parts(
            "/login",
            &[("content-type", "application/x-www-form-urlencoded")],
        );
        let got = request_params(&p, b"user=jane&remember=true", 1 << 16);
        assert_eq!(got[1], ("form:remember".into(), ValueType::Boolean));
        let p = parts("/x", &[]);
        assert_eq!(request_params(&p, b" {\"a\": 1}", 1 << 16)[0].0, "json:a");
        assert!(request_params(&p, b"plain text", 1 << 16).is_empty());
        // bounded: parameters per request, the body cap
        let q: Vec<String> = (0..200).map(|i| format!("p{i}=1")).collect();
        let p = parts(&format!("/x?{}", q.join("&")), &[]);
        assert_eq!(request_params(&p, b"", 0).len(), MAX_REQUEST_PARAMS);
        let p = parts("/x", &[("content-type", "application/json")]);
        let got = request_params(&p, br#"{"a": 1, "b": 2}"#, 8);
        assert_eq!(got, vec![("json:a".into(), ValueType::Integer)]);
    }

    #[test]
    fn auth_kinds() {
        let h = |v: &[(&str, &str)]| auth_flags(&parts("/", v).headers);
        assert_eq!(h(&[]), 0);
        assert_eq!(h(&[("authorization", "Bearer x")]), auth::BEARER);
        assert_eq!(h(&[("authorization", "basic eA==")]), auth::BASIC);
        assert_eq!(h(&[("authorization", "Token x")]), auth::OTHER);
        assert_eq!(
            h(&[("x-api-key", "k"), ("authorization", "Bearer y")]),
            auth::X_API_KEY | auth::BEARER
        );
    }

    #[test]
    fn path_names_and_schemas() {
        let (p, params) = openapi_path("/a/{n}/b/{n}/{uuid}/img_{n}.jpg").unwrap();
        assert_eq!(p, "/a/{n}/b/{n2}/{uuid}/img_{n3}.jpg");
        assert_eq!(params.len(), 4);
        assert!(openapi_path("/cut…").is_none());
        assert!(openapi_path("/a/{x}").is_none(), "braces sent by a client");
        let (p, params) = openapi_path("/users/{email}").unwrap();
        assert_eq!(
            (p.as_str(), params[0].1["format"].as_str()),
            ("/users/{email}", Some("email"))
        );
        let mut t = [0u32; N_TYPES];
        t[ValueType::Integer as usize] = 3;
        assert_eq!(type_schema(&t, true), json!({"type": "integer"}));
        t[ValueType::Number as usize] = 1;
        assert_eq!(type_schema(&t, false), json!({"type": "number"}));
        t[ValueType::String as usize] = 1;
        assert_eq!(type_schema(&t, true), json!({"type": "string"}));
        assert_eq!(type_schema(&t, false), json!({}));
        let mut u = [0u32; N_TYPES];
        u[ValueType::Uuid as usize] = 2;
        u[ValueType::Null as usize] = 1;
        assert_eq!(
            type_schema(&u, false),
            json!({"type": "string", "format": "uuid", "nullable": true})
        );
    }

    #[test]
    fn the_draft_lists_served_routes() {
        let inv = Inventory::default();
        let req = |m: &str, uri: &str, body: &[u8], ct: &str, auth: &str, status: u16| {
            let mut h = vec![("content-type", ct)];
            if !auth.is_empty() {
                h.push(("authorization", auth));
            }
            let p = parts(uri, &h);
            let pq = p.uri.path_and_query().unwrap().as_str().to_string();
            let params = request_params(&p, body, 1 << 16);
            let t = template(&pq);
            let evidence = evidence(status);
            inv.observe(
                &Observation {
                    method: m,
                    template: &t,
                    status,
                    blocked: false,
                    served: served(status, false),
                    evidence,
                    used: evidence,
                    client: 1,
                    op: None,
                    params: evidence.then_some((&params[..], auth_flags(&p.headers))),
                    now: 1,
                },
                None,
                crate::observability::inventory::Learning {
                    requests: 100,
                    clients: 1,
                },
            );
        };
        for i in 0..4 {
            req(
                "POST",
                &format!("/api/v1/orders/{i}/items?dry_run=true"),
                format!(r#"{{"sku": "A{i}", "qty": {i}, "tags": ["x"], "ship": {{"zip": "1"}}}}"#)
                    .as_bytes(),
                "application/json",
                if i == 0 { "" } else { "Bearer t" },
                201,
            );
        }
        req("GET", "/missing", b"", "", "", 404);
        req("PROPFIND", "/dav", b"", "", "", 207);
        req(
            "PUT",
            "/users/jane@example.com/scores",
            br#"{"by_day": {"2024-01-01": 3, "2024-01-02": 4}}"#,
            "application/json",
            "",
            204,
        );
        let doc = draft_document(&inv.snapshot(), None, 1);
        let paths = doc["paths"].as_object().unwrap();
        assert_eq!(
            paths.len(),
            2,
            "404s and unknown methods are left out: {doc}"
        );
        let scores = &paths["/users/{email}/scores"]["put"];
        assert_eq!(scores["parameters"][0]["schema"]["format"], "email");
        let body = &scores["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(
            body["properties"]["by_day"],
            json!({"type": "object", "additionalProperties": {"type": "integer"}}),
            "a map, not one property per day"
        );
        let op = &paths["/api/v1/orders/{n}/items"]["post"];
        assert_eq!(op["parameters"][0]["name"], "n");
        assert_eq!(op["parameters"][0]["in"], "path");
        assert_eq!(op["parameters"][1]["name"], "dry_run");
        assert_eq!(op["parameters"][1]["required"], true);
        assert_eq!(op["parameters"][1]["schema"]["type"], "boolean");
        let body = &op["requestBody"]["content"]["application/json"]["schema"];
        assert_eq!(body["properties"]["qty"]["type"], "integer");
        assert_eq!(body["properties"]["tags"]["items"]["type"], "string");
        assert_eq!(
            body["properties"]["ship"]["properties"]["zip"]["type"],
            "string"
        );
        assert_eq!(body["required"], json!(["qty", "ship", "sku", "tags"]));
        assert_eq!(op["responses"]["201"]["description"], "Observed 4 times");
        assert_eq!(op["security"], json!([{"bearer": []}, {}]));
        assert_eq!(
            doc["components"]["securitySchemes"]["bearer"]["scheme"],
            "bearer"
        );
        // the draft is a document this gateway can load as its spec, and it covers itself
        let spec = ApiSpec::from_json_str(&doc.to_string()).unwrap();
        assert!(spec.find("POST", "/api/v1/orders/9/items").is_some());
        assert!(spec.find("POST", "/api/v2/orders/9/items").is_none());
    }
}
