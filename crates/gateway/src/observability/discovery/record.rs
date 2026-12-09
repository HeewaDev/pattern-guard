//! Recording requests in the inventory: what counts as evidence, the alerts it raises,
//! and their decision-log lines.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::http::request::Parts;
use serde_json::json;

use super::params::{auth_flags, request_params};
use crate::observability::eventlog::rfc3339_now;
use crate::observability::inventory::{Alert, AlertKind, Learning, Observation};
use crate::state::{Compiled, State};
use crate::util::{header_str, now_secs};

const MAX_HOST: usize = 256;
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
pub(super) fn split_key(key: &str) -> (&str, &str) {
    key.split_once(':').unwrap_or(("", key))
}

/// The decision-log line of an alert (`event_type: "api"`). It names the route and the
/// parameter, never a value: no URL, no query. With `[log] mask`, whatever of a value might
/// still be in a template or a parameter name (a card number, an e-mail address, a key of
/// a known format) is masked like the rest of the log.
pub(super) fn alert_line(a: &Alert, req: Option<(&Seen<'_>, u16)>, mask: bool) -> String {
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
