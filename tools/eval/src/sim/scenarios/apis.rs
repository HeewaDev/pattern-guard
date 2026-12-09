//! Legitimate clients whose first request is a write: password managers and SSO
//! callbacks, native apps, and server-to-server API clients.

use crate::sim::clients::{JAVA_CLIENT, OKHTTP};
use crate::sim::{Sim, Who};

// ------------------------------------------------------------------ legitimate, cold writes
// Clients whose first request is a write: no page view before it. They are generated after
// everything else, so the traffic above stays identical for before/after comparisons.

/// Password managers and saved logins: the browser posts the login form straight away.
pub(in crate::sim) fn direct_logins(
    s: &mut Sim,
    scenario: &'static str,
    path: &'static str,
    per_hour: f64,
) {
    for _ in 0..(per_hour * s.dur / 3600.0) as usize {
        let p = s.rng.browser();
        let ip = if s.rng.chance(0.3) {
            s.rng.carrier_ip()
        } else {
            s.rng.public_ip()
        };
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: false,
            scenario,
        };
        let mut t = s.rng.range(0.0, s.dur);
        if s.rng.chance(0.1) {
            s.push(&w, t, "POST", path, 401);
            t += s.rng.range(3.0, 10.0);
        }
        s.push(&w, t, "POST", path, 302);
        t += s.rng.range(0.1, 0.4);
        s.push(&w, t, "GET", "/account", 200);
        t += s.rng.range(5.0, 30.0);
        let pages = s.rng.int(1, 4);
        s.shopping_session(&w, t, pages);
    }
}

/// Native apps: a cold login, then API calls.
pub(in crate::sim) fn app_logins(s: &mut Sim) {
    for _ in 0..(40.0 * s.dur / 3600.0) as usize {
        let ip = if s.rng.chance(0.5) {
            s.rng.carrier_ip()
        } else {
            s.rng.public_ip()
        };
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p: OKHTTP,
            label: false,
            scenario: "legit: app login, then API (okhttp) [unseen]",
        };
        let mut t = s.rng.range(0.0, s.dur);
        s.push(&w, t, "POST", "/api/login", 200);
        for _ in 0..s.rng.int(3, 12) {
            t += s.rng.range(1.0, 30.0);
            let path = if s.rng.chance(0.5) {
                "/api/feed"
            } else {
                "/api/notifications"
            };
            s.push(&w, t, "GET", path, 200);
        }
    }
}

/// Server-to-server clients: a token exchange, then a few writes.
pub(in crate::sim) fn api_clients(s: &mut Sim) {
    for i in 0..3 {
        let ip = format!("198.51.100.{}", 210 + i);
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p: JAVA_CLIENT,
            label: false,
            scenario: "legit: API client token exchange (Java) [unseen]",
        };
        let mut t = s.rng.range(0.0, 300.0);
        while t < s.dur {
            s.push(&w, t, "POST", "/oauth/token", 200);
            for _ in 0..s.rng.int(1, 6) {
                t += s.rng.range(0.2, 3.0);
                let id = s.rng.int(1, 100_000);
                s.push(&w, t, "POST", format!("/api/orders/{id}/status"), 200);
            }
            t += s.rng.range(240.0, 600.0);
        }
    }
}
