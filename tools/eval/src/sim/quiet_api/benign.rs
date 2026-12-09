//! The legitimate clients: the health probe, the mobile app, the supplier webhooks and the
//! staff's browsers.

use super::data::{
    APP_SESSIONS_PER_DAY, APP_START, APP_USERS, DART, DAY, PORTAL_ASSETS, PROBE_EVERY, STAFF,
    STAFF_MEMBERS, SUPPLIERS,
};
use super::{Client, Quiet, arrivals, day_mean, who};
use crate::sim::clients::UPTIME;

// ------------------------------------------------------------------ legitimate

pub(super) fn probe(q: &mut Quiet) {
    let ip = q.s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = who(&actor, &ip, UPTIME.ua, Client::Probe);
    let mut t = q.s.rng.range(0.0, PROBE_EVERY);
    while t < q.s.dur {
        q.push(&w, Client::Probe, t, "GET", "/health", 200);
        t += PROBE_EVERY;
    }
}

pub(super) fn app(q: &mut Quiet) {
    let users: Vec<(String, [u64; 3])> = (0..APP_USERS)
        .map(|_| {
            let home = q.s.rng.public_ip();
            let orders = [0; 3].map(|_| q.s.rng.int(100_000, 999_999));
            (home, orders)
        })
        .collect();
    let mean = day_mean();
    let starts = arrivals(&mut q.s.rng, q.s.dur, |h| {
        APP_SESSIONS_PER_DAY / 24.0 * DAY[h] / mean
    });
    for t in starts {
        let (home, orders) = &users[q.s.rng.int(0, APP_USERS as u64 - 1) as usize];
        let ip = if q.s.rng.chance(0.45) {
            q.s.rng.carrier_ip()
        } else {
            home.clone()
        };
        app_session(q, &ip, orders, t);
    }
}

fn app_session(q: &mut Quiet, ip: &str, orders: &[u64; 3], mut t: f64) {
    let c = Client::App;
    let actor = format!("ip:{ip}");
    let w = who(&actor, ip, DART, c);
    if q.s.rng.chance(0.02) {
        // signed out (a new install, or after a logout): the session starts with a login
        if q.s.rng.chance(0.1) {
            q.push(&w, c, t, "POST", "/v2/auth/login", 401);
            t += q.s.rng.range(4.0, 15.0);
        }
        q.push(&w, c, t, "POST", "/v2/auth/login", 200);
        t += q.s.rng.range(0.2, 0.8);
    } else if q.s.rng.chance(0.6) {
        // the access token expired since the last session
        q.push(&w, c, t, "GET", "/v2/user/profile", 401);
        t += q.s.rng.range(0.1, 0.5);
        q.push(&w, c, t, "POST", "/v2/auth/refresh", 200);
        t += q.s.rng.range(0.1, 0.4);
    }
    let mut left = q.s.rng.int(2, 13);
    // app start: requests in parallel, a few milliseconds apart
    let burst = q.s.rng.int(2, 4).min(left);
    let first = q.s.rng.int(0, APP_START.len() as u64 - 1) as usize;
    for k in 0..burst as usize {
        q.push(
            &w,
            c,
            t,
            "GET",
            APP_START[(first + k) % APP_START.len()],
            200,
        );
        t += q.s.rng.range(0.002, 0.02);
    }
    left -= burst;
    // then the user taps around
    while left > 0 {
        t += q.s.rng.range(1.0, 25.0);
        let x = q.s.rng.f();
        let (method, path, status) = if x < 0.35 {
            let id = q.s.rng.int(1, 5000);
            let st = if q.s.rng.chance(0.01) { 404 } else { 200 };
            ("GET", format!("/v2/products/{id}"), st)
        } else if x < 0.5 {
            ("GET", "/v2/orders".to_string(), 200)
        } else if x < 0.65 {
            let id = orders[q.s.rng.int(0, 2) as usize];
            ("GET", format!("/v2/orders/{id}"), 200)
        } else if x < 0.8 {
            ("GET", "/v2/notifications".to_string(), 200)
        } else if x < 0.9 {
            ("GET", "/v2/wallet/balance".to_string(), 200)
        } else {
            ("POST", "/v2/orders".to_string(), 201)
        };
        q.push(&w, c, t, method, path, status);
        left -= 1;
        if left > 0 && q.s.rng.chance(0.2) {
            // a second request in parallel
            t += q.s.rng.range(0.003, 0.015);
            q.push(&w, c, t, "GET", "/v2/notifications/unread", 200);
            left -= 1;
        }
    }
}

pub(super) fn webhooks(q: &mut Quiet) {
    let c = Client::Webhook;
    let mean = day_mean();
    for sup in &SUPPLIERS {
        let path = format!(
            "{}/{:016x}{:016x}",
            sup.route,
            q.s.rng.next_u64(),
            q.s.rng.next_u64()
        );
        let mut pool = [q.s.rng.public_ip(), q.s.rng.public_ip()];
        let times = arrivals(&mut q.s.rng, q.s.dur, |h| {
            sup.per_day / 24.0 * (0.5 + 0.5 * DAY[h] / mean)
        });
        for t in times {
            if q.s.rng.chance(0.03) {
                // the supplier's outgoing address changes
                pool[q.s.rng.int(0, 1) as usize] = q.s.rng.public_ip();
            }
            let ip = pool[q.s.rng.int(0, 1) as usize].clone();
            let actor = format!("ip:{ip}");
            let w = who(&actor, &ip, sup.ua, c);
            q.push(&w, c, t, "POST", path.clone(), 200);
            if q.s.rng.chance(0.15) {
                // two events at once
                let t2 = t + q.s.rng.range(0.1, 0.9);
                q.push(&w, c, t2, "POST", path.clone(), 200);
            }
        }
    }
}

pub(super) fn staff(q: &mut Quiet) {
    let office = q.s.rng.public_ip();
    let people: Vec<(&'static str, String)> = (0..STAFF_MEMBERS)
        .map(|_| (q.s.rng.browser().ua, q.s.rng.public_ip()))
        .collect();
    let starts = arrivals(&mut q.s.rng, q.s.dur, |h| STAFF[h]);
    for t in starts {
        let (ua, home) = &people[q.s.rng.int(0, STAFF_MEMBERS as u64 - 1) as usize];
        let ip = if q.s.rng.chance(0.7) {
            office.clone()
        } else {
            home.clone()
        };
        portal_session(q, &ip, ua, t);
    }
}

fn portal_session(q: &mut Quiet, ip: &str, ua: &'static str, mut t: f64) {
    let c = Client::Browser;
    let actor = format!("ip:{ip}");
    let w = who(&actor, ip, ua, c);
    let assets = |q: &mut Quiet, mut t: f64| {
        for a in PORTAL_ASSETS {
            t += q.s.rng.range(0.02, 0.1);
            q.push(&w, c, t, "GET", a, 200);
        }
        t
    };
    if q.s.rng.chance(0.4) {
        // the session cookie expired: log in
        q.push(&w, c, t, "GET", "/portal/login", 200);
        t = assets(q, t);
        t += q.s.rng.range(4.0, 15.0);
        if q.s.rng.chance(0.05) {
            q.push(&w, c, t, "POST", "/portal/login", 401);
            t += q.s.rng.range(5.0, 12.0);
        }
        q.push(&w, c, t, "POST", "/portal/login", 302);
        t += q.s.rng.range(0.1, 0.3);
        q.push(&w, c, t, "GET", "/portal/dashboard", 200);
    } else {
        q.push(&w, c, t, "GET", "/portal/dashboard", 200);
        t = assets(q, t);
    }
    for path in ["/portal/api/stats", "/portal/api/notifications"] {
        t += q.s.rng.range(0.01, 0.15);
        q.push(&w, c, t, "GET", path, 200);
    }
    for _ in 0..q.s.rng.int(3, 15) {
        t += q.s.rng.range(5.0, 90.0);
        let id = q.s.rng.int(100_000, 999_999);
        let page = match q.s.rng.int(0, 4) {
            0 => "/portal/orders".to_string(),
            1 => format!("/portal/orders/{id}"),
            2 => format!("/portal/customers/{id}"),
            3 => "/portal/suppliers".to_string(),
            _ => "/portal/reports/daily".to_string(),
        };
        q.push(&w, c, t, "GET", page, 200);
        for _ in 0..q.s.rng.int(1, 3) {
            t += q.s.rng.range(0.01, 0.15);
            let api = match q.s.rng.int(0, 2) {
                0 => format!("/portal/api/orders?page={}", q.s.rng.int(1, 5)),
                1 => format!("/portal/api/customers/{id}"),
                _ => "/portal/api/notifications".to_string(),
            };
            q.push(&w, c, t, "GET", api, 200);
        }
        if q.s.rng.chance(0.15) {
            t += q.s.rng.range(3.0, 30.0);
            q.push(
                &w,
                c,
                t,
                "POST",
                format!("/portal/api/orders/{id}/status"),
                200,
            );
        }
    }
}
