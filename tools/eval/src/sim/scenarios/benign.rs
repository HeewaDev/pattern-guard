//! Legitimate traffic: shoppers, an office behind NAT, casual visitors, a dashboard, a
//! partner API, the mobile app, an uptime monitor, a viral link and a login rush.

use crate::sim::clients::{CHROME_MAC, CHROME_WIN, EDGE_WIN, GO_HTTP, OKHTTP, SAFARI_IOS, UPTIME};
use crate::sim::{Sim, Who};

// ------------------------------------------------------------------ legitimate

pub(in crate::sim) fn shoppers(
    s: &mut Sim,
    scenario: &'static str,
    from: f64,
    to: f64,
    mean_gap: f64,
) {
    let mut t = from + s.rng.exp(mean_gap);
    while t < to {
        let p = s.rng.browser();
        let ip = if s.rng.chance(0.25) {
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
        let pages = s.rng.int(3, 20);
        s.shopping_session(&w, t, pages);
        t += s.rng.exp(mean_gap);
    }
}

pub(in crate::sim) fn office_nat(s: &mut Sim) {
    let ip = "203.0.113.5";
    let actor = "ip:203.0.113.5";
    for u in 0..25 {
        let p = if u % 3 == 0 { EDGE_WIN } else { CHROME_WIN };
        let w = Who {
            actor,
            ip,
            p,
            label: false,
            scenario: "legit: office NAT (25 users, 1 IP)",
        };
        let mut t = s.rng.range(0.0, 300.0);
        while t < s.dur {
            let pages = s.rng.int(2, 8);
            s.shopping_session(&w, t, pages);
            t += pages as f64 * 40.0 + s.rng.range(120.0, 900.0);
        }
    }
}

pub(in crate::sim) fn casual(s: &mut Sim) {
    for _ in 0..(300.0 * s.dur / 3600.0) as usize {
        let p = s.rng.browser();
        let ip = s.rng.public_ip();
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: false,
            scenario: "legit: casual visitors",
        };
        let mut t = s.rng.range(0.0, s.dur);
        let pages = ["/", "/pricing", "/docs", "/blog/how-we-ship", "/signup"];
        let n = s.rng.int(2, 4) as usize;
        for (i, page) in pages.iter().take(n).enumerate() {
            s.push(&w, t, "GET", *page, 200);
            if i == 0 {
                s.push(&w, t + 0.05, "GET", "/static/app.js", 200);
                s.push(&w, t + 0.08, "GET", "/static/style.css", 200);
            }
            t += s.rng.range(0.5, 8.0);
        }
    }
}

pub(in crate::sim) fn dashboard(s: &mut Sim) {
    let w = Who {
        actor: "user:ops-dashboard",
        ip: "198.51.100.20",
        p: CHROME_MAC,
        label: false,
        scenario: "legit: ops dashboard (2s polling)",
    };
    let mut t = 0.0;
    let mut i = 0u64;
    while t < s.dur {
        s.push(&w, t, "GET", "/api/metrics", 200);
        if i % 5 == 0 {
            s.push(&w, t + 0.03, "GET", "/api/alerts", 200);
        }
        t += 2.0;
        i += 1;
    }
}

pub(in crate::sim) fn partner_api(s: &mut Sim) {
    let w = Who {
        actor: "ip:198.51.100.200",
        ip: "198.51.100.200",
        p: GO_HTTP,
        label: false,
        scenario: "legit: partner API sync (non-browser)",
    };
    let mut start = 30.0;
    while start < s.dur {
        for page in 1..=100 {
            s.push(
                &w,
                start + page as f64 * 0.5,
                "GET",
                format!("/api/items?page={page}"),
                200,
            );
        }
        start += 600.0;
    }
}

pub(in crate::sim) fn mobile_app(s: &mut Sim) {
    for _ in 0..(40.0 * s.dur / 3600.0).max(1.0) as usize {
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
            scenario: "legit: mobile app (okhttp)",
        };
        let start = s.rng.range(0.0, s.dur);
        let end = start + s.rng.range(300.0, 1800.0);
        let mut t = start;
        let mut next_feed = start;
        while t < end {
            s.push(&w, t, "GET", "/api/notifications", 200);
            if t >= next_feed {
                s.push(&w, t + 0.2, "GET", "/api/feed", 200);
                if s.rng.chance(0.3) {
                    let tl = t + s.rng.range(2.0, 10.0);
                    s.push(&w, tl, "POST", "/api/like", 200);
                }
                next_feed = t + s.rng.range(20.0, 120.0);
            }
            t += s.rng.range(28.0, 32.0);
        }
    }
}

pub(in crate::sim) fn uptime(s: &mut Sim) {
    for i in 0..3 {
        let ip = format!("198.51.100.{}", 50 + i);
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p: UPTIME,
            label: false,
            scenario: "legit: uptime monitors",
        };
        let mut t = i as f64 * 7.0;
        while t < s.dur {
            s.push(&w, t, "GET", "/health", 200);
            t += 60.0;
        }
    }
}

/// A link goes viral: lots of brand-new (mostly mobile) visitors land on one product.
pub(in crate::sim) fn viral_link(s: &mut Sim, from: f64, to: f64) {
    let id = s.rng.int(1, 5000);
    let mut t = from;
    while t < to {
        let p = if s.rng.chance(0.6) {
            SAFARI_IOS
        } else {
            s.rng.browser()
        };
        let ip = if s.rng.chance(0.4) {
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
            scenario: "legit: viral link spike",
        };
        let mut tt = t;
        s.push(&w, tt, "GET", format!("/product/{id}"), 200);
        for k in 0..6 {
            tt += s.rng.range(0.01, 0.15);
            s.push(&w, tt, "GET", format!("/img/{id}_{k}.jpg"), 200);
        }
        tt += s.rng.range(0.1, 0.4);
        s.push(&w, tt, "GET", format!("/api/product/{id}"), 200);
        if s.rng.chance(0.35) {
            tt += s.rng.range(5.0, 40.0);
            let pages = s.rng.int(1, 4);
            s.shopping_session(&w, tt, pages);
        }
        t += s.rng.exp(0.4);
    }
}

/// Start of the work day: many users log in within minutes; some mistype passwords.
pub(in crate::sim) fn login_rush(s: &mut Sim, from: f64, to: f64) {
    let mut t = from;
    while t < to {
        let p = s.rng.browser();
        let ip = s.rng.public_ip();
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: false,
            scenario: "legit: morning login rush",
        };
        let mut tt = t;
        s.push(&w, tt, "GET", "/login", 200);
        tt += s.rng.range(3.0, 12.0);
        let mut tries = 0;
        while tries < 3 && s.rng.chance(0.2) {
            s.push(&w, tt, "POST", "/login", 401);
            tt += s.rng.range(4.0, 15.0);
            tries += 1;
        }
        s.push(&w, tt, "POST", "/login", 302);
        tt += s.rng.range(0.1, 0.4);
        s.push(&w, tt, "GET", "/account", 200);
        tt += s.rng.range(5.0, 30.0);
        let pages = s.rng.int(1, 5);
        s.shopping_session(&w, tt, pages);
        t += s.rng.exp(1.0);
    }
}
