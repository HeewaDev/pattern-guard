//! Attacks: credential stuffing, scrapers, floods, scanners and brute forcing, and the
//! unseen variants used only for evaluation.

use crate::sim::clients::{
    CHROME_MAC, CHROME_WIN, CURL, GO_HTTP, HEADLESS, NODE, PYTHON, SAFARI_IOS, ZGRAB,
};
use crate::sim::paths::{SCAN_PATHS, SCAN2_PATHS};
use crate::sim::{Sim, Who};

// ------------------------------------------------------------------ attacks

pub(in crate::sim) fn cred_stuffing(s: &mut Sim, from: f64, to: f64) {
    for i in 0..300 {
        let ip = s.rng.public_ip();
        let actor = format!("ip:{ip}");
        let p = [PYTHON, HEADLESS, NODE][i % 3];
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: true,
            scenario: "attack: credential stuffing (300 IPs)",
        };
        let mut t = from + s.rng.range(0.0, 60.0);
        while t < to {
            let st = if s.rng.chance(0.01) { 302 } else { 401 };
            s.push(&w, t, "POST", "/login", st);
            t += s.rng.range(45.0, 90.0);
        }
    }
}

pub(in crate::sim) fn slow_scraper(s: &mut Sim, from: f64, to: f64) {
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = Who {
        actor: &actor,
        ip: &ip,
        p: HEADLESS,
        label: true,
        scenario: "attack: slow sequential scraper (1 IP)",
    };
    let (mut t, mut id) = (from, s.rng.int(1000, 2000));
    while t < to {
        let st = if s.rng.chance(0.05) { 404 } else { 200 };
        s.push(&w, t, "GET", format!("/product/{id}"), st);
        id += 1;
        t += s.rng.range(6.5, 9.0);
    }
}

pub(in crate::sim) fn rotating_scraper(s: &mut Sim, from: f64, to: f64) {
    let ips: Vec<String> = (0..10).map(|_| s.rng.public_ip()).collect();
    let (mut t, mut id) = (from, s.rng.int(1000, 2000));
    while t < to {
        let ip = ips[s.rng.int(0, 9) as usize].clone();
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p: GO_HTTP,
            label: true,
            scenario: "attack: scraper rotating 10 IPs",
        };
        s.push(&w, t, "GET", format!("/api/product/{id}"), 200);
        id += 1;
        t += s.rng.range(0.7, 1.3);
    }
}

pub(in crate::sim) fn single_flood(s: &mut Sim, from: f64, to: f64) {
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = Who {
        actor: &actor,
        ip: &ip,
        p: CURL,
        label: true,
        scenario: "attack: single-IP flood (50 rps)",
    };
    let mut t = from;
    while t < to {
        let q = s.rng.next_u64() % 100_000;
        s.push(&w, t, "GET", format!("/search?q={q}"), 200);
        t += 0.02;
    }
}

/// Flood on an endpoint with no history yet (no route baseline to compare against).
pub(in crate::sim) fn fresh_endpoint_flood(s: &mut Sim, from: f64, to: f64) {
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let p = if s.rng.chance(0.5) { PYTHON } else { GO_HTTP };
    let w = Who {
        actor: &actor,
        ip: &ip,
        p,
        label: true,
        scenario: "attack: flood on a fresh endpoint",
    };
    let rate = s.rng.range(10.0, 40.0);
    let mut t = from;
    while t < to {
        let id = s.rng.next_u64() % 1_000_000;
        s.push(&w, t, "GET", format!("/api/reports/export?id={id}"), 200);
        t += 1.0 / rate;
    }
}

pub(in crate::sim) fn distributed_flood(s: &mut Sim, from: f64, to: f64) {
    for i in 0..500 {
        let ip = s.rng.public_ip();
        let actor = format!("ip:{ip}");
        let p = [GO_HTTP, PYTHON, NODE][i % 3];
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: true,
            scenario: "attack: L7 flood (500 IPs)",
        };
        let mut t = from + s.rng.range(0.0, 4.0);
        while t < to {
            let q = s.rng.next_u64() % 100_000;
            s.push(&w, t, "GET", format!("/search?q={q}"), 200);
            t += s.rng.range(3.0, 5.0);
        }
    }
}

pub(in crate::sim) fn vuln_scan(s: &mut Sim, from: f64) {
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = Who {
        actor: &actor,
        ip: &ip,
        p: ZGRAB,
        label: true,
        scenario: "attack: vulnerability scanner (45 paths)",
    };
    let mut t = from;
    for path in SCAN_PATHS {
        let st = if s.rng.chance(0.15) { 403 } else { 404 };
        s.push(&w, t, "GET", path, st);
        t += s.rng.range(0.5, 2.0);
    }
}

/// Stuffing through residential proxies with real-browser fingerprints, posting directly.
pub(in crate::sim) fn browser_stuffing(s: &mut Sim, from: f64, to: f64) {
    for _ in 0..250 {
        let ip = s.rng.public_ip();
        let actor = format!("ip:{ip}");
        let p = s.rng.browser();
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: true,
            scenario: "attack: stuffing via browser fps (250 IPs)",
        };
        let mut t = from + s.rng.range(0.0, 90.0);
        while t < to {
            let st = if s.rng.chance(0.02) { 302 } else { 401 };
            s.push(&w, t, "POST", "/login", st);
            t += s.rng.range(60.0, 120.0);
        }
    }
}

/// Directory brute-forcing with a generic wordlist (no well-known probe paths).
pub(in crate::sim) fn dirbuster(s: &mut Sim, from: f64) {
    const WORDS: [&str; 20] = [
        "admin", "backup", "old", "new", "test", "dev", "staging", "private", "secret", "tmp",
        "files", "uploads", "download", "data", "db", "logs", "conf", "portal", "internal", "beta",
    ];
    const SUFFIX: [&str; 6] = ["", "1", "2", "_old", "-dev", "/"];
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = Who {
        actor: &actor,
        ip: &ip,
        p: CURL,
        label: true,
        scenario: "attack: directory brute-force (120 paths)",
    };
    let mut t = from;
    for word in WORDS {
        for suf in SUFFIX {
            s.push(&w, t, "GET", format!("/{word}{suf}"), 404);
            t += s.rng.range(0.2, 1.0);
        }
    }
}

// ------------------------------------------------------------------ unseen variants

pub(in crate::sim) fn stealth_stuffing(s: &mut Sim, from: f64, to: f64) {
    for _ in 0..400 {
        let ip = if s.rng.chance(0.3) {
            s.rng.carrier_ip()
        } else {
            s.rng.public_ip()
        };
        let actor = format!("ip:{ip}");
        let w = Who {
            actor: &actor,
            ip: &ip,
            p: CHROME_WIN,
            label: true,
            scenario: "attack: stealth stuffing, Chrome fp [unseen]",
        };
        let mut t = from + s.rng.range(0.0, 240.0);
        while t < to {
            s.push(&w, t, "GET", "/login", 200);
            t += s.rng.range(3.0, 8.0);
            let st = if s.rng.chance(0.03) { 302 } else { 401 };
            s.push(&w, t, "POST", "/login", st);
            t += s.rng.range(120.0, 240.0);
        }
    }
}

pub(in crate::sim) fn browser_flood(s: &mut Sim, from: f64, to: f64) {
    for i in 0..800 {
        let ip = s.rng.public_ip();
        let actor = format!("ip:{ip}");
        let p = [CHROME_WIN, CHROME_MAC, SAFARI_IOS][i % 3];
        let w = Who {
            actor: &actor,
            ip: &ip,
            p,
            label: true,
            scenario: "attack: L7 flood on /, browser fp [unseen]",
        };
        let mut t = from + s.rng.range(0.0, 3.0);
        while t < to {
            s.push(&w, t, "GET", "/", 200);
            t += s.rng.range(1.5, 2.5);
        }
    }
}

pub(in crate::sim) fn random_scraper(s: &mut Sim, from: f64, to: f64) {
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = Who {
        actor: &actor,
        ip: &ip,
        p: CHROME_WIN,
        label: true,
        scenario: "attack: random-order scraper, Chrome fp [unseen]",
    };
    let mut t = from;
    while t < to {
        let id = s.rng.int(1, 50_000);
        let st = if id > 5000 || s.rng.chance(0.03) {
            404
        } else {
            200
        };
        s.push(&w, t, "GET", format!("/product/{id}"), st);
        t += s.rng.range(2.5, 4.0);
    }
}

pub(in crate::sim) fn scanner2(s: &mut Sim, from: f64) {
    let ip = s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = Who {
        actor: &actor,
        ip: &ip,
        p: PYTHON,
        label: true,
        scenario: "attack: different scanner, 30 paths [unseen]",
    };
    let mut t = from;
    for path in SCAN2_PATHS {
        s.push(&w, t, "GET", path, 404);
        t += s.rng.range(0.3, 3.0);
    }
}
