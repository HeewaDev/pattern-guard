//! Synthetic but realistic labelled web traffic for one site.
//!
//! Legitimate background traffic runs for the whole period; attacks start at staggered
//! times. `unseen: true` adds attack variants (and a legitimate flash-sale surge) that
//! are never used for training, to measure how the model generalises.
//!
//! [`quiet_api`] simulates another kind of site: a quiet API with a mobile app, webhooks and
//! sparse traffic.
#![allow(dead_code)]

mod clients;
mod paths;
pub mod quiet_api;
mod rng;
mod scenarios;

pub use rng::Rng;

use scenarios::{
    api_clients, app_logins, browser_flood, browser_stuffing, casual, cred_stuffing, dashboard,
    dirbuster, direct_logins, distributed_flood, fresh_endpoint_flood, login_rush, mobile_app,
    office_nat, partner_api, random_scraper, rotating_scraper, scanner2, shoppers, single_flood,
    slow_scraper, stealth_stuffing, uptime, viral_link, vuln_scan,
};

pub struct Rec {
    pub t: f64,
    pub actor: String,
    pub ip: String,
    pub method: &'static str,
    pub path: String,
    pub status: u16,
    pub ua: &'static str,
    pub fp: &'static str,
    pub label: bool,
    pub scenario: &'static str,
}

#[derive(Clone, Copy)]
pub struct Profile {
    pub fp: &'static str,
    pub ua: &'static str,
}

pub struct Sim {
    pub rng: Rng,
    pub dur: f64,
    pub out: Vec<Rec>,
}

struct Who<'a> {
    actor: &'a str,
    ip: &'a str,
    p: Profile,
    label: bool,
    scenario: &'static str,
}

impl Sim {
    fn push(
        &mut self,
        w: &Who,
        t: f64,
        method: &'static str,
        path: impl Into<String>,
        status: u16,
    ) {
        if t >= 0.0 && t < self.dur {
            self.out.push(Rec {
                t,
                actor: w.actor.to_string(),
                ip: w.ip.to_string(),
                method,
                path: path.into(),
                status,
                ua: w.p.ua,
                fp: w.p.fp,
                label: w.label,
                scenario: w.scenario,
            });
        }
    }

    /// Browser page view: html + XHR + images. Returns time after the last request.
    fn page_view(&mut self, w: &Who, mut t: f64, n_images: u64) -> f64 {
        let id = self.rng.int(1, 5000);
        let html_status = if self.rng.chance(0.03) { 404 } else { 200 };
        let reqs: [(&'static str, String); 5] = [
            ("GET", format!("/product/{id}")),
            ("GET", format!("/api/product/{id}")),
            ("GET", format!("/api/reviews/{id}")),
            ("GET", format!("/api/recommendations?for={id}")),
            ("GET", "/api/cart".to_string()),
        ];
        for (i, (m, p)) in reqs.into_iter().enumerate() {
            self.push(w, t, m, p, if i == 0 { html_status } else { 200 });
            t += self.rng.range(0.02, 0.3);
        }
        for k in 0..n_images {
            let s = if self.rng.chance(0.02) { 404 } else { 200 };
            self.push(w, t, "GET", format!("/img/{id}_{k}.jpg"), s);
            t += self.rng.range(0.01, 0.15);
        }
        if self.rng.chance(0.1) {
            t += self.rng.range(2.0, 10.0);
            self.push(w, t, "POST", "/api/cart", 200);
        }
        t
    }

    fn shopping_session(&mut self, w: &Who, mut t: f64, pages: u64) {
        let mut logged_in = false;
        for i in 0..pages {
            let imgs = if i == 0 { 8 } else { self.rng.int(0, 3) };
            t = self.page_view(w, t, imgs);
            if self.rng.chance(0.15) {
                t += self.rng.range(3.0, 10.0);
                let q = self.rng.word();
                self.push(w, t, "GET", format!("/search?q={q}"), 200);
            }
            if !logged_in && self.rng.chance(0.06) {
                logged_in = true;
                t += self.rng.range(1.0, 4.0);
                self.push(w, t, "GET", "/login", 200);
                t += self.rng.range(4.0, 15.0);
                if self.rng.chance(0.15) {
                    self.push(w, t, "POST", "/login", 401);
                    t += self.rng.range(5.0, 12.0);
                }
                self.push(w, t, "POST", "/login", 302);
                t += self.rng.range(0.1, 0.5);
                self.push(w, t, "GET", "/account", 200);
            }
            t += self.rng.range(10.0, 60.0);
        }
    }
}

/// Generates `hours` consecutive hours of traffic, sorted by time (seconds from 0).
pub fn generate(seed: u64, hours: u32, unseen: bool) -> Vec<Rec> {
    let mut all = Vec::new();
    for h in 0..hours {
        let mut s = Sim {
            rng: Rng::new(seed.wrapping_add(h as u64 * 7919)),
            dur: 3600.0,
            out: Vec::new(),
        };
        let d = s.dur;
        shoppers(&mut s, "legit: shoppers", 0.0, d, 20.0);
        office_nat(&mut s);
        casual(&mut s);
        dashboard(&mut s);
        partner_api(&mut s);
        mobile_app(&mut s);
        uptime(&mut s);

        // Attack and spike windows shift each hour so the model doesn't learn clock times.
        let j = s.rng.range(-0.05, 0.05);
        let k = s.rng.range(0.0, 0.8);
        viral_link(&mut s, k * d, (k + 0.1) * d);
        let k2 = s.rng.range(0.0, 0.85);
        login_rush(&mut s, k2 * d, (k2 + 0.08) * d);
        cred_stuffing(&mut s, (0.17 + j) * d, (0.37 + j) * d);
        slow_scraper(&mut s, (0.25 + j) * d, d);
        rotating_scraper(&mut s, (0.33 + j) * d, (0.53 + j) * d);
        single_flood(&mut s, (0.50 + j) * d, (0.517 + j) * d);
        distributed_flood(&mut s, (0.58 + j) * d, (0.75 + j) * d);
        vuln_scan(&mut s, (0.67 + j) * d);
        browser_stuffing(&mut s, (0.78 + j) * d, (0.95 + j) * d);
        dirbuster(&mut s, (0.12 + j) * d);
        let k3 = s.rng.range(0.05, 0.9);
        fresh_endpoint_flood(&mut s, k3 * d, (k3 + 0.015) * d);

        if unseen {
            shoppers(
                &mut s,
                "legit: flash-sale traffic spike [unseen]",
                0.45 * d,
                0.55 * d,
                2.0,
            );
            stealth_stuffing(&mut s, 0.40 * d, 0.65 * d);
            browser_flood(&mut s, 0.80 * d, 0.87 * d);
            random_scraper(&mut s, 0.08 * d, 0.92 * d);
            scanner2(&mut s, 0.85 * d);
        }
        // Cold writes, evaluation only (the built-in model is trained without them, so
        // `gen_traffic` still reproduces it), after everything else (see `direct_logins`).
        if unseen {
            direct_logins(
                &mut s,
                "legit: password-manager login, POST first [unseen]",
                "/login",
                90.0,
            );
            app_logins(&mut s);
            api_clients(&mut s);
            direct_logins(
                &mut s,
                "legit: SSO callback, POST first [unseen]",
                "/sso/callback",
                40.0,
            );
        }
        for r in &mut s.out {
            r.t += h as f64 * 3600.0;
        }
        all.append(&mut s.out);
    }
    all.sort_by(|a, b| a.t.total_cmp(&b.t));
    all
}

pub const EPOCH: f64 = 1_700_000_000.0;

pub fn to_event(r: &Rec) -> pattern_guard::Event {
    use std::time::{Duration, SystemTime};
    pattern_guard::Event::new(
        r.actor.clone(),
        r.method,
        r.path.clone(),
        SystemTime::UNIX_EPOCH + Duration::from_secs_f64(EPOCH + r.t),
    )
    .with_ip(r.ip.parse().unwrap())
    .with_user_agent(r.ua)
    .with_fingerprint(r.fp)
}

pub fn to_json(r: &Rec) -> String {
    serde_json::json!({
        "ts": EPOCH + r.t,
        "actor": r.actor,
        "ip": r.ip,
        "method": r.method,
        "path": r.path,
        "status": r.status,
        "ua": r.ua,
        "fp": r.fp,
        "label": r.label as u8,
        "scenario": r.scenario,
    })
    .to_string()
}
