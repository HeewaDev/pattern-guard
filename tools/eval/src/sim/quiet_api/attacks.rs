//! The attacks: a secrets scanner, a credential-stuffing burst on the app's login route and
//! a slow scraper of the product route.

use super::data::{DART, SCANNER_UA, SECRET_DIRS, SECRET_FILES};
use super::{Client, Quiet, who};
use crate::sim::clients::PYTHON;

// ------------------------------------------------------------------ attacks

pub(super) fn secrets_scanner(q: &mut Quiet) {
    let c = Client::SecretsScanner;
    let ip = q.s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = who(&actor, &ip, SCANNER_UA, c);
    let mut t = q.s.dur * q.s.rng.range(0.05, 0.5);
    for dir in SECRET_DIRS {
        for file in SECRET_FILES {
            q.push(&w, c, t, "GET", format!("{dir}/{file}"), 404);
            t += q.s.rng.exp(90.0);
        }
    }
}

pub(super) fn stuffing(q: &mut Quiet) {
    let c = Client::Stuffing;
    let from = q.s.dur * q.s.rng.range(0.4, 0.8);
    let to = from + 1500.0;
    for _ in 0..80 {
        let ip = if q.s.rng.chance(0.3) {
            q.s.rng.carrier_ip()
        } else {
            q.s.rng.public_ip()
        };
        let actor = format!("ip:{ip}");
        let w = who(&actor, &ip, DART, c);
        let mut t = from + q.s.rng.range(0.0, 1500.0);
        for _ in 0..q.s.rng.int(2, 6) {
            if t >= to {
                break;
            }
            let st = if q.s.rng.chance(0.03) { 200 } else { 401 };
            q.push(&w, c, t, "POST", "/v2/auth/login", st);
            t += q.s.rng.range(30.0, 120.0);
        }
    }
}

pub(super) fn slow_scraper(q: &mut Quiet) {
    let c = Client::SlowScraper;
    let ip = q.s.rng.public_ip();
    let actor = format!("ip:{ip}");
    let w = who(&actor, &ip, PYTHON.ua, c);
    let mut t = q.s.dur * q.s.rng.range(0.2, 0.6);
    let to = t + 3.0 * 3600.0;
    let mut id = q.s.rng.int(1000, 3000);
    while t < to {
        let st = if q.s.rng.chance(0.08) { 404 } else { 200 };
        q.push(&w, c, t, "GET", format!("/v2/products/{id}"), st);
        id += 1;
        t += q.s.rng.range(15.0, 30.0);
    }
}
