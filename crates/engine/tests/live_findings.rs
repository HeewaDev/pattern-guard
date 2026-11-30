//! Open faults from `docs/LIVE-FINDINGS.md`, reproduced on the engine.
//!
//! Deployment A is a production API behind the gateway (commit 395b45b, detect mode, the
//! default engine config). No fingerprint header is configured, so the client key is the
//! user agent, and the challenge is disabled, so the gateway turns an engine `Challenge`
//! into a block (`Verdict::challenge_disabled`). A `Challenge` here is therefore a live
//! `block`. `Warn` is forwarded unchanged, so it counts as allowed.
//!
//! Each test builds the smallest history under which the engine makes the decisions in
//! the live decision log, then asserts what should happen: the requests are let through.
//! The tests are ignored until the faults are fixed. To see every decision, its risk and
//! reasons, and each feature's contribution in log-odds (weight × standardised value), run:
//! `cargo test -p pattern-guard --test live_findings -- --ignored --nocapture`

use pattern_guard::{Assessment, Decision, Event, FEATURE_NAMES, Guard, N_FEATURES};
use std::time::{Duration, SystemTime};

/// A supplier's server-side HTTP client.
const OKHTTP: &str = "okhttp/4.9.1";
/// Every install of the mobile app sends this.
const DART: &str = "Dart/3.13 (dart:io)";
/// The id is not all digits. A numeric one would add `actor_novel_objects`, which gives
/// 0.954 rather than the 0.937 seen live.
const WEBHOOK: &str = "/webhooks/supplier/9f86d081884c7d659a2feaa0c55ad015";

fn at(t: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_secs_f64(t)
}

/// The event the gateway builds: actor `ip:<addr>`, the address, the user agent and the
/// server's clock (passed explicitly here).
fn ev(ip: &str, method: &str, path: &str, ua: &str, t: f64) -> Event {
    Event::new(format!("ip:{ip}"), method, path, at(t))
        .with_ip(ip.parse().unwrap())
        .with_user_agent(ua)
}

/// Assessed and answered before the next request arrives.
fn send(g: &Guard, e: &Event, status: u16) -> Assessment {
    let a = g.assess(e);
    g.observe_response(e, status);
    a
}

/// What the gateway forwards without mitigation.
fn allowed(d: &Decision) -> bool {
    matches!(d, Decision::Allow | Decision::Warn)
}

fn reasons(a: &Assessment) -> String {
    let r: Vec<String> = a.reasons.iter().map(|r| r.to_string()).collect();
    r.join(", ")
}

/// Prints the decision and every feature's raw value and its contribution at full weight,
/// largest first. The decision weighs pooled ratios down by what they rest on
/// (`adaptive.evidence_half`), so its log-odds can be lower than the sum.
fn explain(g: &Guard, label: &str, a: &Assessment) {
    let (_, contrib) = g.model().predict(&a.features);
    println!(
        "{label}: {:?}, risk {:.3}, bot_score {}, reasons [{}]",
        a.decision,
        a.risk,
        a.bot_score,
        reasons(a)
    );
    let mut order: Vec<usize> = (0..N_FEATURES).collect();
    order.sort_by(|&x, &y| contrib[y].abs().total_cmp(&contrib[x].abs()));
    println!("    {:<38} {:>9} {:>13}", "feature", "raw", "full weight");
    for i in order.into_iter().filter(|&i| contrib[i] != 0.0) {
        println!(
            "    {:<38} {:>9.4} {:>+13.3}",
            FEATURE_NAMES[i], a.features[i], contrib[i]
        );
    }
    let z = (a.model_risk / (1.0 - a.model_risk)).ln();
    println!(
        "    sum at full weight {:+.3}, log-odds as decided {z:+.3} (bias included)\n",
        contrib.iter().sum::<f64>()
    );
}

fn check(g: &Guard, decisions: &[(&str, &Assessment)]) {
    for (label, a) in decisions {
        explain(g, label, a);
    }
    for (label, a) in decisions {
        assert!(
            allowed(&a.decision),
            "{label}: {:?}, risk {:.3}, reasons [{}]",
            a.decision,
            a.risk,
            reasons(a)
        );
    }
}

/// A-1: a supplier's webhook (server to server, answered 200) from an address never seen
/// before. Live: `block` 0.937, then from a second address `block` 0.864 and `delay` 0.793.
///
/// The only condition is the webhook itself. Its first request is a write, so it is a
/// `cold_write`, and it is the only recent request with this user agent, so
/// `client_new_actor_share` is 1. Webhooks hours apart don't change that, because the
/// client state decays with a 300 s time constant. The scanner seen that day isn't needed:
/// it shares no actor, network, user agent or route with the webhook.
///
/// Reproduced here: 0.937, 0.937 and 0.791. The second address's first webhook scored 0.864
/// live, and the live delay ranks `cold_write` above `client_new_actor_share`. No
/// webhook-only history tried matches both, so the user agent probably had other recent
/// traffic that the log, which leaves out allowed requests, doesn't show.
///
/// Fixed in two steps. `adaptive.evidence_half` takes the weight off a pool of one request
/// (0.937 to 0.825, still delayed). The rest is `cold_write`, and the fix for that is to
/// say what the route is: [`Event::server_to_server`], which the gateway sets from its
/// route table.
#[test]
fn a1_supplier_webhook_first_contact() {
    a1(true);
}

/// The same webhooks on a route nobody declared: the engine can't know that this caller
/// never reads first, and delays each one for the write.
#[test]
fn a1_on_an_undeclared_route_is_still_delayed() {
    a1(false);
}

fn a1(declared: bool) {
    let g = Guard::from_toml_str("").unwrap();
    let hook = |ip: &str, t: f64| {
        let e = ev(ip, "POST", WEBHOOK, OKHTTP, t);
        if declared { e.server_to_server() } else { e }
    };
    // the first supplier address
    let first = send(&g, &hook("203.0.113.10", 0.0), 200);
    // Five hours later, a second supplier address sends two webhooks 265 ms apart. The
    // first is answered before the second arrives. The route is now older than the warm-up,
    // so the second request also adds a small route surge.
    let t = 5.0 * 3600.0;
    let second = send(&g, &hook("198.51.100.20", t), 200);
    let third = send(&g, &hook("198.51.100.20", t + 0.265), 200);
    let decisions = [
        ("A-1 first address, webhook", &first),
        ("A-1 second address, first webhook", &second),
        ("A-1 second address, webhook 265 ms later", &third),
    ];
    if declared {
        check(&g, &decisions);
    } else {
        for (label, a) in decisions {
            explain(&g, label, a);
            assert!(
                matches!(a.decision, Decision::Delay(_)),
                "{label}: {:?}",
                a.decision
            );
            assert!(
                a.reasons.iter().any(|r| r.signal == "cold_write"),
                "{label}"
            );
        }
    }
}

/// A-2: a mobile-app user's two parallel requests, 12 ms apart, both answered 200. Live:
/// `block` 0.956 (`shared_evidence_only`, `client_new_actor_share`, `actor_fail_ratio`,
/// `client_fail_ratio`), then `delay` 0.77.
///
/// `actor_fail_ratio` among the reasons proves that this address had a failed response
/// shortly before. A new actor's smoothed failure ratio is 0.2 / 2 = 0.1, below the
/// model's mean, so it lowers the risk. The failed request was allowed, and allowed requests
/// weren't logged, so the log doesn't say which request it was. Here it is a 401 (an
/// expired access token). A 404 gives the same numbers. The minimal history is this:
/// - the address's only earlier request failed, about a second before, on another route
///   (one success before it, or the failure on the same route, changes the numbers);
/// - no other app traffic in the previous ~10 minutes (a quiet period), so the shared user
///   agent's pooled counts are this user's alone;
/// - the two requests are in flight together: the second is assessed before the first is
///   answered. Answered one after the other, the second scores 0.37 (allowed).
///
/// Fixed by `adaptive.evidence_half` (default 10): the user agent's pool holds two or three
/// requests, so its new-address share and failure ratio count for a fifth. The requests
/// now score 0.417 (`Warn`, forwarded) and 0.158.
#[test]
fn a2_mobile_app_new_user() {
    a2(&Guard::from_toml_str("").unwrap(), true);
}

/// The fault itself, kept so the mechanism stays visible: with every pooled ratio at full
/// weight (`evidence_half = 0`, the engine before the fix) the first request is challenged
/// at 0.958 and the second delayed at 0.773, as on the live deployment.
#[test]
fn a2_at_full_weight_is_the_live_fault() {
    let g = Guard::from_toml_str("[guard.adaptive]\nevidence_half = 0\n").unwrap();
    a2(&g, false);
}

fn a2(g: &Guard, fixed: bool) {
    let ip = "192.0.2.77";
    let failed = send(g, &ev(ip, "GET", "/v2/user/profile", DART, 0.0), 401);
    let popular = ev(ip, "GET", "/v2/countries/popular", DART, 1.0);
    let messages = ev(ip, "GET", "/v2/content/screen-messages", DART, 1.012);
    let a1 = g.assess(&popular);
    let a2 = g.assess(&messages);
    g.observe_response(&popular, 200);
    g.observe_response(&messages, 200);
    explain(
        g,
        "A-2 the earlier failed request (not in the log)",
        &failed,
    );
    let decisions = [
        ("A-2 GET /v2/countries/popular", &a1),
        ("A-2 GET /v2/content/screen-messages, 12 ms later", &a2),
    ];
    if fixed {
        check(g, &decisions);
    } else {
        for (label, a) in decisions {
            explain(g, label, a);
        }
        assert_eq!(a1.decision, Decision::Challenge, "risk {:.3}", a1.risk);
        assert!((a1.risk - 0.958).abs() < 0.002, "risk {:.3}", a1.risk);
        assert!(
            matches!(a2.decision, Decision::Delay(_)),
            "{:?}",
            a2.decision
        );
        assert!((a2.risk - 0.773).abs() < 0.002, "risk {:.3}", a2.risk);
    }
}
