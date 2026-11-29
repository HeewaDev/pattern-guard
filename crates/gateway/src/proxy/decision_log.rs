//! Decision log lines (EVE/ECS-like JSON) and rate-limited console output.
//!
//! Client-controlled values are truncated before they are logged (a request head may
//! be ~400 KB), so a line stays a few KiB whatever the request looks like. A truncated
//! value ends in `…`; the field names never change. With `log.mask` (the default), card
//! numbers, IBANs, e-mail addresses, secrets, national ids and phone numbers in them are
//! masked first (`hardening::classify`), so a cut never leaves half a card number; the end
//! of a WAF sample the WAF itself cut is masked as well.

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering::Relaxed;

use pattern_guard::Assessment;
use pattern_guard::waf::Finding;

use super::{Action, Layer};
use crate::hardening::classify;
use crate::identity::User;
use crate::intel::IntelEntry;
use crate::observability::eventlog::rfc3339_now;
use crate::policy::bola::BolaHit;
use crate::state::State;
use crate::util::header_str;

/// Longest logged `http.hostname` (a DNS name is at most 253 bytes, plus a port).
const MAX_HOST: usize = 256;
/// Longest logged `http.url`: the default `protocol.max_url_bytes`, so a URL the
/// defaults accept is logged whole.
const MAX_URL: usize = 8192;
const MAX_USER_AGENT: usize = 1024;
/// Longest logged reason, WAF location or sample, reputation source or reason.
const MAX_REASON: usize = 512;
const MAX_LOCATION: usize = 256;
const MAX_SAMPLE: usize = 256;
/// Longest path and reason list on the console line.
const MAX_CONSOLE: usize = 256;
/// Most WAF findings written per line. Every value scoring at least `log_score` is a
/// finding, so a 31 KB cookie of tiny XSS crumbs used to give a 247 KB line.
const MAX_LOGGED_FINDINGS: usize = 16;

/// The `MAX_LOGGED_FINDINGS` highest-scoring findings, in their original order.
fn strongest(findings: &[Finding]) -> Vec<&Finding> {
    if findings.len() <= MAX_LOGGED_FINDINGS {
        return findings.iter().collect();
    }
    let mut idx: Vec<usize> = (0..findings.len()).collect();
    idx.sort_by(|&a, &b| {
        findings[b]
            .score
            .total_cmp(&findings[a].score)
            .then(a.cmp(&b))
    });
    idx.truncate(MAX_LOGGED_FINDINGS);
    idx.sort_unstable();
    idx.into_iter().map(|i| &findings[i]).collect()
}

/// `s` cut to at most `max` bytes (on a character boundary), marked with `…`.
fn clip(s: &str, max: usize) -> Cow<'_, str> {
    if s.len() <= max {
        return Cow::Borrowed(s);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!("{}…", &s[..end]))
}

/// At most one console line per second (with a count of suppressed lines), so an attack
/// can't turn stderr into a bottleneck. Full detail goes to the async decision log.
fn console_slot(state: &State) -> bool {
    let now = crate::util::now_secs();
    let last = state.runtime.console_second.load(Relaxed);
    if last != now
        && state
            .runtime
            .console_second
            .compare_exchange(last, now, Relaxed, Relaxed)
            .is_ok()
    {
        let suppressed = state.runtime.console_suppressed.swap(0, Relaxed);
        if suppressed > 0 {
            eprintln!(
                "pattern-guard-gateway: … {suppressed} more mitigations in the last second(s), see decision log / metrics"
            );
        }
        true
    } else {
        state.runtime.console_suppressed.fetch_add(1, Relaxed);
        false
    }
}

pub(super) struct LogCtx<'a> {
    pub(super) id: &'a str,
    pub(super) ip: IpAddr,
    pub(super) peer: SocketAddr,
    pub(super) assessment: &'a Assessment,
    pub(super) findings: &'a [Finding],
    pub(super) intel: Option<&'a IntelEntry>,
    pub(super) reasons: &'a [String],
    pub(super) action: Action,
    pub(super) layer: Layer,
    pub(super) enforced: bool,
    pub(super) country: Option<&'a str>,
    /// How an enforced block was answered (`[block_response]`); `None` otherwise.
    pub(super) response_mode: Option<&'static str>,
    /// Mask sensitive values (`log.mask`).
    pub(super) mask: bool,
    /// The verified user (`[identity]`), logged as its hash.
    pub(super) user: Option<User>,
    /// The request's `[bola]` signals.
    pub(super) bola: Option<&'a BolaHit>,
    /// Time spent deciding, upstream excluded (µs).
    pub(super) decide_us: u64,
}

/// `s` masked by `f` when `mask` is set, then cut to `max` bytes.
fn shown(mask: bool, s: &str, f: fn(&str) -> Cow<'_, str>, max: usize) -> String {
    let m = if mask { f(s) } else { Cow::Borrowed(s) };
    clip(&m, max).into_owned()
}

/// The decision-log JSON line. Field names are a public contract (SIEM rules, Wazuh
/// decoders and dashboards key on them). `pattern_guard.waf_omitted` is only present
/// when findings beyond `MAX_LOGGED_FINDINGS` were left out,
/// `pattern_guard.response_mode` only for an enforced block (`standard`, `uniform`,
/// `tarpit`, `fake_success`, `shadow`; `http.status` stays the decided status),
/// `pattern_guard.user` only for a verified token, and `pattern_guard.bola` only with a
/// `[bola]` signal (which also makes the line an `alert`).
fn line(parts: &hyper::http::request::Parts, c: &LogCtx, status: u16) -> String {
    let kept = strongest(c.findings);
    let omitted = c.findings.len() - kept.len();
    let waf: Vec<_> = kept
        .into_iter()
        .map(|f| {
            let sample = if c.mask {
                classify::mask_evidence(super::param_name(&f.location).unwrap_or(""), &f.sample)
            } else {
                Cow::Borrowed(f.sample.as_str())
            };
            serde_json::json!({
                "class": f.class.as_str(), "score": f.score,
                "location": shown(c.mask, &f.location, classify::mask_text, MAX_LOCATION),
                "indicators": f.indicators, "sample": clip(&sample, MAX_SAMPLE),
            })
        })
        .collect();
    let reasons: Vec<_> = c
        .reasons
        .iter()
        .map(|r| shown(c.mask, r, classify::mask_text, MAX_REASON))
        .collect();
    let mut line = serde_json::json!({
        "timestamp": rfc3339_now(),
        "event_type": if c.action > Action::Allow || !c.findings.is_empty() || c.bola.is_some() { "alert" } else { "http" },
        "src_ip": c.ip.to_string(),
        "srcip": c.ip.to_string(),
        "peer_ip": c.peer.ip().to_string(),
        "http": {
            "hostname": header_str(&parts.headers, "host").map(|h| clip(h, MAX_HOST)),
            "url": parts.uri.path_and_query().map(|p| shown(c.mask, p.as_str(), classify::mask_url, MAX_URL)),
            "http_method": parts.method.as_str(),
            "http_user_agent": header_str(&parts.headers, "user-agent").map(|u| shown(c.mask, u, classify::mask_text, MAX_USER_AGENT)),
            "status": status,
        },
        "pattern_guard": {
            "request_id": c.id,
            "action": c.action.as_str(),
            "layer": c.layer.as_str(),
            "enforced": c.enforced,
            "mode": if c.enforced { "prevent" } else { "detect" },
            "risk": (c.assessment.risk * 1000.0).round() / 1000.0,
            "bot_score": c.assessment.bot_score,
            "reasons": reasons,
            "waf": waf,
            "country": c.country,
            "reputation": c.intel.map(|e| serde_json::json!({
                "source": clip(&e.source, MAX_REASON),
                "reason": clip(&e.reason, MAX_REASON),
            })),
        }
    });
    if omitted > 0 {
        line["pattern_guard"]["waf_omitted"] = omitted.into();
    }
    if let Some(m) = c.response_mode {
        line["pattern_guard"]["response_mode"] = m.into();
    }
    if let Some(u) = c.user {
        line["pattern_guard"]["user"] = u.id().into();
    }
    if let Some(b) = c.bola {
        line["pattern_guard"]["bola"] = b.log_json();
    }
    // `[tls]`: the connection's JA4 TLS fingerprint
    if let Some(f) = parts.extensions.get::<crate::tls::Fingerprint>() {
        line["tls"] = serde_json::json!({ "ja4": &*f.0 });
    }
    line.to_string()
}

/// One request into the admin UI's analytics (every request: [`log_decision`] calls it,
/// and the proxy calls it for the clean requests it doesn't log).
pub(super) fn record_analytics(
    state: &State,
    parts: &hyper::http::request::Parts,
    c: &LogCtx,
    status: u16,
) {
    use crate::observability::analytics::Sample;
    let template = crate::observability::discovery::template(parts.uri.path());
    let action = match (c.action, &c.assessment.decision) {
        (Action::Block, _) => 4,
        (Action::Challenge, _) => 3,
        (Action::Delay, _) => 2,
        (_, pattern_guard::Decision::Warn) => 1,
        _ => 0,
    };
    state.runtime.analytics.record(&Sample {
        now: crate::util::now_secs(),
        action,
        enforced: c.enforced,
        layer: (c.action > Action::Allow).then(|| c.layer.as_str()),
        status,
        bot_score: c.assessment.bot_score,
        decide_us: c.decide_us,
        ip: c.ip,
        country: c.country,
        path_template: &template,
        user_agent: header_str(&parts.headers, "user-agent"),
        waf_class: c
            .findings
            .iter()
            .max_by(|a, b| a.score.total_cmp(&b.score))
            .map(|f| f.class.as_str()),
    });
}

pub(super) fn log_decision(
    state: &State,
    parts: &hyper::http::request::Parts,
    c: &LogCtx,
    status: u16,
) {
    if c.action > Action::Allow && console_slot(state) {
        eprintln!(
            "pattern-guard-gateway: {} {} {} {} [{}] {}",
            if c.enforced {
                c.action.as_str()
            } else {
                "would-mitigate"
            },
            c.ip,
            parts.method,
            shown(c.mask, parts.uri.path(), classify::mask_url, MAX_CONSOLE),
            c.layer.as_str(),
            shown(
                c.mask,
                &c.reasons.join(" | "),
                classify::mask_text,
                MAX_CONSOLE
            )
        );
    }
    record_analytics(state, parts, c, status);
    let notable = c.action > Action::Allow;
    if state.runtime.log.is_some() || notable {
        let l = line(parts, c, status);
        if notable {
            state.runtime.recent.push(&l);
        }
        if let Some(log) = &state.runtime.log {
            log.log(l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pattern_guard::waf::AttackClass;
    use pattern_guard::{Event, Guard};

    #[test]
    fn clip_marks_and_respects_char_boundaries() {
        assert_eq!(clip("short", 10), "short");
        assert_eq!(clip("abcdef", 3), "abc…");
        // 'é' is 2 bytes: never cut inside it
        assert_eq!(clip("aé", 2), "a…");
    }

    #[test]
    fn huge_client_values_give_a_small_line() {
        let host = "h".repeat(300_000);
        let ua = "u".repeat(300_000);
        let path = format!("/{}?q={}", "p".repeat(30_000), "q".repeat(30_000));
        let parts = hyper::Request::get(path.as_str())
            .header("host", host.as_str())
            .header("user-agent", ua.as_str())
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let guard = Guard::from_toml_str("").unwrap();
        let assessment = guard.assess(&Event::new(
            "ip:203.0.113.1",
            "GET",
            "/",
            std::time::SystemTime::now(),
        ));
        let findings = vec![Finding {
            class: AttackClass::CrossSiteScripting,
            score: 9.0,
            location: format!("query:{}", "n".repeat(50_000)),
            indicators: vec!["script_tag"],
            sample: "s".repeat(50_000),
        }];
        let reasons = vec![format!(
            "waf:xss at query:{} (score 9.0)",
            "n".repeat(50_000)
        )];
        let ctx = LogCtx {
            id: "1-1",
            ip: "203.0.113.1".parse().unwrap(),
            peer: "127.0.0.1:1".parse().unwrap(),
            assessment: &assessment,
            findings: &findings,
            intel: None,
            reasons: &reasons,
            action: Action::Block,
            layer: Layer::Waf,
            enforced: true,
            country: None,
            response_mode: Some("uniform"),
            mask: true,
            user: None,
            bola: None,
            decide_us: 0,
        };
        let l = line(&parts, &ctx, 403);
        assert!(l.len() < 12 * 1024, "line of {} bytes", l.len());
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        let host = v["http"]["hostname"].as_str().unwrap();
        assert!(host.starts_with("hhh") && host.ends_with('…') && host.len() <= MAX_HOST + 3);
        let url = v["http"]["url"].as_str().unwrap();
        assert!(url.starts_with("/ppp") && url.len() <= MAX_URL + 3);
        assert!(v["http"]["http_user_agent"].as_str().unwrap().len() <= MAX_USER_AGENT + 3);
        assert!(v["pattern_guard"]["reasons"][0].as_str().unwrap().len() <= MAX_REASON + 3);
        let f = &v["pattern_guard"]["waf"][0];
        assert!(f["location"].as_str().unwrap().starts_with("query:nnn"));
        assert!(f["location"].as_str().unwrap().len() <= MAX_LOCATION + 3);
        assert!(f["sample"].as_str().unwrap().len() <= MAX_SAMPLE + 3);
        assert_eq!(f["class"], "xss");
        assert_eq!(v["pattern_guard"]["layer"], "waf");
        assert!(v["pattern_guard"].get("waf_omitted").is_none());
        assert_eq!(v["pattern_guard"]["response_mode"], "uniform");
        assert_eq!(v["http"]["status"], 403);
    }

    #[test]
    fn sensitive_values_are_masked() {
        let parts =
            hyper::Request::get("/pay?card=4111111111111111&email=jane%40example.com&q=O%27Brien")
                .header("user-agent", "agent jane@example.com")
                .body(())
                .unwrap()
                .into_parts()
                .0;
        let guard = Guard::from_toml_str("").unwrap();
        let assessment = guard.assess(&Event::new(
            "ip:203.0.113.1",
            "GET",
            "/",
            std::time::SystemTime::now(),
        ));
        let findings = vec![Finding {
            class: AttackClass::SqlInjection,
            score: 9.0,
            location: "query:card".into(),
            indicators: vec!["sql_tautology"],
            sample: "4111111111111111' OR '1'='1".into(),
        }];
        let reasons = vec!["waf:sqli at query:card (score 9.0)".to_string()];
        let mut ctx = LogCtx {
            id: "1-1",
            ip: "203.0.113.1".parse().unwrap(),
            peer: "127.0.0.1:1".parse().unwrap(),
            assessment: &assessment,
            findings: &findings,
            intel: None,
            reasons: &reasons,
            action: Action::Block,
            layer: Layer::Waf,
            enforced: true,
            country: None,
            mask: true,
            response_mode: None,
            user: None,
            bola: None,
            decide_us: 0,
        };
        let v: serde_json::Value = serde_json::from_str(&line(&parts, &ctx, 403)).unwrap();
        assert_eq!(
            v["http"]["url"],
            "/pay?card=4111********1111&email=j***@example.com&q=O%27Brien"
        );
        assert_eq!(v["http"]["http_user_agent"], "agent j***@example.com");
        let f = &v["pattern_guard"]["waf"][0];
        assert_eq!(
            f["sample"], "4111********1111' OR '1'='1",
            "the attack stays readable"
        );
        assert_eq!(f["location"], "query:card");
        assert_eq!(
            v["pattern_guard"]["reasons"][0],
            "waf:sqli at query:card (score 9.0)"
        );
        assert!(!v.to_string().contains("4111111111111111"));
        // off: as before
        ctx.mask = false;
        let v: serde_json::Value = serde_json::from_str(&line(&parts, &ctx, 403)).unwrap();
        assert!(
            v["http"]["url"]
                .as_str()
                .unwrap()
                .contains("card=4111111111111111")
        );
        assert_eq!(
            v["pattern_guard"]["waf"][0]["sample"],
            "4111111111111111' OR '1'='1"
        );
    }

    fn finding(score: f64, location: String) -> Finding {
        Finding {
            class: AttackClass::CrossSiteScripting,
            score,
            location,
            indicators: vec!["event_handler"],
            sample: "<svg/onload=alert(1)>".into(),
        }
    }

    #[test]
    fn strongest_findings_are_kept_in_order() {
        // fewer than the cap: all, untouched
        let few: Vec<_> = (0..3).map(|i| finding(5.0, format!("query:{i}"))).collect();
        assert_eq!(strongest(&few).len(), 3);
        // 1 000 findings, three strong ones spread out
        let mut many: Vec<_> = (0..1000)
            .map(|i| finding(4.0 + (i % 5) as f64 * 0.1, format!("cookie:c{i}")))
            .collect();
        for (i, at) in [(0, 10.0), (500, 9.5), (999, 9.0)] {
            many[i].score = at;
        }
        let kept = strongest(&many);
        assert_eq!(kept.len(), MAX_LOGGED_FINDINGS);
        assert_eq!(kept[0].location, "cookie:c0");
        assert!(kept.iter().any(|f| f.location == "cookie:c500"));
        assert_eq!(kept.last().unwrap().location, "cookie:c999");
        // the rest are the next best (4.4), in their original order
        assert!(kept.iter().all(|f| f.score >= 4.4));
        let pos: Vec<usize> = kept
            .iter()
            .map(|f| f.location[8..].parse().unwrap())
            .collect();
        assert!(pos.windows(2).all(|w| w[0] < w[1]));
    }
}
