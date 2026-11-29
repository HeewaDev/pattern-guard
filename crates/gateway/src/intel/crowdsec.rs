//! CrowdSec bouncer: pulls decisions (community blocklist + local detections) from the
//! CrowdSec Local API stream and mirrors them into the intel store; with `push`, also
//! a watcher that pushes the gateway's own bans back as alerts.
//!
//! - Pull: `GET {url}/v1/decisions/stream?startup=true|false` with header `X-Api-Key`.
//! - Push: `POST {url}/v1/watchers/login` (machine id and password) for a token, then
//!   `POST {url}/v1/alerts` with `Authorization: Bearer`, one alert per ban with its ban
//!   decision (scenario `pattern-guard/ban`, origin `pattern-guard`). The bans come back
//!   through the stream, which is how several gateways share them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::Deserialize;

use crate::config::CrowdSecConfig;
use crate::intel::{IntelAction, IntelEntry, IntelStore, PushedBan};
use crate::ipnet::Cidr;
use crate::observability::metrics::Metrics;

#[derive(Deserialize)]
struct Stream {
    #[serde(default)]
    new: Option<Vec<Decision>>,
    #[serde(default)]
    deleted: Option<Vec<Decision>>,
}

#[derive(Deserialize)]
struct Decision {
    scope: String,
    value: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    scenario: String,
    #[serde(default)]
    duration: String,
}

/// Go duration string (`3h59m5.123s`, `10m`, `500ms`) → seconds.
pub fn parse_go_duration(s: &str) -> Option<f64> {
    let s = s.trim().trim_start_matches('-');
    if s.is_empty() {
        return None;
    }
    let mut total = 0.0;
    let mut num = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
            continue;
        }
        let mut unit = c.to_string();
        if (c == 'm' || c == 'u' || c == 'n' || c == 'µ') && chars.peek() == Some(&'s') {
            unit.push(chars.next().unwrap());
        }
        let v: f64 = num.parse().ok()?;
        num.clear();
        total += v * match unit.as_str() {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "µs" => 1e-6,
            "ns" => 1e-9,
            _ => return None,
        };
    }
    if !num.is_empty() {
        return None;
    }
    Some(total)
}

/// Applies one stream response. Returns (added, removed).
pub fn apply_stream(
    json: &[u8],
    store: &IntelStore,
    startup: bool,
) -> Result<(usize, usize), String> {
    let s: Stream = serde_json::from_slice(json).map_err(|e| format!("bad stream JSON: {e}"))?;
    if startup {
        store.clear_source("crowdsec");
    }
    let (mut added, mut removed) = (0, 0);
    for d in s.deleted.unwrap_or_default() {
        if let Some(c) = cidr_for(&d) {
            store.remove(c, "crowdsec");
            removed += 1;
        }
    }
    for d in s.new.unwrap_or_default() {
        let Some(c) = cidr_for(&d) else { continue };
        let action = match d.kind.to_ascii_lowercase().as_str() {
            "ban" => IntelAction::Ban,
            "captcha" | "challenge" => IntelAction::Challenge,
            _ => continue,
        };
        let expires = parse_go_duration(&d.duration)
            .filter(|s| *s > 0.0)
            .map(|s| Instant::now() + Duration::from_secs_f64(s.min(365.0 * 86400.0)));
        store.add(
            c,
            IntelEntry {
                action,
                source: format!(
                    "crowdsec:{}",
                    if d.origin.is_empty() {
                        "local"
                    } else {
                        &d.origin
                    }
                ),
                reason: d.scenario,
                expires,
            },
        );
        added += 1;
    }
    Ok((added, removed))
}

fn cidr_for(d: &Decision) -> Option<Cidr> {
    match d.scope.to_ascii_lowercase().as_str() {
        "ip" | "range" => Cidr::parse(&d.value),
        _ => None,
    }
}

pub fn api_key(cfg: &CrowdSecConfig) -> Result<String, String> {
    if let Some(var) = &cfg.api_key_env {
        return std::env::var(var)
            .map_err(|_| format!("crowdsec: environment variable {var} is not set"));
    }
    cfg.api_key
        .clone()
        .ok_or_else(|| "crowdsec: no API key".into())
}

/// The machine's password for `push` (`None` without `push`).
pub fn push_password(cfg: &CrowdSecConfig) -> Result<Option<String>, String> {
    if !cfg.push {
        return Ok(None);
    }
    if let Some(var) = &cfg.password_env {
        return std::env::var(var)
            .map(Some)
            .map_err(|_| format!("crowdsec: environment variable {var} is not set"));
    }
    cfg.password
        .clone()
        .map(Some)
        .ok_or_else(|| "crowdsec.push: no machine password".into())
}

const USER_AGENT: &str = concat!("pattern-guard-gateway/", env!("CARGO_PKG_VERSION"));
/// The scenario (and decision origin) of pushed bans.
pub const SCENARIO: &str = "pattern-guard/ban";
const ORIGIN: &str = "pattern-guard";
/// Bans in one push.
const PUSH_BATCH: usize = 500;

/// The alerts that push `bans` (one each, with a ban decision for what is left of the
/// ban at `now`); bans already over are left out.
fn alerts(bans: &[PushedBan], now: std::time::SystemTime) -> serde_json::Value {
    let alerts: Vec<serde_json::Value> = bans
        .iter()
        .filter_map(|b| {
            let elapsed = now.duration_since(b.at).unwrap_or_default().as_secs();
            let left = b.secs.checked_sub(elapsed).filter(|s| *s > 0)?;
            let ip = b.ip.to_string();
            let at = crate::observability::eventlog::rfc3339(b.at);
            Some(serde_json::json!({
                "scenario": SCENARIO,
                "scenario_hash": "",
                "scenario_version": "",
                "message": format!("pattern-guard banned {ip}: {}", b.reason),
                "events_count": 1,
                "events": [],
                "start_at": at,
                "stop_at": at,
                "capacity": 0,
                "leakspeed": "0",
                "simulated": false,
                "remediation": true,
                "source": { "scope": "Ip", "value": ip, "ip": ip },
                "decisions": [{
                    "origin": ORIGIN,
                    "type": "ban",
                    "scope": "Ip",
                    "value": ip,
                    "duration": format!("{left}s"),
                    "scenario": SCENARIO,
                }],
            }))
        })
        .collect();
    serde_json::Value::Array(alerts)
}

enum PushError {
    /// The token was refused (expired): log in again.
    Unauthorized,
    Other(String),
}

type PushClient = Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>;

async fn post_json(
    client: &PushClient,
    uri: &str,
    token: Option<&str>,
    body: &serde_json::Value,
) -> Result<Bytes, PushError> {
    let mut req = hyper::Request::post(uri)
        .header("content-type", "application/json")
        .header("user-agent", USER_AGENT);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    let req = req
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|e| PushError::Other(e.to_string()))?;
    let resp = match tokio::time::timeout(Duration::from_secs(15), client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(PushError::Other(e.to_string())),
        Err(_) => return Err(PushError::Other("timeout".into())),
    };
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| PushError::Other(e.to_string()))?
        .to_bytes();
    if status == hyper::StatusCode::UNAUTHORIZED || status == hyper::StatusCode::FORBIDDEN {
        return Err(PushError::Unauthorized);
    }
    if !status.is_success() {
        let why = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
        return Err(PushError::Other(format!("HTTP {status}: {why}")));
    }
    Ok(body)
}

async fn login(
    client: &PushClient,
    base: &str,
    cfg: &CrowdSecConfig,
    password: &str,
) -> Result<String, String> {
    #[derive(Deserialize)]
    struct Login {
        token: String,
    }
    let body = serde_json::json!({
        "machine_id": cfg.machine_id,
        "password": password,
        "scenarios": [SCENARIO],
    });
    match post_json(client, &format!("{base}/v1/watchers/login"), None, &body).await {
        Ok(b) => serde_json::from_slice::<Login>(&b)
            .map(|l| l.token)
            .map_err(|e| format!("login answer: {e}")),
        Err(PushError::Unauthorized) => {
            Err(format!("login refused for machine {:?}", cfg.machine_id))
        }
        Err(PushError::Other(e)) => Err(format!("login: {e}")),
    }
}

/// Pushes queued bans every `poll_secs`; a failed push puts them back.
async fn push(
    cfg: CrowdSecConfig,
    password: String,
    store: Arc<IntelStore>,
    metrics: Arc<Metrics>,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let client: PushClient = Client::builder(TokioExecutor::new()).build_http();
    let base = cfg.url.trim_end_matches('/').to_string();
    let mut token: Option<String> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(cfg.poll_secs.max(1))).await;
        let bans = store.take_push(PUSH_BATCH);
        if bans.is_empty() {
            continue;
        }
        let t = match &token {
            Some(t) => t.clone(),
            None => match login(&client, &base, &cfg, &password).await {
                Ok(t) => token.insert(t).clone(),
                Err(e) => {
                    eprintln!("pattern-guard-gateway: crowdsec push failed: {e}");
                    metrics.crowdsec_push_failures.fetch_add(1, Relaxed);
                    store.requeue_push(bans);
                    continue;
                }
            },
        };
        let body = alerts(&bans, std::time::SystemTime::now());
        if body.as_array().is_some_and(Vec::is_empty) {
            continue; // all over while waiting
        }
        match post_json(&client, &format!("{base}/v1/alerts"), Some(&t), &body).await {
            Ok(_) => {
                metrics
                    .crowdsec_pushed
                    .fetch_add(bans.len() as u64, Relaxed);
            }
            Err(e) => {
                if matches!(e, PushError::Unauthorized) {
                    token = None; // expired: log in again next time
                }
                if let PushError::Other(e) = &e {
                    eprintln!("pattern-guard-gateway: crowdsec push failed: {e}");
                }
                metrics.crowdsec_push_failures.fetch_add(1, Relaxed);
                store.requeue_push(bans);
            }
        }
    }
}

/// The bouncer (and, with a password, the push) until aborted.
pub async fn run(
    cfg: CrowdSecConfig,
    key: String,
    password: Option<String>,
    store: Arc<IntelStore>,
    metrics: Arc<Metrics>,
) {
    let pushing = async {
        match password {
            Some(p) => push(cfg.clone(), p, store.clone(), metrics.clone()).await,
            None => std::future::pending().await,
        }
    };
    tokio::join!(
        pull(cfg.clone(), key, store.clone(), metrics.clone()),
        pushing
    );
}

async fn pull(cfg: CrowdSecConfig, key: String, store: Arc<IntelStore>, metrics: Arc<Metrics>) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let base = cfg.url.trim_end_matches('/').to_string();
    let mut startup = true;
    loop {
        let uri = format!("{base}/v1/decisions/stream?startup={startup}");
        let req = hyper::Request::get(&uri)
            .header("x-api-key", &key)
            .header("user-agent", USER_AGENT)
            .body(Empty::new());
        let result = match req {
            Ok(req) => {
                match tokio::time::timeout(Duration::from_secs(15), client.request(req)).await {
                    Ok(Ok(resp)) if resp.status().is_success() => resp
                        .into_body()
                        .collect()
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|b| apply_stream(&b.to_bytes(), &store, startup)),
                    Ok(Ok(resp)) => Err(format!("HTTP {}", resp.status())),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("timeout".into()),
                }
            }
            Err(e) => Err(e.to_string()),
        };
        match result {
            Ok((a, r)) => {
                if startup || a + r > 0 {
                    eprintln!(
                        "pattern-guard-gateway: crowdsec +{a} -{r} decisions ({} active)",
                        store.len()
                    );
                }
                startup = false;
                metrics
                    .crowdsec_ok
                    .store(1, std::sync::atomic::Ordering::Relaxed);
            }
            Err(e) => {
                eprintln!("pattern-guard-gateway: crowdsec poll failed: {e}");
                metrics
                    .crowdsec_ok
                    .store(0, std::sync::atomic::Ordering::Relaxed);
            }
        }
        tokio::time::sleep(Duration::from_secs(cfg.poll_secs.max(1))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_durations() {
        assert_eq!(parse_go_duration("1h"), Some(3600.0));
        assert!((parse_go_duration("3h59m5.5s").unwrap() - 14345.5).abs() < 1e-9);
        assert_eq!(parse_go_duration("500ms"), Some(0.5));
        assert_eq!(parse_go_duration("bogus"), None);
        assert_eq!(parse_go_duration("10"), None);
    }

    #[test]
    fn alerts_carry_a_ban_decision() {
        let at = std::time::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let ban = |ip: &str, secs| PushedBan {
            ip: ip.parse().unwrap(),
            secs,
            reason: "trap /wp-login.php".into(),
            at,
        };
        let bans = [ban("2001:db8::7", 600), ban("192.0.2.1", 60)];
        // pushed 100 s late: 500 s left of the first, the second is over
        let all = alerts(&bans, at + Duration::from_secs(100));
        assert_eq!(all.as_array().unwrap().len(), 1);
        let a = &all[0];
        assert_eq!(a["scenario"], SCENARIO);
        assert_eq!(a["source"]["scope"], "Ip");
        assert_eq!(a["source"]["value"], "2001:db8::7");
        assert_eq!(a["start_at"], "2027-01-15T08:00:00.000Z");
        assert!(
            a["message"]
                .as_str()
                .unwrap()
                .contains("trap /wp-login.php")
        );
        let d = &a["decisions"][0];
        assert_eq!(d["type"], "ban");
        assert_eq!(d["duration"], "500s");
        assert_eq!(d["origin"], "pattern-guard");
    }

    #[test]
    fn push_queue_only_when_pushing() {
        let store = IntelStore::default();
        let ban = |n: u8| PushedBan {
            ip: std::net::IpAddr::from([192, 0, 2, n]),
            secs: 60,
            reason: String::new(),
            at: std::time::UNIX_EPOCH,
        };
        store.queue_push(ban(1)); // not pushing (detect mode, or no push)
        assert!(store.take_push(10).is_empty());
        store.set_push(true);
        for n in 1..=3 {
            store.queue_push(ban(n));
        }
        let first = store.take_push(2);
        assert_eq!(first, vec![ban(1), ban(2)]);
        store.requeue_push(first); // a failed push: back in front, in order
        assert_eq!(store.take_push(10), vec![ban(1), ban(2), ban(3)]);
        store.queue_push(ban(4));
        store.set_push(false); // turned off: the queue is dropped
        assert!(store.take_push(10).is_empty());
    }

    #[test]
    fn push_password_from_config_or_environment() {
        let mut c = CrowdSecConfig::default();
        assert_eq!(push_password(&c), Ok(None));
        c.push = true;
        assert!(push_password(&c).is_err());
        c.password = Some("pw".into());
        assert_eq!(push_password(&c), Ok(Some("pw".into())));
        c.password_env = Some("PG_PUSH_TEST_UNSET".into());
        assert!(
            push_password(&c)
                .unwrap_err()
                .contains("PG_PUSH_TEST_UNSET")
        );
    }

    #[test]
    fn stream_updates_store() {
        let store = IntelStore::default();
        let startup = br#"{"new":[
            {"scope":"Ip","value":"192.0.2.10","type":"ban","origin":"CAPI","scenario":"crowdsecurity/http-bf","duration":"4h"},
            {"scope":"Range","value":"198.51.100.0/24","type":"captcha","origin":"cscli","scenario":"manual","duration":"1h"},
            {"scope":"Country","value":"XX","type":"ban","origin":"cscli","scenario":"x","duration":"1h"}
        ],"deleted":null}"#;
        assert_eq!(apply_stream(startup, &store, true).unwrap(), (2, 0));
        let e = store.lookup("192.0.2.10".parse().unwrap()).unwrap();
        assert_eq!(e.action, IntelAction::Ban);
        assert_eq!(e.source, "crowdsec:CAPI");
        assert_eq!(
            store
                .lookup("198.51.100.9".parse().unwrap())
                .unwrap()
                .action,
            IntelAction::Challenge
        );
        let delta = br#"{"new":null,"deleted":[{"scope":"Ip","value":"192.0.2.10","type":"ban","duration":"0s"}]}"#;
        assert_eq!(apply_stream(delta, &store, false).unwrap(), (0, 1));
        assert!(store.lookup("192.0.2.10".parse().unwrap()).is_none());
    }
}
