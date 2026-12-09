//! The gateway in process, the HTTP client, and what the admin port reports.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use pattern_guard_gateway::config::GatewayConfig;
use tokio::net::TcpListener;

use crate::attack::{Observation, Probe};

pub(crate) struct Gateway {
    pub(crate) addr: SocketAddr,
    pub(crate) admin: SocketAddr,
}

pub(crate) async fn start_gateway(config: &str, upstream: SocketAddr) -> Result<Gateway, String> {
    let toml = config.replace("{{UPSTREAM}}", &format!("http://{upstream}"));
    let cfg = GatewayConfig::from_toml_str(&toml).map_err(|e| format!("gateway config: {e}"))?;
    let state = pattern_guard_gateway::build_state(cfg)?;
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let al = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let addr = l.local_addr().map_err(|e| e.to_string())?;
    let admin = al.local_addr().map_err(|e| e.to_string())?;
    pattern_guard_gateway::start_background(&state, Some(al))?;
    tokio::spawn(pattern_guard_gateway::serve(state, l));
    Ok(Gateway { addr, admin })
}

pub(crate) type HttpClient = Client<HttpConnector, Full<Bytes>>;

pub(crate) async fn send(
    client: &HttpClient,
    addr: SocketAddr,
    p: &Probe,
    xff: bool,
) -> Observation {
    let started = Instant::now();
    let mut b = Request::builder()
        .method(p.method.as_str())
        .uri(format!("http://{addr}{}", p.target));
    for (k, v) in &p.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    if xff {
        if let Some(ip) = p.client_ip {
            b = b.header("x-forwarded-for", ip.to_string());
        }
    }
    let Ok(req) = b.body(Full::new(Bytes::from(p.body.clone()))) else {
        return Observation::default();
    };
    let resp = match tokio::time::timeout(Duration::from_secs(30), client.request(req)).await {
        Ok(Ok(r)) => r,
        _ => return Observation::default(),
    };
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let body = match tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect()).await
    {
        Ok(Ok(b)) => String::from_utf8_lossy(&b.to_bytes()).into_owned(),
        _ => String::new(),
    };
    Observation {
        status,
        headers,
        body,
        elapsed: started.elapsed(),
        confirmed: None,
    }
}

pub(crate) async fn get_text(client: &HttpClient, url: String) -> Option<String> {
    let req = Request::get(url).body(Full::new(Bytes::new())).ok()?;
    let resp = client.request(req).await.ok()?;
    let b = resp.into_body().collect().await.ok()?.to_bytes();
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// `(ip, reason)` of every ban on the admin port.
pub(super) async fn bans(client: &HttpClient, admin: SocketAddr) -> Vec<(String, String)> {
    let Some(text) = get_text(client, format!("http://{admin}/bans")).await else {
        return Vec::new();
    };
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    v["bans"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|b| {
                    (
                        b["ip"].as_str().unwrap_or("").to_string(),
                        b["reason"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `pattern_guard_bola_flagged_requests_total` from `/metrics`.
pub(crate) async fn bola_flagged(client: &HttpClient, admin: SocketAddr) -> u64 {
    let text = get_text(client, format!("http://{admin}/metrics"))
        .await
        .unwrap_or_default();
    (text.lines())
        .find_map(|l| l.strip_prefix("pattern_guard_bola_flagged_requests_total "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// Blocks by layer and the challenge count from `/metrics`.
pub(super) async fn metrics(
    client: &HttpClient,
    admin: SocketAddr,
) -> (BTreeMap<String, u64>, u64) {
    let text = get_text(client, format!("http://{admin}/metrics"))
        .await
        .unwrap_or_default();
    let mut layers = BTreeMap::new();
    let mut challenges = 0;
    for line in text.lines() {
        let Some((key, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(n) = value.parse::<f64>() else {
            continue;
        };
        if let Some(rest) = key.strip_prefix("pattern_guard_blocked_total{layer=\"") {
            layers.insert(rest.trim_end_matches("\"}").to_string(), n as u64);
        } else if key == "pattern_guard_requests_total{action=\"challenge\"}" {
            challenges = n as u64;
        }
    }
    (layers, challenges)
}
