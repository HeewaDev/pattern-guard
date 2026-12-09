use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use http_body_util::BodyExt;
use hyper::{Request, StatusCode};

use super::fake_success::collection;
use super::shadow::{SHADOW_MAX_BYTES, sanitise, without_params};
use super::uniform::{MAX_ID, uniform_body};
use super::*;
use crate::observability::metrics::Metrics;
use crate::proxy::responses::full;

fn parts(method: &str, uri: &str, accept: &str) -> Parts {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("accept", accept)
        .body(())
        .unwrap()
        .into_parts()
        .0
}

async fn read(r: Response<Body>) -> (StatusCode, Vec<String>, Vec<u8>) {
    let status = r.status();
    let mut names: Vec<String> = r.headers().keys().map(|k| k.to_string()).collect();
    names.sort();
    let body = r.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, names, body)
}

#[tokio::test]
async fn uniform_answers_are_the_same_whatever_the_id() {
    for accept in ["text/html", "application/json"] {
        let h = parts("GET", "/", accept).headers;
        let short = read(uniform(&h, "1-1")).await;
        let long = read(uniform(&h, "ffffffffffffffff-ffffffffffffffff")).await;
        assert_eq!((short.0, &short.1), (long.0, &long.1));
        assert_eq!(short.0, StatusCode::FORBIDDEN);
        assert_eq!(short.2.len(), long.2.len(), "{accept}");
    }
    // still valid JSON
    let h = parts("GET", "/", "application/json").headers;
    let (_, _, body) = read(uniform(&h, "1-1")).await;
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"], "blocked");
    assert_eq!(v["request_id"], "1-1");
    assert!(MAX_ID >= format!("{:x}-{:x}", u64::MAX, u64::MAX).len());
}

#[test]
fn standard_layers_keep_the_standard_answer() {
    let cfg: BlockResponseConfig =
        toml::from_str("mode = \"uniform\"\nstandard_layers = [\"rate_limit\"]").unwrap();
    assert_eq!(mode_for(&cfg, Layer::RateLimit), BlockMode::Standard);
    assert_eq!(mode_for(&cfg, Layer::Waf), BlockMode::Uniform);
    assert_eq!(
        mode_for(&BlockResponseConfig::default(), Layer::Waf),
        BlockMode::Standard
    );
}

#[test]
fn collections_get_an_empty_list() {
    for (m, uri, yes) in [
        ("GET", "/api/orders", true),
        ("GET", "/api/orders/", true),
        ("GET", "/api/line-items?page=2", true),
        ("GET", "/api/orders/17", false),
        ("GET", "/api/me", false),
        ("GET", "/api/v2", false),
        ("GET", "/", false),
        ("POST", "/api/orders", false),
    ] {
        assert_eq!(collection(&parts(m, uri, "*/*")), yes, "{m} {uri}");
    }
}

#[tokio::test]
async fn a_tarpit_drips_the_uniform_body_and_gives_its_slot_back() {
    let metrics = Arc::new(Metrics::default());
    let h = parts("GET", "/", "text/html").headers;
    let slot = Slot::take(&metrics, Gauge::Tarpit, 1).unwrap();
    assert!(Slot::take(&metrics, Gauge::Tarpit, 1).is_none(), "capped");
    let other = Slot::take(&metrics, Gauge::Shadow, 1).expect("a gauge of its own");
    assert_eq!(metrics.shadow_active.load(Relaxed), 1);
    drop(other);
    assert_eq!(metrics.shadow_active.load(Relaxed), 0);
    let started = std::time::Instant::now();
    let r = tarpit(&h, "1-1", Duration::from_millis(100), slot);
    assert_eq!(
        hyper::body::Body::size_hint(r.body()).exact(),
        Some(uniform_body(&h, "1-1").1.len() as u64)
    );
    let (status, _, body) = read(r).await;
    assert!(started.elapsed() >= Duration::from_millis(90));
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, uniform_body(&h, "1-1").1.into_bytes());
    assert_eq!(metrics.tarpit_active.load(Relaxed), 0, "slot given back");
    // a client that goes away gives it back too
    let r = tarpit(
        &h,
        "1-1",
        Duration::from_secs(60),
        Slot::take(&metrics, Gauge::Tarpit, 1).unwrap(),
    );
    assert_eq!(metrics.tarpit_active.load(Relaxed), 1);
    drop(r);
    assert_eq!(metrics.tarpit_active.load(Relaxed), 0);
}

#[test]
fn sandbox_answers_are_kept_out_of_caches_and_cookie_jars() {
    let mut h = hyper::HeaderMap::new();
    for (k, v) in [
        ("cache-control", "public, max-age=600"),
        ("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
        ("etag", "\"v1\""),
        ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
        ("age", "30"),
        ("vary", "Accept-Encoding"),
        ("surrogate-control", "max-age=600"),
        ("cdn-cache-control", "max-age=600"),
        ("content-length", "999"),
        ("set-cookie", "session=sandbox; Path=/"),
        ("content-type", "text/html"),
    ] {
        h.append(
            hyper::header::HeaderName::from_static(k),
            hyper::header::HeaderValue::from_static(v),
        );
    }
    let mut kept = h.clone();
    sanitise(&mut h, false);
    let names: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
    assert_eq!(names, ["cache-control", "content-type"], "{h:?}");
    assert_eq!(h["cache-control"], "no-store");
    // with the credentials forwarded, the sandbox's cookies go back too
    sanitise(&mut kept, true);
    assert!(kept.contains_key("set-cookie") && !kept.contains_key("etag"));
    assert_eq!(kept["cache-control"], "no-store");
}

#[test]
fn query_identities_are_taken_out_of_the_target() {
    let uri = |s: &str| s.parse::<hyper::Uri>().unwrap();
    let names = ["api_key", "user"];
    let out = |s: &str| without_params(&uri(s), &names).map(|u| u.to_string());
    assert_eq!(
        out("/s?q=%3Cx%3E&api_key=secret&x=1").as_deref(),
        Some("/s?q=%3Cx%3E&x=1")
    );
    assert_eq!(out("/s?api%5Fkey=secret").as_deref(), Some("/s"));
    assert_eq!(out("/s?user=bob&user=eve").as_deref(), Some("/s"));
    assert_eq!(out("/s?q=1"), None, "nothing to take out");
    assert_eq!(out("/s"), None);
}

#[tokio::test]
async fn a_sandbox_answer_is_read_whole_or_not_at_all() {
    let small = full(Bytes::from(vec![b'x'; 1000]));
    let read = http_body_util::Limited::new(small, SHADOW_MAX_BYTES)
        .collect()
        .await;
    assert_eq!(read.unwrap().to_bytes().len(), 1000);
    let big = full(Bytes::from(vec![b'x'; SHADOW_MAX_BYTES + 1]));
    let read = http_body_util::Limited::new(big, SHADOW_MAX_BYTES)
        .collect()
        .await;
    assert!(read.is_err(), "too large: fake_success instead");
}
