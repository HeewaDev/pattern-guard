//! Threat intelligence: CrowdSec decisions and push, the Suricata feed, and verified
//! crawlers.

use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::harness::{log_lines, send, start_gateway, start_gateway_for, start_upstream};

/// Mock CrowdSec LAPI: bans 192.0.2.70; records that the API key arrived.
async fn start_crowdsec(saw_key: Arc<AtomicBool>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let saw = saw_key.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let saw = saw.clone();
                    async move {
                        if req
                            .headers()
                            .get("x-api-key")
                            .map(|v| v == "test-key")
                            .unwrap_or(false)
                        {
                            saw.store(true, Ordering::SeqCst);
                        }
                        let startup = req.uri().query().unwrap_or("").contains("startup=true");
                        let body = if startup {
                            r#"{"new":[{"scope":"Ip","value":"192.0.2.70","type":"ban","origin":"CAPI","scenario":"crowdsecurity/http-probing","duration":"4h"}],"deleted":null}"#
                        } else {
                            r#"{"new":null,"deleted":null}"#
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn crowdsec_decisions_are_enforced() {
    let saw_key = Arc::new(AtomicBool::new(false));
    let cs = start_crowdsec(saw_key.clone()).await;
    let gw = start_gateway(&format!(
        "[crowdsec]\nenabled = true\nurl = \"http://{cs}\"\napi_key = \"test-key\"\npoll_secs = 1"
    ))
    .await;
    for _ in 0..50 {
        if !gw.state.learned.intel.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(saw_key.load(Ordering::SeqCst), "bouncer sent X-Api-Key");
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "192.0.2.70")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"reputation\"} 1"),
        "{}",
        m.body
    );
    assert!(m.body.contains("pattern_guard_crowdsec_up 1"));
}

#[tokio::test]
async fn suricata_alerts_become_blocks() {
    let dir = std::env::temp_dir().join(format!("pg_gw_eve_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let eve = dir.join("eve.json");
    std::fs::write(&eve, "").unwrap();
    let gw = start_gateway(&format!(
        "[[feeds]]\nkind = \"suricata\"\npath = \"{}\"\nblock_secs = 60",
        eve.display()
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut f = std::fs::OpenOptions::new().append(true).open(&eve).unwrap();
    writeln!(
        f,
        r#"{{"event_type":"alert","src_ip":"192.0.2.80","dest_ip":"10.0.0.1","alert":{{"signature":"ET EXPLOIT test","severity":1}}}}"#
    )
    .unwrap();
    drop(f);
    for _ in 0..40 {
        if gw
            .state
            .learned
            .intel
            .lookup("192.0.2.80".parse().unwrap())
            .is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "192.0.2.80")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// A fake CrowdSec Local API: the decision stream (empty), machine logins (each gets a
/// new token) and alerts, of which the first is refused as unauthorised (an expired
/// token). Returns its address and what it was sent: (path, body) pairs.
async fn start_fake_lapi() -> (SocketAddr, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let seen = s2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string());
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let body = String::from_utf8_lossy(&body).into_owned();
                        let mut g = seen.lock().unwrap();
                        let logins = g.iter().filter(|(p, _)| p == "/v1/watchers/login").count();
                        let (status, answer) = match path.as_str() {
                            "/v1/decisions/stream" => {
                                (200, r#"{"new":[],"deleted":[]}"#.to_string())
                            }
                            "/v1/watchers/login" => (
                                200,
                                format!(r#"{{"code":200,"expire":"x","token":"t{}"}}"#, logins + 1),
                            ),
                            // the first token is refused: the gateway logs in again
                            "/v1/alerts" if auth.as_deref() == Some("Bearer t1") => {
                                (401, String::new())
                            }
                            "/v1/alerts" => (201, r#"["1"]"#.to_string()),
                            _ => (404, String::new()),
                        };
                        if path != "/v1/decisions/stream" {
                            g.push((path, body));
                        }
                        drop(g);
                        let mut r = Response::new(Full::new(Bytes::from(answer)));
                        *r.status_mut() = StatusCode::from_u16(status).unwrap();
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn crowdsec_push_shares_bans_but_not_in_detect_mode() {
    let up = start_upstream().await;
    let (lapi, seen) = start_fake_lapi().await;
    let cs = |mode: &str| {
        format!(
            "mode = \"{mode}\"\n[traps]\npaths = [\"/wp-login.php\"]\n[crowdsec]\nenabled = true\nurl = \"http://{lapi}\"\napi_key = \"k\"\npoll_secs = 1\npush = true\nmachine_id = \"pg-test\"\npassword = \"secret\"\n"
        )
    };
    let detect = start_gateway_for(up, &cs("detect")).await;
    let prevent = start_gateway_for(up, &cs("prevent")).await;
    let trap = |gw: SocketAddr, ip: &'static str| async move {
        send(gw, "GET", "/wp-login.php", &[("x-forwarded-for", ip)], "").await
    };
    trap(detect.addr, "198.51.100.70").await; // recorded, not enforced, not pushed
    assert_eq!(
        trap(prevent.addr, "198.51.100.71").await.status,
        StatusCode::FORBIDDEN
    );
    let pushed = |seen: &std::sync::Mutex<Vec<(String, String)>>| {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/v1/alerts")
            .map(|(_, b)| b.clone())
            .collect::<Vec<_>>()
    };
    let mut waited = 0;
    while pushed(&seen).len() < 2 && waited < 100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    // refused once (expired token), then pushed after a second login
    let alerts = pushed(&seen);
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    let parse = |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap()[0].clone();
    let (refused, a) = (parse(&alerts[0]), parse(&alerts[1]));
    assert_eq!(
        refused["source"], a["source"],
        "the refused ban is pushed again"
    );
    assert_eq!(refused["start_at"], a["start_at"], "with the time it began");
    let a = &a;
    assert_eq!(a["scenario"], "pattern-guard/ban");
    assert_eq!(a["source"]["value"], "198.51.100.71");
    let d = &a["decisions"][0];
    assert_eq!(
        (d["type"].as_str(), d["scope"].as_str()),
        (Some("ban"), Some("Ip"))
    );
    assert_eq!(d["value"], "198.51.100.71");
    assert!(d["duration"].as_str().unwrap().ends_with('s'));
    let logins: Vec<String> = (seen.lock().unwrap().iter())
        .filter(|(p, _)| p == "/v1/watchers/login")
        .map(|(_, b)| b.clone())
        .collect();
    assert_eq!(logins.len(), 2, "logged in again after the refusal");
    assert!(logins[0].contains("\"machine_id\":\"pg-test\"") && logins[0].contains("secret"));
    // the detect-mode gateway pushed nothing (it had as many rounds)
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        pushed(&seen).iter().all(|b| !b.contains("198.51.100.70")),
        "detect mode must not push"
    );
    let m = send(prevent.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_crowdsec_bans_pushed_total 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_crowdsec_push_failures_total 1"));
}

#[tokio::test]
async fn verified_crawlers_pass_the_behavioural_engine_and_fake_ones_are_challenged() {
    // the crawler operator's published ranges (plain text)
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lists = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                        "# testbot\n203.0.113.0/24\n",
                    ))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let up = start_upstream().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_crawlers_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.log");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway_for(
        up,
        &format!(
            "[verified_bots]\nenabled = true\nproviders = []\n[[verified_bots.custom]]\nname = \"testbot\"\nuser_agents = [\"TestBot\"]\nurls = [\"http://{lists}/ranges.txt\"]\n[log]\ndecisions = {log:?}\ninclude_allowed = true\n"
        ),
    )
    .await;
    // wait for the ranges
    for _ in 0..50 {
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        if m.contains("pattern_guard_crawler_lists_total{result=\"ok\"} 1") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let bot = "Mozilla/5.0 (compatible; TestBot/1.0; +https://example.com/bot)";
    let browser = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131";
    // a first request that writes to a path scanners probe: the behavioural engine
    // challenges a new client for it
    let probe = |ip: &'static str, ua: &'static str| async move {
        send(
            gw.addr,
            "POST",
            "/wp-admin/post.php",
            &[
                ("x-forwarded-for", ip),
                ("user-agent", ua),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            "content=hello",
        )
        .await
        .status
    };
    probe("203.0.113.10", bot).await; // the crawler, from its ranges
    probe("198.51.100.10", browser).await; // the same request from a browser (control)
    let fake = probe("198.51.100.11", bot).await; // the crawler's name from elsewhere
    assert_ne!(fake, StatusCode::OK, "a fake crawler is challenged");
    let lines = log_lines(&log, 3).await;
    let of = |ip: &str| {
        let pg = &lines.iter().find(|l| l["src_ip"] == ip).unwrap()["pattern_guard"];
        (
            pg["action"].as_str().unwrap().to_string(),
            pg["layer"].as_str().unwrap().to_string(),
            pg["reasons"].to_string(),
        )
    };
    let (_, layer, _) = of("198.51.100.10");
    assert_eq!(
        layer, "behaviour",
        "the control: the engine challenges this request"
    );
    let (action, layer, reasons) = of("203.0.113.10");
    assert_eq!(action, "allow", "{layer} {reasons}");
    assert!(reasons.contains("verified crawler testbot"), "{reasons}");
    let (action, layer, reasons) = of("198.51.100.11");
    assert_eq!(
        (action.as_str(), layer.as_str()),
        ("challenge", "crawler"),
        "{reasons}"
    );
    assert!(reasons.contains("crawler:testbot claimed from outside its published ranges"));
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_crawlers_total{result=\"verified\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_crawlers_total{result=\"fake\"} 1"));
    let _ = std::fs::remove_dir_all(&dir);
}
