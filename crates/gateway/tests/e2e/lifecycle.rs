//! The gateway's life: a config reload, the graceful shutdown, and learned state
//! across a restart.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pattern_guard_gateway::config::GatewayConfig;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::harness::{
    between, raw_status, run_gateway, send, start_gateway, start_upstream, wait_for,
};

#[tokio::test]
async fn config_reload_applies_to_the_next_request_and_spares_those_in_flight() {
    use tokio::io::AsyncWriteExt;
    let gw = start_gateway("").await;
    assert_eq!(
        send(gw.addr, "GET", "/reports/1", &[], "").await.status,
        StatusCode::OK
    );
    let m = gw.state.runtime.metrics.clone();
    // an upload in progress: its head and half of its body have arrived
    let mut s = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    s.write_all(b"POST /reports/upload HTTP/1.1\r\nhost: x\r\ncontent-length: 8\r\n\r\nhalf")
        .await
        .unwrap();
    wait_for("the first half of the body", || {
        m.buffered_body_bytes.load(Ordering::SeqCst) == 4
    })
    .await;
    // a request already decided and forwarded, waiting on the application
    let addr = gw.addr;
    let waiting =
        tokio::spawn(async move { send(addr, "GET", "/reports/2?sleep_ms=600", &[], "").await });
    wait_for("the forward", || m.requests.load(Ordering::SeqCst) == 2).await;

    // reload with a rule that would block both
    let rules = GatewayConfig::from_toml_str(
        "upstream = \"http://127.0.0.1:1\"\n[[rules]]\nname = \"no reports\"\npath = \"/reports\"\naction = \"block\"\n",
    )
    .unwrap()
    .rules;
    let mut cfg = gw.state.compiled().cfg.clone();
    cfg.rules = rules;
    let done = pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    assert!(done.kept.is_empty(), "{:?}", done.kept);

    // the next request sees it …
    let r = send(gw.addr, "GET", "/reports/3", &[], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // … the one waiting on the application finishes with the config it was judged on …
    assert_eq!(waiting.await.unwrap().status, StatusCode::OK);
    // … the upload is judged on the config current when its body is complete …
    s.write_all(b"rest").await.unwrap();
    assert_eq!(raw_status(&mut s).await, 403);
    // … and its connection stays open
    s.write_all(b"GET /reports/4 HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(raw_status(&mut s).await, 403);

    // an invalid config is refused and the running one stays
    let mut bad = gw.state.compiled().cfg.clone();
    bad.rate_limits = GatewayConfig::from_toml_str(
        "upstream = \"http://127.0.0.1:1\"\n[[rate_limits]]\nname = \"x\"\nkey = \"nope\"\nrequests = 1\nper_secs = 1\n",
    )
    .unwrap()
    .rate_limits;
    let e = pattern_guard_gateway::reload(&gw.state, bad).unwrap_err();
    assert!(e.contains("rate limit \"x\""), "{e}");
    assert_eq!(
        send(gw.addr, "GET", "/reports/5", &[], "").await.status,
        StatusCode::FORBIDDEN
    );
    let metrics = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(metrics.contains("pattern_guard_config_reloads_total{result=\"ok\"} 1"));
    assert!(metrics.contains("pattern_guard_config_reloads_total{result=\"error\"} 1"));
}

/// Upstream whose `/slow` answers only once `release` is notified (it reports each such
/// request on `arrived`); every other path answers at once.
async fn start_slow_upstream(
    arrived: tokio::sync::mpsc::UnboundedSender<()>,
    release: Arc<tokio::sync::Notify>,
) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (arrived, release) = (arrived.clone(), release.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (arrived, release) = (arrived.clone(), release.clone());
                    async move {
                        if req.uri().path() == "/slow" {
                            let _ = arrived.send(());
                            release.notified().await;
                            return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                "slow done",
                            ))));
                        }
                        Ok(Response::new(Full::new(Bytes::from("fast"))))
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

/// Polls until connecting to `addr` is refused (the listener is closed).
async fn wait_until_refused(addr: SocketAddr) {
    let refused = async {
        while tokio::net::TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), refused)
        .await
        .expect("the listener closes when the shutdown starts");
}

#[tokio::test]
async fn graceful_shutdown_lets_requests_in_progress_finish() {
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let up = start_slow_upstream(arrived_tx, release.clone()).await;
    let log = std::env::temp_dir().join(format!("pg-e2e-shutdown-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let (addr, stop, server) = run_gateway(&format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[limits]\nshutdown_grace_secs = 10\n[log]\ndecisions = {:?}\ninclude_allowed = true\n",
        log.display().to_string()
    ))
    .await;

    // an idle keep-alive connection must not hold the shutdown up
    let keep_alive = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let r = keep_alive
        .get(format!("http://{addr}/fast").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.into_body().collect().await.unwrap();

    let slow = tokio::spawn(send(addr, "GET", "/slow", &[], ""));
    arrived.recv().await.unwrap();
    let started = std::time::Instant::now();
    stop.send(()).unwrap();

    // new connections are refused as soon as the shutdown starts
    wait_until_refused(addr).await;
    // the request in progress still gets its answer
    release.notify_one();
    let r = slow.await.unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "slow done");
    // and the gateway is done right after it, long before the 10 s grace period ends
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("shutdown within the grace period")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    // with the decision log flushed
    let lines = std::fs::read_to_string(&log).unwrap();
    assert!(lines.lines().any(|l| l.contains("\"/slow\"")), "{lines}");
    drop(keep_alive);
    let _ = std::fs::remove_file(&log);
}

#[tokio::test]
async fn graceful_shutdown_closes_what_is_left_after_the_grace_period() {
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let up = start_slow_upstream(arrived_tx, Arc::new(tokio::sync::Notify::new())).await;
    let (addr, stop, server) = run_gateway(&format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[limits]\nshutdown_grace_secs = 1\n"
    ))
    .await;
    // a request whose upstream never answers
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let stuck = tokio::spawn(async move {
        client
            .get(format!("http://{addr}/slow").parse().unwrap())
            .await
    });
    arrived.recv().await.unwrap();
    let started = std::time::Instant::now();
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the gateway stops after the grace period")
        .unwrap()
        .unwrap();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_secs(3),
        "{took:?}"
    );
    assert!(
        stuck.await.unwrap().is_err(),
        "the connection was closed at the deadline"
    );
    wait_until_refused(addr).await;
}

/// Solves the proof-of-work challenge in `page` the way the page's script does and
/// returns the clearance cookie (`pg_clearance=…`).
async fn solve_challenge(addr: SocketAddr, page: &str, xff: (&str, &str)) -> String {
    let vars = &page[page.find("var N=").unwrap()..];
    let nonce = between(vars, "var N=\"", "\"");
    let e = between(vars, ",E=", ",");
    let d: u32 = between(vars, ",D=", ",").parse().unwrap();
    let s = between(vars, ",S=\"", "\"");
    let counter = (0u64..)
        .find(|c| {
            let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
            pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
        })
        .unwrap();
    let verify = format!("/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&j=1");
    let v = send(addr, "GET", &verify, &[xff], "").await;
    assert_eq!(v.status, StatusCode::NO_CONTENT);
    v.headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn learned_state_survives_a_restart() {
    let up = start_upstream().await;
    let dir = std::env::temp_dir().join(format!("pg-e2e-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let toml = format!(
        "upstream = \"http://{up}\"\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n[challenge]\ndifficulty = 8\n[access]\nchallenge = [\"192.0.2.60\"]\n[traps]\npaths = [\"/wp-login.php\"]\n[persistence]\npath = {:?}\ninterval_secs = 0\n",
        path.display().to_string()
    );
    let prober = ("x-forwarded-for", "203.0.113.51");
    let visitor = ("x-forwarded-for", "192.0.2.60");
    let html = ("accept", "text/html");
    let stopped = |server: tokio::task::JoinHandle<Result<(), String>>| async {
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("graceful shutdown")
            .unwrap()
            .unwrap()
    };

    // first run: a trap visit bans the prober, the visitor solves a challenge
    let (addr, stop, server) = run_gateway(&toml).await;
    let trap = send(addr, "GET", "/wp-login.php", &[prober], "").await;
    assert_eq!(trap.status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::FORBIDDEN
    );
    let page = send(addr, "GET", "/shop", &[visitor, html], "").await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    let cookie = solve_challenge(addr, &page.body, visitor).await;
    let cleared = [visitor, ("cookie", cookie.as_str())];
    assert_eq!(
        send(addr, "GET", "/shop", &cleared, "").await.status,
        StatusCode::OK
    );
    stop.send(()).unwrap();
    stopped(server).await;

    // the shutdown saved both files: owner-only, no temporary file left
    let engine = dir.join("state.json.engine");
    for f in [&path, &engine] {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let mut tmp = f.as_os_str().to_owned();
        tmp.push(".tmp");
        assert!(!std::path::Path::new(&tmp).exists());
    }
    let read = |f: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap()
    };
    let saved = read(&path);
    assert!(saved["intel"].to_string().contains("203.0.113.51"));
    assert!(saved["challenge_secret"].is_string());
    let actors = read(&engine)["state"]["features"]["actors"]
        .as_array()
        .unwrap()
        .len();
    assert!(actors >= 2, "both clients were learned");

    // second run from the same file
    let (addr, stop, server) = run_gateway(&toml).await;
    assert_eq!(
        send(addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::FORBIDDEN,
        "the ban is still enforced"
    );
    assert_eq!(
        send(addr, "GET", "/shop", &cleared, "").await.status,
        StatusCode::OK,
        "the clearance cookie is still accepted"
    );
    assert_eq!(
        send(addr, "GET", "/shop", &[visitor, html], "")
            .await
            .status,
        StatusCode::FORBIDDEN,
        "and still needed"
    );
    stop.send(()).unwrap();
    stopped(server).await;
    let _ = std::fs::remove_dir_all(&dir);
}
