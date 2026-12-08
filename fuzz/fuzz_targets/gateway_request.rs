//! The gateway's whole request path: each input is sent as a raw HTTP request (hyper's
//! parser included) to a gateway running in this process with most layers on, in
//! prevent mode, in front of a stub application. The connection is half-closed after
//! the request, so a mangled length can't hang a run. A request that panics inside the
//! gateway is answered 503 and counted (`server::guarded`); that count must not move.
#![no_main]

use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::state::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Setup {
    rt: tokio::runtime::Runtime,
    addr: SocketAddr,
    state: Arc<State>,
}

/// An application that answers every request with a small JSON body (so the response
/// side runs too: data-leak and exploit checks, decoys).
async fn stub() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                continue;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await;
                let body = r#"{"id":7,"name":"lamp","items":[1,2,3]}"#;
                let _ = s
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    addr
}

fn setup() -> &'static Setup {
    static S: OnceLock<Setup> = OnceLock::new();
    S.get_or_init(|| {
        // libFuzzer supplies `main`, so Rust's start-up code that ignores SIGPIPE never
        // runs here. Without this, a write to a socket the other end has closed (hyper's
        // vectored writes use writev, which doesn't suppress the signal) kills the whole
        // process instead of returning EPIPE, as it does in the gateway's own binary.
        // SAFETY: called once, before any thread of this process writes to a socket.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        // small caps (the same code paths, a lower ceiling): a long run sends requests from
        // many client addresses and must stay under libFuzzer's memory limit
        let guard = std::env::temp_dir().join(format!("pg-fuzz-guard-{}.toml", std::process::id()));
        std::fs::write(&guard, "[guard]\nmax_actors = 2000\n").unwrap();
        let (addr, state) = rt.block_on(async {
            let up = stub().await;
            let toml = format!(
                "upstream = \"http://{up}\"\nmode = \"prevent\"\nadmin_listen = \"127.0.0.1:0\"\nguard_config = {guard:?}\n\
                 [limits]\nmax_bans = 2000\nmax_intel_entries_per_source = 2000\n\
                 [client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n\
                 [traps]\npaths = [\"/wp-login.php\"]\n\
                 [waf]\nexclusion_packages = [\"wordpress\"]\ndetection_paranoia = 2\n\
                 [waf.near_duplicate]\nmax_clients = 2000\n\
                 [response_inspection]\nenabled = true\n\
                 [exploit_detection]\nenabled = true\nmax_routes = 1000\n\
                 [sessions]\nenabled = true\nmax_sessions = 2000\n\
                 [deception]\nenabled = true\nsecret = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n\
                 [websocket]\nenabled = true\n\
                 [challenge]\ndifficulty = 1\n"
            );
            let cfg = GatewayConfig::from_toml_str(&toml).expect("fuzz config");
            let state = pattern_guard_gateway::build_state(cfg).expect("state");
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            pattern_guard_gateway::start_background(&state, None).unwrap();
            tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
            (addr, state)
        });
        Setup { rt, addr, state }
    })
}

fuzz_target!(|data: &[u8]| {
    let s = setup();
    let before = s.state.runtime.metrics.internal_errors.load(Relaxed);
    s.rt.block_on(async {
        let Ok(mut c) = tokio::net::TcpStream::connect(s.addr).await else {
            return;
        };
        let _ = c.write_all(data).await;
        let _ = c.shutdown().await;
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut sink)).await;
    });
    assert_eq!(
        s.state.runtime.metrics.internal_errors.load(Relaxed),
        before,
        "a request panicked inside the gateway (see the panic message above)"
    );
});
