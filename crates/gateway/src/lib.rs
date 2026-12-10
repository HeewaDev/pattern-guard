//! Pattern-Guard Gateway: a reverse proxy that puts the Pattern-Guard engine in front of
//! any HTTP application and enforces its decisions.
//!
//! Per request: access lists → reputation (CrowdSec, Suricata, Wazuh) → WAF payload
//! inspection → behavioural ML → one decision → block / proof-of-work challenge / delay /
//! forward. `mode = "detect"` logs the same decisions without enforcing them.
//!
//! The config can be reloaded while running ([`reload`], or `SIGHUP` with [`run`]).

pub mod admin;
pub mod challenge;
pub mod config;
pub(crate) mod fetch;
pub mod geo;
pub mod hardening;
pub mod identity;
pub mod intel;
pub mod ipnet;
pub mod observability;
mod persistence;
pub mod policy;
pub mod proxy;
mod reload;
mod server;
mod shutdown;
pub mod state;
pub mod tls;
pub mod util;

#[cfg(unix)]
pub use reload::watch_sighup;
pub use reload::{RESTART_ONLY, Reloaded, reload, reload_from_path};
pub use server::serve;

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use pattern_guard::Guard;
use pattern_guard::waf::Inspector;
use tokio::net::TcpListener;

use crate::config::GatewayConfig;
use crate::observability::metrics::Metrics;
use crate::state::{Compiled, Learned, Runtime, State};

/// Builds the shared state (loads the engine config, compiles the gateway config,
/// starts the decision log writer).
pub fn build_state(cfg: GatewayConfig) -> Result<Arc<State>, String> {
    let guard = match &cfg.guard_config {
        Some(p) => Guard::from_config_path(p).map_err(|e| e.to_string())?,
        None => Guard::from_toml_str("").map_err(|e| e.to_string())?,
    };
    let jwks = Arc::new(identity::jwks::RemoteKeys::default());
    let compiled = Compiled::compile_with(cfg, &jwks)?;
    persistence::check_path(&compiled.cfg)?; // also for --check
    let metrics = Arc::new(Metrics::default());
    let learned = Learned::new(&compiled.cfg, guard, &metrics);
    let mut runtime = Runtime::new(&compiled.cfg, metrics)?;
    runtime.jwks = jwks;
    Ok(Arc::new(State::new(compiled, learned, runtime)))
}

/// Starts background tasks (CrowdSec, feeds, sweeper, API zombie check) and the admin
/// server.
pub fn start_background(state: &Arc<State>, admin: Option<TcpListener>) -> Result<(), String> {
    let c = state.compiled();
    let key = intel::tasks::crowdsec_key(&c.cfg)?;
    state
        .runtime
        .intel_tasks
        .start(&c.cfg, key, &state.learned.intel, &state.runtime.metrics);
    // [identity] jwks_url: keeps the provider's keys fresh (idle without it)
    tokio::spawn(identity::jwks::run(state.clone()));
    // [verified_bots]: the crawlers' published ranges (idle without it)
    tokio::spawn(policy::verified_bots::run(state.clone()));
    let intel = state.learned.intel.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            intel.sweep();
        }
    });
    // API discovery: zombie operations of `[api] spec` (the spec as reloaded)
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            observability::discovery::check_zombies(&st, util::now_secs());
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
    if let Some(l) = admin {
        tokio::spawn(admin::serve_admin(
            state.clone(),
            l,
            shutdown::Token::never(),
        ));
    }
    Ok(())
}

/// The `[authz]` decision endpoint on a bound listener (runs forever): for tests and
/// embedding; [`run`] starts it from the config.
pub async fn serve_authz(state: Arc<State>, listener: TcpListener) {
    server::serve_authz_until(state, listener, shutdown::Token::never()).await
}

/// Binds listeners from the config and runs until SIGTERM or SIGINT, then shuts down
/// gracefully (see [`run_until`]). With `config_path` (the file `cfg` was loaded from),
/// a `SIGHUP` reloads the config from it (Unix).
pub async fn run(cfg: GatewayConfig, config_path: Option<PathBuf>) -> Result<(), String> {
    let listener = TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", cfg.listen))?;
    let admin = match cfg.admin_listen {
        Some(a) => Some(
            TcpListener::bind(a)
                .await
                .map_err(|e| format!("cannot listen on {a}: {e}"))?,
        ),
        None => None,
    };
    run_until(cfg, config_path, listener, admin, shutdown::signal()).await
}

/// Runs the gateway on bound listeners until `stop` completes, then shuts down
/// gracefully: closes the listeners, gives the requests in progress
/// `limits.shutdown_grace_secs` to finish, closes what is left, flushes the decision
/// log and saves the learned state (`[persistence]`). Returns when that is done.
/// `config_path`: as for [`run`].
pub async fn run_until(
    cfg: GatewayConfig,
    config_path: Option<PathBuf>,
    listener: TcpListener,
    admin: Option<TcpListener>,
    stop: impl Future<Output = ()>,
) -> Result<(), String> {
    let listen: SocketAddr = listener.local_addr().map_err(|e| e.to_string())?;
    // Before the slow start-up steps (the restore takes ~2 s at full caps): from here a
    // `systemctl reload` is queued and applied once the gateway runs, instead of ending it.
    #[cfg(unix)]
    let hup = match config_path {
        Some(_) => Some(reload::hangup()?),
        None => None,
    };
    let state = build_state(cfg)?;
    // [persistence]: load before serving and before CrowdSec's first pull
    let saver = persistence::start(&state).await?;
    let drain = shutdown::Drain::new();
    start_background(&state, None)?;
    let admin_addr = admin.as_ref().and_then(|l| l.local_addr().ok());
    if let Some(a) = admin_addr.filter(|a| !a.ip().is_loopback()) {
        if !state.compiled().admin.has_token() {
            eprintln!(
                "pattern-guard-gateway: warning: the admin port {a} is not on loopback and has no token: anyone who reaches it can lift bans and read decisions. Set [admin] token_env."
            );
        }
    }
    if let Some(l) = admin {
        tokio::spawn(admin::serve_admin(state.clone(), l, drain.token()));
    }
    #[cfg(unix)]
    if let (Some(path), Some(hup)) = (config_path, hup) {
        reload::spawn_reloads(state.clone(), path, hup);
    }
    #[cfg(not(unix))]
    let _ = config_path;
    let c = state.compiled();
    // `detect_layers`: named only when some layer only watches
    let watching = if c.watched.is_empty() {
        String::new()
    } else {
        let names: Vec<&str> = c.watched.iter().map(|l| l.as_str()).collect();
        format!(", detect_layers: {}", names.join(" "))
    };
    eprintln!(
        "pattern-guard-gateway: listening on {listen} → {} (mode: {:?}{watching}, model: {})",
        c.cfg.upstream,
        c.cfg.mode,
        state.learned.guard.model().description
    );
    if let Some(n) = open_file_limit().filter(|n| *n < LOW_OPEN_FILES) {
        eprintln!(
            "pattern-guard-gateway: warning: the open-file limit is {n}; a proxied request \
             takes two, so about {} at once exhaust it and new clients are refused. Raise \
             it to 65536 (systemd LimitNOFILE, compose `ulimits: nofile`)",
            n / 2
        );
    }
    if c.cfg.authz.enabled {
        let a = c.cfg.authz.listen;
        let l = TcpListener::bind(a)
            .await
            .map_err(|e| format!("authz: cannot listen on {a}: {e}"))?;
        eprintln!("pattern-guard-gateway: authz decisions on {a}");
        tokio::spawn(server::serve_authz_until(state.clone(), l, drain.token()));
    }
    let accept = tokio::spawn(server::serve_until(state.clone(), listener, drain.token()));
    stop.await;
    shutdown::finish(&state, &drain, saver).await;
    accept.abort();
    Ok(())
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn f<T: Send + Sync>() {}
    f::<State>();
    let _ = Inspector::new;
}

/// Below this open-file limit the gateway warns at start: a container without
/// `ulimits: nofile` gets 1 024, which a slow-read attack exhausts (docs/benchmarks/slowhttp.md).
const LOW_OPEN_FILES: u64 = 4096;

/// The process's soft limit on open files, where the system says it (Linux:
/// `/proc/self/limits`); `None` elsewhere, or when it is unlimited.
fn open_file_limit() -> Option<u64> {
    soft_open_files(&std::fs::read_to_string("/proc/self/limits").ok()?)
}

/// The soft value of the `Max open files` line of a `/proc/<pid>/limits` text.
fn soft_open_files(limits: &str) -> Option<u64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    line["Max open files".len()..]
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(test)]
mod open_file_tests {
    use super::soft_open_files;

    #[test]
    fn the_soft_open_file_limit_is_read_from_proc_limits() {
        let text = "Limit                     Soft Limit           Hard Limit           Units     \n\
                    Max cpu time              unlimited            unlimited            seconds   \n\
                    Max open files            1024                 524288               files     \n\
                    Max locked memory         8388608              8388608              bytes     \n";
        assert_eq!(soft_open_files(text), Some(1024));
        assert_eq!(
            soft_open_files(
                "Max open files            unlimited            unlimited            files"
            ),
            None
        );
        assert_eq!(soft_open_files("Max processes 5 5 processes"), None);
        assert_eq!(soft_open_files(""), None);
    }
}
