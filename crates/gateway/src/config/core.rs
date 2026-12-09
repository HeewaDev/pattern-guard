//! The sections every gateway has: `[client_ip]`, `[limits]`, `[log]`, `[tls]`,
//! `[websocket]`, `[persistence]` and `[admin]`; and the defaults of the top-level keys
//! (`listen`, `admin_listen`, `max_body_bytes`, …), with `d_true`, which every group uses.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientIpConfig {
    /// Peers allowed to set the client-IP header (your load balancer / CDN).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Header carrying the client IP when the peer is trusted.
    #[serde(default = "d_xff")]
    pub header: String,
    /// Header carrying a TLS fingerprint (e.g. JA4) set by your TLS terminator.
    #[serde(default)]
    pub fingerprint_header: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Concurrent connections per client IP (0 = unlimited). Not applied to trusted proxies.
    #[serde(default = "d_conn")]
    pub max_connections_per_ip: u32,
    /// Requests in progress per client IP *after* `client_ip.trusted_proxies` (so it also
    /// applies behind a CDN or load balancer); more get 429. 0 = unlimited. The allow list
    /// is exempt.
    #[serde(default = "d_conn")]
    pub max_requests_in_flight_per_ip: u32,
    /// Seconds a client has to send complete request headers (slowloris protection). With
    /// `[tls]`, also the time for the handshake and then for the start of the first
    /// request; an HTTP/2 connection without a new request for this long is pinged.
    #[serde(default = "d_header_timeout")]
    pub header_read_timeout_secs: u64,
    /// A request body must keep arriving: within every period of this many seconds, at
    /// least `body_min_bytes_per_sec × body_read_timeout_secs` bytes (or the rest of the
    /// body). Otherwise 408 and the connection is closed (slow-body / stalled-upload
    /// protection).
    #[serde(default = "d_body_timeout")]
    pub body_read_timeout_secs: u64,
    /// Minimum average body rate over each `body_read_timeout_secs` period. 0 = only
    /// a stall of a whole period times out.
    #[serde(default = "d_body_min_rate")]
    pub body_min_bytes_per_sec: u64,
    /// Seconds the client may take none of the bytes the gateway has for it (an answer,
    /// a WebSocket frame) before its connection is closed (slow-read protection). It is
    /// about progress, not a deadline: the clock runs only while a write is waiting and
    /// starts again whenever the client takes bytes, so a slow download that keeps
    /// moving is never cut, and an idle connection is not waiting. An HTTP/2 ping
    /// (`[tls]`) not answered within it closes the connection too. 0 = never (and no
    /// pings).
    #[serde(default = "d_write_timeout")]
    pub write_timeout_secs: u64,
    /// Request-body bytes buffered at once across all requests (0 = unlimited). A
    /// request that would go over it gets 503. Never less than `max_body_bytes`.
    #[serde(default = "d_buffered_bodies")]
    pub max_buffered_body_bytes: usize,
    /// Answer bytes read ahead at once across all answers (`[response_inspection]`,
    /// `[exploit_detection]`, `[deception]`; 0 = unlimited). An answer that would go over
    /// it is passed on unread, the part already read first. Never less than one answer's
    /// cap (`response_inspection.max_bytes`, `deception.max_body_bytes`).
    #[serde(default = "d_buffered_bodies")]
    pub max_buffered_response_bytes: usize,
    /// Bytes of decision-log lines that may wait in memory for a slow or stalled disk;
    /// further lines are dropped and counted.
    #[serde(default = "d_log_queue_bytes")]
    pub decision_log_queue_bytes: usize,
    /// Bans the gateway issues itself (repeat offenders, traps) kept at once. Over the
    /// cap, the ban closest to expiry is dropped.
    #[serde(default = "d_max_bans")]
    pub max_bans: usize,
    /// Reputation entries kept per external source (each CrowdSec origin, Suricata,
    /// Wazuh). Over the cap, that source's entry closest to expiry is dropped.
    #[serde(default = "d_max_intel_per_source")]
    pub max_intel_entries_per_source: usize,
    /// On SIGTERM / SIGINT the gateway stops accepting connections and gives the
    /// requests in progress this many seconds to finish; then it closes the rest, flushes
    /// the decision log and exits. 0 = close them at once.
    #[serde(default = "d_shutdown_grace")]
    pub shutdown_grace_secs: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// JSON-lines decision log (EVE/ECS-like). Unset = stderr summary only.
    #[serde(default)]
    pub decisions: Option<PathBuf>,
    /// Also log allowed requests (verbose).
    #[serde(default)]
    pub include_allowed: bool,
    /// Mask card numbers, IBANs, e-mail addresses, secrets, national ids and phone numbers
    /// in logged values (`http.url`, WAF `sample` and `location`, reasons, user agent).
    #[serde(default = "d_true")]
    pub mask: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// `[tls]`: HTTPS on `listen` (see `tls/mod.rs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// PEM certificate chain (leaf first); relative: next to the config file.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Offer HTTP/2 (ALPN `h2`) besides HTTP/1.1.
    #[serde(default = "d_true")]
    pub http2: bool,
    /// `1.2` (default) or `1.3`.
    #[serde(default = "d_tls_min")]
    pub min_version: String,
    /// Use the connection's JA4 TLS fingerprint as the client fingerprint (the behavioural
    /// engine groups clients by it), unless `client_ip.fingerprint_header` is set.
    #[serde(default = "d_true")]
    pub ja4: bool,
}

impl Default for TlsConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_tls_min() -> String {
    "1.2".into()
}

/// `[websocket]`: `Upgrade: websocket` requests, judged like any request, then tunnelled
/// to the upstream (see `proxy/tunnel.rs`). Frames are not inspected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Path prefixes that may upgrade (empty: any path).
    #[serde(default)]
    pub paths: Vec<String>,
    /// Tunnels open at once; more upgrades are refused with 503.
    #[serde(default = "d_ws_max_tunnels")]
    pub max_tunnels: usize,
}

impl Default for WebSocketConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_ws_max_tunnels() -> usize {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistenceConfig {
    /// File the learned state is saved to and loaded from at startup. Relative to this
    /// file. Unset = nothing is persisted.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Seconds between saves; the state is also saved at a graceful shutdown. 0 = only
    /// then. Otherwise at least `MIN_PERSIST_INTERVAL_SECS`.
    #[serde(default = "d_persist_interval")]
    pub interval_secs: u64,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// `[admin]`: the admin port's access (see `admin/auth.rs`).
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Environment variable holding the bearer token that every admin request but
    /// `/healthz` (and the UI's static files) must send. Without a token the admin port
    /// is open to whoever reaches it.
    #[serde(default)]
    pub token_env: Option<String>,
    /// The token itself (at least 24 visible ASCII characters). Prefer `token_env`.
    #[serde(default)]
    pub token: Option<String>,
    /// `/metrics` without the token (for a Prometheus that can't send one).
    #[serde(default)]
    pub metrics_public: bool,
    /// Host names a browser may reach the admin port by, besides IP addresses and
    /// `localhost` (a browser request naming another host is refused: DNS rebinding).
    #[serde(default)]
    pub hosts: Vec<String>,
}

/// The token is shown as `<redacted>`.
impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("token_env", &self.token_env)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("metrics_public", &self.metrics_public)
            .field("hosts", &self.hosts)
            .finish()
    }
}

pub(super) fn d_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().unwrap()
}
pub(super) fn d_admin() -> Option<SocketAddr> {
    Some("127.0.0.1:9901".parse().unwrap())
}
pub(super) fn d_max_body() -> usize {
    10 * 1024 * 1024
}
pub(super) fn d_upstream_timeout() -> u64 {
    30
}
pub(super) fn d_delay_max() -> f64 {
    5.0
}
pub(super) fn d_true() -> bool {
    true
}
fn d_xff() -> String {
    "x-forwarded-for".into()
}
fn d_conn() -> u32 {
    256
}
fn d_header_timeout() -> u64 {
    10
}
fn d_body_timeout() -> u64 {
    30
}
fn d_body_min_rate() -> u64 {
    1024
}
fn d_write_timeout() -> u64 {
    60
}
fn d_buffered_bodies() -> usize {
    256 * 1024 * 1024
}
fn d_log_queue_bytes() -> usize {
    16 * 1024 * 1024
}
fn d_max_bans() -> usize {
    100_000
}
fn d_max_intel_per_source() -> usize {
    500_000 // = intel::store::DEFAULT_MAX_PER_SOURCE
}
fn d_shutdown_grace() -> u64 {
    7 // the decision-log flush comes after it: all within Docker's 10 s stop timeout
}
fn d_persist_interval() -> u64 {
    300
}
