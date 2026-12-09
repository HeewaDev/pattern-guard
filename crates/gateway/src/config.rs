//! `gateway.toml`. See docs/GATEWAY.md.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use pattern_guard::waf::InspectLimits;
use serde::Deserialize;

use crate::ipnet::Cidr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Log what each layer would do and enforce none of it (shadow mode). Not a
    /// pass-through: requests the gateway can't take in are still refused before any
    /// layer runs (a body over `max_body_bytes` gets 413, a slow one 408, one over the
    /// body budget 503, broken framing 400, `[limits]` 429 or a dropped connection),
    /// response and forwarded headers are still rewritten (`[response_headers]`,
    /// `forward_scores`), trap and decoy hits still record bans, and `[deception]` still
    /// injects decoys. See docs/GATEWAY.md#what-detect-mode-still-does.
    Detect,
    /// Enforce: block, challenge, delay.
    #[default]
    Prevent,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default = "d_listen")]
    pub listen: SocketAddr,
    /// `http://host:port` of the protected application.
    pub upstream: String,
    #[serde(default)]
    pub mode: Mode,
    /// With `mode = "prevent"`: the layers (`pattern_guard.layer` names) that only watch,
    /// as in detect mode, while the others are enforced. Ignored in detect mode. See
    /// docs/GATEWAY.md#watching-some-layers.
    #[serde(default)]
    pub detect_layers: Vec<String>,
    /// Metrics, health and API inventory. Keep it on loopback or a private network.
    #[serde(default = "d_admin")]
    pub admin_listen: Option<SocketAddr>,
    /// Pattern-Guard engine config (behavioural ML). Relative to this file.
    #[serde(default)]
    pub guard_config: Option<PathBuf>,
    /// Largest request body accepted (bytes); larger → 413, in detect mode too.
    #[serde(default = "d_max_body")]
    pub max_body_bytes: usize,
    /// Seconds the upstream has for an answer's head (then 504), and, with
    /// `[response_inspection]`, again for the part of the body read for inspection (what
    /// has come by then is scanned and passed on, the rest streams).
    #[serde(default = "d_upstream_timeout")]
    pub upstream_timeout_secs: u64,
    /// Upper bound for `Delay` decisions.
    #[serde(default = "d_delay_max")]
    pub delay_max_secs: f64,
    /// Forward the client's Host header (true) or the upstream's authority (false; what a
    /// hosting platform that routes by Host needs for an `https://` upstream).
    #[serde(default = "d_true")]
    pub preserve_host: bool,
    /// A PEM bundle of certificate authorities to trust for an `https://` upstream, in
    /// addition to the system's (a private CA). Relative to this file. Restart to change.
    #[serde(default)]
    pub upstream_ca_file: Option<PathBuf>,
    /// Offer HTTP/2 to an `https://` upstream (ALPN; it may still answer in HTTP/1.1).
    /// Not with `[websocket]`: upgrades need HTTP/1.1. Restart to change.
    #[serde(default)]
    pub upstream_http2: bool,
    /// Add `x-pattern-guard-*` headers (request id, bot score, risk) to upstream requests,
    /// in detect mode too.
    #[serde(default = "d_true")]
    pub forward_scores: bool,
    #[serde(default)]
    pub client_ip: ClientIpConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub waf: WafConfig,
    #[serde(default)]
    pub challenge: ChallengeConfig,
    /// What kind of client each route serves (`browser`, `app`, `server`), so the
    /// behavioural engine's unsure verdict is never answered with a challenge the client
    /// can't solve (see docs/GATEWAY.md#client-kinds).
    #[serde(default)]
    pub clients: ClientsConfig,
    #[serde(default)]
    pub access: AccessConfig,
    #[serde(default)]
    pub crowdsec: CrowdSecConfig,
    #[serde(default)]
    pub feeds: Vec<FeedConfig>,
    #[serde(default)]
    pub log: LogConfig,
    /// Custom firewall rules, evaluated in order (see docs/GATEWAY.md#custom-rules).
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// Rate limits per route and key (see docs/GATEWAY.md#rate-limits).
    #[serde(default)]
    pub rate_limits: Vec<RateLimitConfig>,
    /// Business operations: per-account limits, allowed sources, replay protection
    /// (see docs/GATEWAY.md#business-operations).
    #[serde(default)]
    pub operations: Vec<OperationConfig>,
    /// Login protection: failures per account across IPs, accounts tried per IP.
    #[serde(default)]
    pub logins: Vec<LoginConfig>,
    /// Automatic bans for repeat offenders (fail2ban-style).
    #[serde(default)]
    pub bans: BanConfig,
    /// Honeypot paths: requesting one bans the client immediately.
    #[serde(default)]
    pub traps: TrapConfig,
    /// HTTP protocol enforcement (methods, sizes, null bytes, restricted extensions).
    #[serde(default)]
    pub protocol: ProtocolConfig,
    /// Security headers added to (and fingerprinting headers removed from) responses.
    #[serde(default)]
    pub response_headers: ResponseHeadersConfig,
    /// Block responses that leak errors, stack traces, directory listings or keys.
    #[serde(default)]
    pub response_inspection: ResponseInspectionConfig,
    /// Exploit-success detection: a probe answered with exploit output, many more
    /// records or bytes than the route returns, a first server error or a long delay.
    #[serde(default)]
    pub exploit_detection: ExploitConfig,
    /// Session-sequence scoring: recon, probes, mutation, exploit, in order.
    #[serde(default)]
    pub sessions: SessionsConfig,
    /// WebSocket upgrades passed through to the upstream (off by default).
    #[serde(default)]
    pub websocket: WebSocketConfig,
    /// TLS termination on `listen`, with HTTP/2 and JA4 fingerprints (off by default).
    #[serde(default)]
    pub tls: TlsConfig,
    /// A decision endpoint for nginx `auth_request` and Envoy `ext_authz` (off by default).
    #[serde(default)]
    pub authz: AuthzConfig,
    /// Who may use the admin port (`admin_listen`): a bearer token, browser checks.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Search engines' and AI crawlers recognised by their published ranges (off by default).
    #[serde(default)]
    pub verified_bots: VerifiedBotsConfig,
    /// Country-based access control from an IP-to-country CSV.
    #[serde(default)]
    pub geo: GeoConfig,
    /// Keep learned state (behaviour, reputation, a generated clearance key) across
    /// restarts (see docs/GATEWAY.md#persistence).
    #[serde(default)]
    pub persistence: PersistenceConfig,
    /// Decoys in HTML pages and robots.txt; touching one bans the client (see
    /// docs/GATEWAY.md#deception).
    #[serde(default)]
    pub deception: DeceptionConfig,
    /// How an enforced block is answered (see docs/GATEWAY.md#block-responses).
    #[serde(default)]
    pub block_response: BlockResponseConfig,
    /// API discovery against the application's OpenAPI description (see
    /// docs/GATEWAY.md#api-discovery).
    #[serde(default)]
    pub api: ApiConfig,
    /// Verified user identity from a JWT (see docs/GATEWAY.md#verified-identity).
    /// Absent = no identity: every request is its client IP.
    #[serde(default)]
    pub identity: Option<IdentityConfig>,
    /// Broken object level authorization: verified users touching objects that aren't
    /// theirs (see docs/GATEWAY.md#bola-detection). Needs `[identity]`.
    #[serde(default)]
    pub bola: BolaConfig,
    /// A secret header added to every upstream request, so the application can refuse
    /// requests that did not come through the gateway.
    #[serde(default)]
    pub origin_auth: OriginAuthConfig,
}

/// What `[bola]` does with a request that raised a signal. Independent of `mode`: in
/// detect mode nothing is enforced anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BolaAction {
    /// Record it in the decision log (and metrics) only.
    #[default]
    Log,
    Challenge,
    Block,
}

impl BolaAction {
    pub fn as_str(self) -> &'static str {
        match self {
            BolaAction::Log => "log",
            BolaAction::Challenge => "challenge",
            BolaAction::Block => "block",
        }
    }
}

/// How sensitive an endpoint's objects are. `high` halves its thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    Normal,
    High,
}

/// `[bola]`: the signals' thresholds (per user and endpoint within `window_secs`), the
/// caps of what is learned, and the endpoints that hold per-user objects.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BolaConfig {
    /// `false` turns the section off and keeps its endpoints: nothing is judged or
    /// learned, and `[identity]` is not required. On by default; without endpoints it
    /// does nothing either way.
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default)]
    pub action: BolaAction,
    #[serde(default = "d_bola_window")]
    pub window_secs: u64,
    /// Distinct objects neither owned nor shared (0 = off).
    #[serde(default = "d_bola_unowned")]
    pub unowned: u32,
    /// Distinct objects that aren't the user's own, shared ones too (0 = off).
    #[serde(default = "d_bola_distinct")]
    pub distinct: u32,
    /// Unowned numeric ids close together, at most 16 (0 = off).
    #[serde(default = "d_bola_sequential")]
    pub sequential: u32,
    /// 403 / 404 answers, when at least half of the answers (0 = off).
    #[serde(default = "d_bola_not_found")]
    pub not_found: u32,
    /// `unowned` and `distinct` rise to this many times the endpoint's normal level.
    #[serde(default = "d_bola_factor")]
    pub factor: f64,
    /// The object id sent twice with different values.
    #[serde(default = "d_true")]
    pub pollution: bool,
    /// Users with a 2xx for one object after which it is shared or public (0 = never).
    #[serde(default = "d_bola_shared")]
    pub shared_after: u32,
    /// Users whose owned objects (and windows) are remembered.
    #[serde(default = "d_bola_users")]
    pub max_users: usize,
    /// Owned ids remembered per user: the last `max_ids_per_user` to twice that.
    #[serde(default = "d_bola_ids")]
    pub max_ids_per_user: usize,
    /// Bytes of each 2xx JSON response read for ids.
    #[serde(default = "d_bola_response")]
    pub max_response_bytes: usize,
    #[serde(default)]
    pub endpoints: Vec<BolaEndpointConfig>,
}

impl Default for BolaConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// See docs/GATEWAY.md#origin-authentication.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Header that carries the secret to the upstream.
    #[serde(default = "d_origin_header")]
    pub header: String,
    /// Environment variable holding the secret (preferred: keeps it out of the file).
    #[serde(default)]
    pub secret_env: Option<String>,
    /// The secret itself (at least 32 visible ASCII characters). Prefer `secret_env`.
    #[serde(default)]
    pub secret: Option<String>,
}

/// The secret is shown as `<redacted>`: a config printed for debugging must not reveal it.
impl std::fmt::Debug for OriginAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginAuthConfig")
            .field("enabled", &self.enabled)
            .field("header", &self.header)
            .field("secret_env", &self.secret_env)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Default for OriginAuthConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// An endpoint whose objects belong to users, such as `/api/orders/{id}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BolaEndpointConfig {
    /// The route template: literal segments and `{name}` parameters.
    pub path: String,
    /// Shown in reasons and metrics; defaults to `path`.
    #[serde(default)]
    pub name: Option<String>,
    /// Which parameter is the object; defaults to the last one.
    #[serde(default)]
    pub param: Option<String>,
    #[serde(default = "d_bola_methods")]
    pub methods: Vec<String>,
    /// `high` halves the thresholds below that aren't set. Unset: normal (later, the
    /// route's data-classification label).
    #[serde(default)]
    pub sensitivity: Option<Sensitivity>,
    #[serde(default)]
    pub action: Option<BolaAction>,
    #[serde(default)]
    pub unowned: Option<u32>,
    #[serde(default)]
    pub distinct: Option<u32>,
    #[serde(default)]
    pub sequential: Option<u32>,
    #[serde(default)]
    pub not_found: Option<u32>,
}

fn d_bola_window() -> u64 {
    900
}
fn d_bola_unowned() -> u32 {
    5
}
fn d_bola_distinct() -> u32 {
    50
}
fn d_bola_sequential() -> u32 {
    5
}
fn d_bola_not_found() -> u32 {
    10
}
fn d_bola_factor() -> f64 {
    3.0
}
fn d_bola_shared() -> u32 {
    3
}
fn d_bola_users() -> usize {
    20_000
}
fn d_bola_ids() -> usize {
    512
}
fn d_bola_response() -> usize {
    256 * 1024
}
fn d_bola_methods() -> Vec<String> {
    ["GET", "PUT", "PATCH", "DELETE"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// OpenAPI 3.x or Swagger 2.0 document (JSON or YAML) of the upstream API. Relative
    /// to this file; read again on reload. Unset: no shadow or zombie APIs.
    #[serde(default)]
    pub spec: Option<PathBuf>,
    /// Days a documented operation may go unused before it is reported as a zombie API.
    #[serde(default = "d_zombie_days")]
    pub zombie_after_days: u64,
    /// Clean requests a route needs before a parameter it hasn't carried is reported as
    /// an API change (where the spec doesn't declare the route's parameters).
    #[serde(default = "d_learn_requests")]
    pub learn_requests: u64,
    /// Distinct clients whose clean requests the application answered (2xx / 304), or
    /// distinct days such requests came on, that confirm an undocumented route: only then
    /// is it a shadow API, learns parameters, is exported and persisted. 1 to 16.
    #[serde(default = "d_confirm_clients")]
    pub confirm_clients: usize,
    /// Classify the JSON of 1 in N responses for sensitive data (cards, IBANs, secrets,
    /// national ids, phone numbers, e-mail addresses) and label the route with it. 0: never.
    #[serde(default = "d_classify_one_in")]
    pub classify_one_in: u64,
    /// Check requests under `enforce_paths` against `spec`: `off` (default), `log`, or
    /// `block` (400, layer `api`). See `policy/api_schema.rs`.
    #[serde(default)]
    pub enforce: SpecEnforce,
    /// Path prefixes the spec covers (`/api/`): required when `enforce` is on, so pages
    /// outside the API aren't judged by it.
    #[serde(default)]
    pub enforce_paths: Vec<String>,
    /// Also undeclared query parameters and body fields (where the spec declares them).
    #[serde(default = "d_true")]
    pub enforce_params: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SpecEnforce {
    #[default]
    Off,
    Log,
    Block,
}

impl Default for ApiConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_zombie_days() -> u64 {
    30
}
fn d_learn_requests() -> u64 {
    100
}
fn d_confirm_clients() -> usize {
    3
}
fn d_classify_one_in() -> u64 {
    10
}

/// `[identity]`: where the token is, the keys that verify it and the claims it must have.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// `header:<name>` (for `authorization`, the `Bearer` scheme) or `cookie:<name>`.
    #[serde(default = "d_token")]
    pub token: String,
    /// The claim naming the user (a string or an integer).
    #[serde(default = "d_user_claim")]
    pub user_claim: String,
    /// If set, the `iss` claim must be exactly this.
    #[serde(default)]
    pub issuer: Option<String>,
    /// If set, the `aud` claim (a string or a list) must contain this.
    #[serde(default)]
    pub audience: Option<String>,
    /// Clock skew allowed on `exp` and `nbf`, at most 300.
    #[serde(default = "d_leeway")]
    pub leeway_secs: u64,
    /// HS256 secret (at least 32 bytes). Prefer `hs256_secret_env`.
    #[serde(default)]
    pub hs256_secret: Option<String>,
    /// Environment variable holding the HS256 secret.
    #[serde(default)]
    pub hs256_secret_env: Option<String>,
    /// RS256 / ES256 public keys: PEM files or JWKS documents. Relative to this file.
    /// Read at startup and on every reload.
    #[serde(default)]
    pub key_files: Vec<PathBuf>,
    /// Make the behavioural engine's actor the user (`user:<hash>`) instead of the
    /// client IP for requests with a verified token. Off by default: `[guard.actors]`
    /// overrides keyed by `ip:` would no longer apply to those requests.
    #[serde(default)]
    pub engine_actor: bool,
    /// The identity provider's JWKS (`https://…/.well-known/jwks.json`), fetched at start
    /// and kept fresh (see `identity/jwks.rs`); its keys add to `key_files`.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// How often `jwks_url` is fetched again (60 to 86400; sooner when a token names an
    /// unknown key).
    #[serde(default = "d_jwks_refresh")]
    pub jwks_refresh_secs: u64,
}

fn d_jwks_refresh() -> u64 {
    3600
}

fn d_token() -> String {
    "header:authorization".into()
}
fn d_user_claim() -> String {
    "sub".into()
}
fn d_leeway() -> u64 {
    30
}
fn d_origin_header() -> String {
    "x-origin-auth".into()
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

/// Smallest non-zero `persistence.interval_secs`: a save at the default caps takes
/// about a second of CPU.
pub const MIN_PERSIST_INTERVAL_SECS: u64 = 10;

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

impl GatewayConfig {
    /// The effective `limits.max_buffered_body_bytes`: `None` = unlimited, and never
    /// below `max_body_bytes`, so one body of the largest accepted size always fits.
    pub fn body_budget(&self) -> Option<usize> {
        match self.limits.max_buffered_body_bytes {
            0 => None,
            b => Some(b.max(self.max_body_bytes)),
        }
    }

    /// The effective `limits.max_buffered_response_bytes`: `None` = unlimited, and never
    /// below the most one answer is read ahead for by a section that is on, so a lone
    /// answer is read as it would be without a budget.
    pub fn response_budget(&self) -> Option<usize> {
        let leaks = (self.response_inspection.enabled)
            .then(|| self.response_inspection.max_bytes.max(1024));
        let decoys = (self.deception.enabled).then_some(self.deception.max_body_bytes);
        match self.limits.max_buffered_response_bytes {
            0 => None,
            b => Some(b.max(leaks.unwrap_or(0)).max(decoys.unwrap_or(0))),
        }
    }
}

/// Largest `limits.shutdown_grace_secs`: an hour (no request needs longer, and a typo
/// shouldn't make a stop hang for days).
pub const MAX_SHUTDOWN_GRACE_SECS: u64 = 3_600;

/// Largest `limits.write_timeout_secs` (other than 0, never): a day. A client that takes
/// no bytes for longer is gone, and a typo mustn't turn the limit off.
pub const MAX_WRITE_TIMEOUT_SECS: u64 = 86_400;

/// Smallest `limits.decision_log_queue_bytes`: room for the largest line (values and
/// findings are truncated, see `proxy/decision_log.rs`).
pub const MIN_LOG_QUEUE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_block_score")]
    pub block_score: f64,
    #[serde(default = "d_log_score")]
    pub log_score: f64,
    /// Body bytes of parameters inspected (the full body is still forwarded): a form,
    /// JSON or XML body, or a multipart body's fields, part names and file names. 128 KiB,
    /// as ModSecurity's `SecRequestBodyNoFilesLimit` and the 128 KB inspection limit of
    /// Azure Application Gateway's WAF and Cloudflare Enterprise. File content doesn't
    /// count: see `inspect_file_bytes`.
    #[serde(default = "d_inspect_body")]
    pub inspect_body_bytes: usize,
    /// Text file content inspected per request, a budget of its own: a body that is a
    /// file (plain text, CSV, any content that doesn't read as parameters), or a multipart
    /// body's text files together, each as far as a value (64 KiB, or
    /// `inspect_body_bytes` if larger). The rest isn't inspected and isn't flagged; binary
    /// files are searched whole for server code whatever this is.
    #[serde(default = "d_inspect_file")]
    pub inspect_file_bytes: usize,
    /// A body of parameters or a value too long to inspect whole gets an
    /// `inspection_limit` finding (score 7, so blocked in prevent mode at the default
    /// `block_score`; such a block doesn't count towards a ban). Files (binary content,
    /// plain text, CSV) aren't flagged. `false` inspects only the first
    /// `inspect_body_bytes` and lets the rest through unseen.
    #[serde(default = "d_true")]
    pub flag_oversize: bool,
    /// 1 (default) to 4. From 2 the WAF's strict indicators count too: what OWASP CRS
    /// flags at its default level but real users also send (`$a(1)`, `${x}`, bare SQL
    /// function calls, a command line as a whole value, `onabc=`): code pasted into a
    /// text field gets blocked more often. See `Inspector` paranoia.
    #[serde(default = "d_paranoia")]
    pub paranoia: u8,
    /// Also inspect at this higher level, log only: what it would block that `paranoia`
    /// doesn't is noted in the decision log (`waf at paranoia N would block: …`), the
    /// decision unchanged. For trying a level on real traffic before enforcing it; a
    /// second inspection while set.
    #[serde(default)]
    pub detection_paranoia: Option<u8>,
    /// Path prefixes not inspected.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Parameter / field names whose values are not inspected (e.g. `password`, `html_body`).
    #[serde(default)]
    pub exclude_params: Vec<String>,
    /// Small edits of a payload the WAF blocked, from the same client.
    #[serde(default)]
    pub near_duplicate: NearDuplicateConfig,
    /// Built-in exclusion packages (`wordpress`), applied before `exclusions`.
    #[serde(default)]
    pub exclusion_packages: Vec<String>,
    /// Indicators left out at some locations of some paths (`policy/waf_exclusions.rs`).
    #[serde(default)]
    pub exclusions: Vec<WafExclusionConfig>,
}

/// `[[waf.exclusions]]`: what the WAF leaves out, where.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafExclusionConfig {
    /// Shown in the decision log when it leaves something out.
    #[serde(default)]
    pub name: String,
    /// Path patterns (`/admin` a prefix, `*/wp-admin/post.php` with `*` the whole path);
    /// empty: every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// HTTP methods; empty: every method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Locations as logged (`body:content`, `json.post.body`, `args:pwd` for query or
    /// body, `*` wildcards); empty: every location.
    #[serde(default)]
    pub locations: Vec<String>,
    /// Indicator names as logged; with `classes` empty, every indicator.
    #[serde(default)]
    pub indicators: Vec<String>,
    /// Attack classes (`xss`, `sql_injection`, …).
    #[serde(default)]
    pub classes: Vec<String>,
}

impl Default for WafConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

impl GatewayConfig {
    fn validate_origin_auth(&self) -> Result<(), String> {
        let oa = &self.origin_auth;
        if !oa.enabled {
            return Ok(());
        }
        let name = oa.header.to_ascii_lowercase();
        if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(format!(
                "origin_auth.header: {:?} is not a header name",
                oa.header
            ));
        }
        // headers the gateway, hyper, proxies, the upstream or its framework already give
        // a meaning to (and whole families of them, by prefix)
        let reserved = [
            "host",
            "connection",
            "keep-alive",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "expect",
            "authorization",
            "cookie",
            "accept",
            "accept-encoding",
            "accept-language",
            "cache-control",
            "pragma",
            "range",
            "origin",
            "referer",
            "user-agent",
            "via",
            "max-forwards",
            "forwarded",
            "x-real-ip",
            "true-client-ip",
            "x-client-ip",
            "cf-connecting-ip",
            "x-original-url",
            "x-rewrite-url",
            "x-http-method-override",
            "x-requested-with",
        ];
        let reserved_prefixes = [
            "content-",
            "if-",
            "proxy-",
            "sec-",
            "access-control-",
            "x-forwarded-",
            "x-pattern-guard-",
        ];
        if reserved.contains(&name.as_str())
            || reserved_prefixes.iter().any(|p| name.starts_with(p))
            || name.eq_ignore_ascii_case(&self.client_ip.header)
        {
            return Err(format!(
                "origin_auth.header: {name} is reserved; use a header of its own (e.g. x-origin-auth)"
            ));
        }
        match (&oa.secret, &oa.secret_env) {
            (Some(_), Some(_)) => Err("origin_auth: set secret_env or secret, not both".into()),
            (None, None) => Err("origin_auth: set secret_env (or secret)".into()),
            (Some(s), None) => {
                crate::hardening::origin_auth::check_secret(s.trim(), "origin_auth.secret")
            }
            _ => Ok(()),
        }
    }
}

impl WafConfig {
    /// The inspector's caps for one request. A body inspected up to `inspect_body_bytes`
    /// may be one value of that size, so values may be as long (64 KiB at least).
    pub fn inspect_limits(&self) -> InspectLimits {
        let default = InspectLimits::default();
        default
            .with_max_value_len(default.max_value_len.max(self.inspect_body_bytes))
            .with_max_body_len(self.inspect_body_bytes)
            .with_max_file_len(self.inspect_file_bytes)
            .with_flag_oversize(self.flag_oversize)
            .with_paranoia(self.paranoia)
    }
}

fn d_paranoia() -> u8 {
    1
}

/// `[waf.near_duplicate]`: the retry loop of an attacker who edits a blocked payload
/// until it gets through (see `policy/near_duplicate.rs`). It only acts on clients that
/// had a WAF block within `window_secs`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NearDuplicateConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Jaccard similarity (0–1] of two values' character 3-grams from which one is a
    /// near-duplicate of the other.
    #[serde(default = "d_nd_similarity")]
    pub similarity: f64,
    /// A near-duplicate of a blocked payload that the WAF scores at least this (below
    /// `block_score`), in the same attack class, is blocked.
    #[serde(default = "d_log_score")]
    pub min_score: f64,
    /// Distinct near-duplicates below that, within `window_secs`, that ban the client
    /// through `[bans]` (0: never).
    #[serde(default = "d_nd_ban_after")]
    pub ban_after: u32,
    /// How long a blocked payload is remembered, and the window of `ban_after`.
    #[serde(default = "d_nd_window")]
    pub window_secs: u64,
    /// Blocked payloads remembered per client (newest kept).
    #[serde(default = "d_nd_remember")]
    pub remember: usize,
    /// Clients remembered (least recently used evicted).
    #[serde(default = "d_nd_max_clients")]
    pub max_clients: usize,
}

impl Default for NearDuplicateConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_nd_similarity() -> f64 {
    0.5
}
fn d_nd_ban_after() -> u32 {
    5
}
fn d_nd_window() -> u64 {
    600
}
fn d_nd_remember() -> usize {
    8
}
fn d_nd_max_clients() -> usize {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeConfig {
    /// `false`: no proof-of-work page is served. A challenge an operator configured (a
    /// `challenge` rule, `access.challenge`, `[geo]`, a rate limit, an operation or a
    /// `[[logins]]` lockout, a reputation entry, a fake crawler, `[bola]`) becomes a block
    /// with the same layer and status; the behavioural engine's unsure verdict is delayed
    /// on a browser route and forwarded on an app or server route (`proxy::verdict::Unsure`);
    /// `[deception]` subnet and fingerprint marks challenge no one (they would block).
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Leading zero bits required (16 ≈ 65k hashes, well under a second in a browser).
    #[serde(default = "d_difficulty")]
    pub difficulty: u32,
    /// How long a solved challenge (clearance cookie) is valid.
    #[serde(default = "d_ttl")]
    pub ttl_secs: u64,
    /// Hex HMAC key (≥ 32 hex chars). Empty = random per process (clearances reset on restart;
    /// set it when running several gateway instances).
    #[serde(default)]
    pub secret: String,
    /// Refuse a solution from a browser that reports being driven by automation
    /// (`navigator.webdriver`: Playwright, Puppeteer, Selenium by default). Real browsers
    /// never set it; turn this off for your own browser tests, or allow-list them.
    #[serde(default = "d_true")]
    pub reject_automation: bool,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// What kind of client a route serves. Only a browser can solve the proof-of-work
/// challenge, so the behavioural engine's unsure verdict (`Challenge`) is never answered
/// with one on an `app` or `server` route (see `proxy::verdict::Unsure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    /// People in a web browser: an unsure verdict is challenged (delayed when
    /// `[challenge]` is off).
    #[default]
    Browser,
    /// A native or mobile app: an unsure verdict is forwarded and logged.
    App,
    /// Another server (a webhook, a partner's API client): as `app`.
    Server,
}

impl ClientKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ClientKind::Browser => "browser",
            ClientKind::App => "app",
            ClientKind::Server => "server",
        }
    }
}

/// `[clients]`: the kind of client of each route (see docs/GATEWAY.md#client-kinds).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ClientsConfig {
    /// The kind of every route that no entry of `routes` matches.
    #[serde(default)]
    pub default: ClientKind,
    /// In file order; the first that matches decides. At most
    /// `policy::clients::MAX_ROUTES`.
    #[serde(default)]
    pub routes: Vec<ClientRouteConfig>,
}

/// One `[[clients.routes]]` entry. Every condition that is set must match; `path` or
/// `path_regex` is required.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRouteConfig {
    /// Path prefix, e.g. `/webhooks/`.
    #[serde(default)]
    pub path: Option<String>,
    /// Regex on the path (without the query string).
    #[serde(default)]
    pub path_regex: Option<String>,
    /// HTTP methods (case-insensitive); empty = any.
    #[serde(default)]
    pub methods: Vec<String>,
    pub kind: ClientKind,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AccessConfig {
    /// Always allowed, no inspection (CIDRs or IPs).
    #[serde(default)]
    pub allow: Vec<String>,
    /// Always blocked.
    #[serde(default)]
    pub deny: Vec<String>,
    /// Always challenged (until they hold a clearance cookie).
    #[serde(default)]
    pub challenge: Vec<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrowdSecConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Local API base URL (http only).
    #[serde(default = "d_crowdsec_url")]
    pub url: String,
    /// Bouncer API key (`cscli bouncers add pattern-guard`). Prefer `api_key_env`.
    #[serde(default)]
    pub api_key: Option<String>,
    /// Environment variable holding the bouncer API key.
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "d_poll")]
    pub poll_secs: u64,
    /// Push the gateway's own bans (prevent mode) to the Local API as alerts with a ban
    /// decision, every `poll_secs`, so CrowdSec's other bouncers enforce them too. Needs
    /// a machine (`cscli machines add pattern-guard --password …`).
    #[serde(default)]
    pub push: bool,
    #[serde(default = "d_crowdsec_machine")]
    pub machine_id: String,
    /// The machine's password. Prefer `password_env`.
    #[serde(default)]
    pub password: Option<String>,
    /// Environment variable holding the machine's password.
    #[serde(default)]
    pub password_env: Option<String>,
}

/// The bouncer key and the machine password are shown as `<redacted>`.
impl std::fmt::Debug for CrowdSecConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted = |s: &Option<String>| s.as_ref().map(|_| "<redacted>");
        f.debug_struct("CrowdSecConfig")
            .field("enabled", &self.enabled)
            .field("url", &self.url)
            .field("api_key", &redacted(&self.api_key))
            .field("api_key_env", &self.api_key_env)
            .field("poll_secs", &self.poll_secs)
            .field("push", &self.push)
            .field("machine_id", &self.machine_id)
            .field("password", &redacted(&self.password))
            .field("password_env", &self.password_env)
            .finish()
    }
}

fn d_crowdsec_machine() -> String {
    "pattern-guard".into()
}

impl Default for CrowdSecConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedKind {
    /// Suricata EVE JSON (`event_type: alert`, `src_ip`, `alert.severity` 1 = highest).
    Suricata,
    /// Wazuh `alerts.json` (`rule.level`, `data.srcip`).
    Wazuh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FeedAction {
    #[default]
    Ban,
    Challenge,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    pub kind: FeedKind,
    pub path: PathBuf,
    /// Suricata: act on alerts with severity ≤ this (1 = highest). Wazuh: rule level ≥ this.
    pub min_severity: Option<u32>,
    #[serde(default = "d_feed_block")]
    pub block_secs: u64,
    #[serde(default)]
    pub action: FeedAction,
}

/// What a matching rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    /// Forward without any further inspection (terminal).
    Allow,
    /// Refuse with 403 (terminal).
    Block,
    /// Proof-of-work challenge unless the client holds a clearance (terminal).
    Challenge,
    /// Slow the request down, then continue (terminal).
    Delay,
    /// Record the match in the decision log and keep evaluating.
    Log,
    /// Skip WAF payload inspection for this request and keep evaluating.
    SkipWaf,
}

/// A header condition: present (optionally matching `regex`) or `absent`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMatch {
    pub name: String,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub absent: bool,
}

/// One custom rule. Every condition that is set must match (AND); unset conditions are ignored.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    /// Path prefix, e.g. `/admin`.
    #[serde(default)]
    pub path: Option<String>,
    /// Regex on the path (without the query string).
    #[serde(default)]
    pub path_regex: Option<String>,
    /// HTTP methods (case-insensitive); empty = any.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Host names; `*.example.com` matches subdomains. Empty = any.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Client IP must be in one of these CIDRs.
    #[serde(default)]
    pub ips: Vec<String>,
    /// Client IP must be in none of these CIDRs.
    #[serde(default)]
    pub not_ips: Vec<String>,
    /// Regex on the User-Agent (missing UA = empty string).
    #[serde(default)]
    pub user_agent_regex: Option<String>,
    /// Regex on the raw query string (missing query = empty string).
    #[serde(default)]
    pub query_regex: Option<String>,
    #[serde(default)]
    pub headers: Vec<HeaderMatch>,
    /// Client country (needs `[geo] database`); empty = any.
    #[serde(default)]
    pub countries: Vec<String>,
    pub action: RuleAction,
}

/// Escalating bans: `threshold` blocks within `window_secs` ban the IP for `ban_secs`,
/// multiplied by `escalation` for every previous ban (capped at `max_ban_secs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanConfig {
    /// `false`: no repeat-offender ban (nor its `would ban` note), and none of the bans
    /// other layers make through this section (near-duplicates, exploit success,
    /// sessions). Trap hits and decoy
    /// touches still ban, for `[traps] ban_secs` with this section's `escalation` and
    /// `max_ban_secs`.
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_ban_threshold")]
    pub threshold: u32,
    #[serde(default = "d_ban_window")]
    pub window_secs: u64,
    #[serde(default = "d_ban_secs")]
    pub ban_secs: u64,
    #[serde(default = "d_ban_escalation")]
    pub escalation: f64,
    #[serde(default = "d_ban_max")]
    pub max_ban_secs: u64,
}

impl Default for BanConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// Honeypot paths (prefixes) that legitimate visitors never request on this site.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrapConfig {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "d_trap_ban")]
    pub ban_secs: u64,
}

impl Default for TrapConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// Requests violating these limits are refused with the matching HTTP status.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Allowed methods (405 otherwise).
    #[serde(default = "d_methods")]
    pub allowed_methods: Vec<String>,
    /// Longest request target, path + query (414 otherwise).
    #[serde(default = "d_max_url")]
    pub max_url_bytes: usize,
    /// Most header fields (431 otherwise).
    #[serde(default = "d_max_headers")]
    pub max_headers: usize,
    /// Largest total of header names + values (431 otherwise).
    #[serde(default = "d_max_header_bytes")]
    pub max_header_bytes: usize,
    /// Most query-string arguments (400 otherwise).
    #[serde(default = "d_max_args")]
    pub max_query_args: usize,
    /// Refuse NUL bytes (raw or `%00`) in the request target (400).
    #[serde(default = "d_true")]
    pub block_null_bytes: bool,
    /// Refuse requests without a Host header (400).
    #[serde(default = "d_true")]
    pub require_host: bool,
    /// Refuse paths ending in these extensions, e.g. `.bak`, `.sql` (403).
    #[serde(default)]
    pub restricted_extensions: Vec<String>,
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// Security headers set on upstream responses when the app hasn't set them itself.
/// An empty string disables a default.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseHeadersConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_nosniff")]
    pub content_type_options: String,
    #[serde(default = "d_frame")]
    pub frame_options: String,
    #[serde(default = "d_referrer")]
    pub referrer_policy: String,
    /// e.g. `max-age=31536000; includeSubDomains` (only when the site is served over HTTPS).
    #[serde(default)]
    pub strict_transport_security: String,
    #[serde(default)]
    pub content_security_policy: String,
    #[serde(default)]
    pub permissions_policy: String,
    #[serde(default)]
    pub cross_origin_opener_policy: String,
    /// Response headers to strip (server fingerprinting).
    #[serde(default = "d_remove_headers")]
    pub remove: Vec<String>,
}

impl Default for ResponseHeadersConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

/// Country access control. `database` is a CSV of `start_ip,end_ip,country_code`
/// (e.g. DB-IP "IP to Country Lite", CC BY 4.0). Relative to this config file.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GeoConfig {
    #[serde(default)]
    pub database: Option<PathBuf>,
    /// ISO 3166-1 alpha-2 codes that are blocked.
    #[serde(default)]
    pub deny_countries: Vec<String>,
    /// Codes that are challenged.
    #[serde(default)]
    pub challenge_countries: Vec<String>,
    /// If non-empty, only these countries are allowed (unknown/private IPs are not blocked).
    #[serde(default)]
    pub allow_countries: Vec<String>,
}

/// Decoys only an attacker touches: a hidden link, a fake internal endpoint and API key in
/// an HTML comment, a honeypot form field and `Disallow:` lines in robots.txt. A touch is
/// a trap hit: it bans the client IP and its account, and challenges its subnet (and,
/// optionally, its fingerprint) for as long. A touch a browser makes for a page (Fetch
/// Metadata) is only logged (see `policy::browser::made_for_a_page`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeceptionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Hex key (≥ 32 hex characters) the decoys are derived from. Empty = derived from the
    /// challenge key (`challenge.secret`, or the random per-process key, which
    /// `[persistence]` then saves). Set it (or `challenge.secret`) when several instances
    /// serve one site.
    #[serde(default)]
    pub secret: String,
    /// Largest uncompressed HTML page or robots.txt rewritten; larger ones are streamed
    /// unchanged.
    #[serde(default = "d_deception_bytes")]
    pub max_body_bytes: usize,
    /// Ban the account too: the `header:` identifiers of `[[operations]]` and
    /// `[[logins]]` (a bearer token, an API key header: credentials a client sends on
    /// purpose). Cookies and cached Basic / Digest / Negotiate / NTLM credentials are never
    /// used, because a browser attaches them by itself, also to a request a third party
    /// makes it send; query, form and JSON identifiers neither, because anyone can name
    /// another person's account in them.
    #[serde(default = "d_true")]
    pub ban_accounts: bool,
    /// Challenge the client's /24 (IPv4) or /64 (IPv6) for the length of the ban.
    #[serde(default = "d_true")]
    pub challenge_subnet: bool,
    /// Challenge every client with the same `client_ip.fingerprint_header` value for the
    /// length of the ban (only when that header came through a trusted proxy). Off by
    /// default: a TLS fingerprint is shared by everyone on the same browser or app build.
    #[serde(default)]
    pub challenge_fingerprint: bool,
}

impl Default for DeceptionConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_deception_bytes() -> usize {
    512 * 1024
}

/// How an enforced Block is answered (prevent mode only; challenges and delays are
/// unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockMode {
    /// Per layer: the 403 block page, 429 + `Retry-After` for rate limits, the protocol and
    /// operation statuses.
    #[default]
    Standard,
    /// One status, body, header set and body length for every block.
    Uniform,
    /// The uniform answer, its body dripped out over `tarpit_secs`.
    Tarpit,
    /// A plausible 200: an empty HTML page, or `{}` / `[]` for other clients.
    FakeSuccess,
    /// Forwarded to `shadow_upstream` (a sandbox); `fake_success` without one.
    Shadow,
}

impl BlockMode {
    /// The name in the config and as `pattern_guard.response_mode` in the decision log.
    pub fn as_str(self) -> &'static str {
        match self {
            BlockMode::Standard => "standard",
            BlockMode::Uniform => "uniform",
            BlockMode::Tarpit => "tarpit",
            BlockMode::FakeSuccess => "fake_success",
            BlockMode::Shadow => "shadow",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockResponseConfig {
    #[serde(default)]
    pub mode: BlockMode,
    /// Layers whose blocks keep the standard answer, e.g. `["rate_limit"]` (a 429 with
    /// `Retry-After` that API clients back off on).
    #[serde(default)]
    pub standard_layers: Vec<String>,
    /// How long a tarpitted answer takes to arrive.
    #[serde(default = "d_tarpit_secs")]
    pub tarpit_secs: f64,
    /// Tarpitted answers in progress at once; beyond it, the uniform answer at once.
    #[serde(default = "d_tarpit_max")]
    pub tarpit_max: u32,
    /// `http://host:port` of a sandbox that answers blocked requests in `shadow` mode.
    #[serde(default)]
    pub shadow_upstream: Option<String>,
    /// Blocked requests at the sandbox at once; beyond it, the standard answer.
    #[serde(default = "d_shadow_max")]
    pub shadow_max: u32,
    /// How long the sandbox may take to answer in full, body included; otherwise
    /// `fake_success`.
    #[serde(default = "d_shadow_timeout_secs")]
    pub shadow_timeout_secs: f64,
    /// Send the client's credentials to the sandbox as they are: `Cookie`,
    /// `Authorization`, the `[[operations]]` / `[[logins]]` identities (headers and query
    /// parameters), the `shadow_strip_headers`, and the bodies of login and operation
    /// requests; and pass the sandbox's `Set-Cookie` on. Off: all of that is removed, and
    /// login and operation requests get `fake_success` without reaching the sandbox, so a
    /// person blocked by mistake never hands their session or password to the honeypot.
    #[serde(default)]
    pub shadow_forward_credentials: bool,
    /// More headers that carry credentials, removed before the sandbox (unless
    /// `shadow_forward_credentials`).
    #[serde(default = "d_shadow_strip_headers")]
    pub shadow_strip_headers: Vec<String>,
}

impl Default for BlockResponseConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_tarpit_secs() -> f64 {
    10.0
}
fn d_tarpit_max() -> u32 {
    256
}
fn d_shadow_max() -> u32 {
    64
}
fn d_shadow_timeout_secs() -> f64 {
    5.0
}
fn d_shadow_strip_headers() -> Vec<String> {
    [
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "private-token",
    ]
    .map(String::from)
    .to_vec()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LeakAction {
    /// Replace the response with a generic 500 page.
    #[default]
    Block,
    /// Pass it through and record it in the decision log.
    Log,
}

/// `[verified_bots]` (see `policy/verified_bots.rs`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedBotsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Built-in providers: google, bing, apple, openai, duckduckgo (default: all).
    #[serde(default = "d_vb_providers")]
    pub providers: Vec<String>,
    /// More crawler operators that publish their addresses.
    #[serde(default)]
    pub custom: Vec<CustomCrawlerConfig>,
    /// How often the ranges are fetched again (3600 to 604800; an hour after a failure).
    #[serde(default = "d_vb_refresh")]
    pub refresh_secs: u64,
    /// What a client that claims a crawler's user agent from outside its ranges gets.
    #[serde(default)]
    pub fake_action: CrawlerAction,
}

impl Default for VerifiedBotsConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_vb_providers() -> Vec<String> {
    ["google", "bing", "apple", "openai", "duckduckgo"]
        .map(String::from)
        .to_vec()
}
fn d_vb_refresh() -> u64 {
    86_400
}

/// `[[verified_bots.custom]]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomCrawlerConfig {
    pub name: String,
    /// User-agent substrings (case-insensitive) that name this crawler.
    pub user_agents: Vec<String>,
    /// Where its ranges are published (JSON like the search engines', or one address or
    /// CIDR per line): https://, or http:// to this machine.
    pub urls: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CrawlerAction {
    /// Record it only.
    Log,
    /// The proof-of-work challenge (a real crawler never claims to be another).
    #[default]
    Challenge,
    Block,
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

/// `[authz]`: decisions without forwarding, for a proxy in front that asks (see
/// `proxy/authz.rs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Its own listener (keep it private: the proxy that asks is its only client).
    #[serde(default = "d_authz_listen")]
    pub listen: SocketAddr,
    /// Without `X-Original-URI`, the request's own path is the original one, without
    /// this prefix (Envoy's `ext_authz` `path_prefix`).
    #[serde(default)]
    pub path_prefix: String,
    /// The status of a challenge (nginx: `error_page 401 = @challenge`).
    #[serde(default = "d_authz_challenge")]
    pub challenge_status: u16,
    /// The status of a block.
    #[serde(default = "d_authz_block")]
    pub block_status: u16,
}

impl Default for AuthzConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_authz_listen() -> SocketAddr {
    "127.0.0.1:9100".parse().unwrap()
}
fn d_authz_challenge() -> u16 {
    401
}
fn d_authz_block() -> u16 {
    403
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

/// `[sessions]`: a client's requests scored as a sequence (see `policy/sessions.rs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// `log` (default): the decision is logged. `block`: in prevent mode the request is
    /// blocked, the IP banned through `[bans]` and the account blocked from every address.
    #[serde(default = "d_exploit_action")]
    pub action: LeakAction,
    /// Stages reached in order (recon, probe, mutation, exploit) that decide (2–4).
    #[serde(default = "d_sessions_block_after")]
    pub block_after: u32,
    /// How long a stage counts.
    #[serde(default = "d_sessions_window")]
    pub window_secs: u64,
    /// With `action = "block"`: also block the session's account (the verified user, or
    /// the `Authorization` / `X-Api-Key` value) for `bans.ban_secs`, from every address.
    #[serde(default = "d_true")]
    pub block_accounts: bool,
    /// Sessions remembered (least recently used evicted).
    #[serde(default = "d_sessions_max")]
    pub max_sessions: usize,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_sessions_block_after() -> u32 {
    3
}
fn d_sessions_window() -> u64 {
    600
}
fn d_sessions_max() -> usize {
    100_000
}

/// `[exploit_detection]`: what the WAF missed, seen in the answer (see
/// `hardening/exploit.rs`). Reads the responses `[response_inspection]` buffers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExploitConfig {
    #[serde(default)]
    pub enabled: bool,
    /// `log` (default): decision log and metrics only. `block`: in prevent mode the answer
    /// is replaced by a generic error page and the client is banned through `[bans]`.
    #[serde(default = "d_exploit_action")]
    pub action: LeakAction,
    /// A request is a probe when the WAF scored one of its values at least this (below
    /// `waf.block_score`), when another layer challenged it (it passed with a clearance),
    /// or when its client had a WAF block within `waf.near_duplicate.window_secs`.
    #[serde(default = "d_log_score")]
    pub probe_score: f64,
    /// Clean answers of a route needed before a probe's answer is compared with them.
    #[serde(default = "d_exploit_min_samples")]
    pub min_samples: u32,
    /// A probe answered with at least `extra_records` more records (`<tr>`, `<li>`, JSON
    /// objects) than the route's most, and 1.5 times as many: flagged.
    #[serde(default = "d_exploit_extra_records")]
    pub extra_records: u32,
    /// A probe answered with this many times the route's largest clean answer (and at
    /// least 1 KiB more): flagged.
    #[serde(default = "d_exploit_size_factor")]
    pub size_factor: f64,
    /// A probe answered this many seconds later than the route's slowest clean answer
    /// (and three times as late): flagged (time-based injection).
    #[serde(default = "d_exploit_slow_secs")]
    pub slow_secs: f64,
    /// Routes whose clean answers are remembered (least recently used evicted).
    #[serde(default = "d_exploit_max_routes")]
    pub max_routes: usize,
    /// Path prefixes never checked (an admin console that shows system files).
    #[serde(default)]
    pub exclude_paths: Vec<String>,
}

impl Default for ExploitConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_exploit_action() -> LeakAction {
    LeakAction::Log
}
fn d_exploit_min_samples() -> u32 {
    5
}
fn d_exploit_extra_records() -> u32 {
    3
}
fn d_exploit_size_factor() -> f64 {
    3.0
}
fn d_exploit_slow_secs() -> f64 {
    2.0
}
fn d_exploit_max_routes() -> usize {
    10_000
}

/// Data-leak inspection of upstream responses (opt-in: it buffers text responses).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseInspectionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Bytes of each response inspected; longer bodies are inspected at the start and
    /// the rest is streamed unchanged.
    #[serde(default = "d_leak_bytes")]
    pub max_bytes: usize,
    /// Content-type prefixes to inspect.
    #[serde(default = "d_leak_types")]
    pub content_types: Vec<String>,
    /// `block` (the default): in prevent mode a leaking answer is replaced by a generic
    /// 500 page, unless `data_leak` is in `detect_layers`. `log`: passed on and logged.
    #[serde(default)]
    pub action: LeakAction,
}

impl Default for ResponseInspectionConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_leak_bytes() -> usize {
    256 * 1024
}
fn d_leak_types() -> Vec<String> {
    [
        "text/html",
        "text/plain",
        "application/json",
        "application/xml",
        "text/xml",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn d_nosniff() -> String {
    "nosniff".into()
}
fn d_frame() -> String {
    "SAMEORIGIN".into()
}
fn d_referrer() -> String {
    "strict-origin-when-cross-origin".into()
}
fn d_remove_headers() -> Vec<String> {
    [
        "server",
        "x-powered-by",
        "x-aspnet-version",
        "x-aspnetmvc-version",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn d_methods() -> Vec<String> {
    ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn d_max_url() -> usize {
    8192
}
fn d_max_headers() -> usize {
    100
}
fn d_max_header_bytes() -> usize {
    32 * 1024
}
fn d_max_args() -> usize {
    512
}

fn d_ban_threshold() -> u32 {
    10
}
fn d_ban_window() -> u64 {
    60
}
fn d_ban_secs() -> u64 {
    600
}
fn d_ban_escalation() -> f64 {
    2.0
}
fn d_ban_max() -> u64 {
    86_400
}
fn d_trap_ban() -> u64 {
    3_600
}

/// What happens when a rate limit is exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LimitAction {
    /// 429 Too Many Requests with Retry-After.
    #[default]
    Block,
    Challenge,
    Delay,
}

/// A token-bucket rate limit: `requests` per `per_secs`, bursts up to `requests`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    /// `ip` (default), `ip_route` (per IP and route template), or `header:<name>`
    /// (e.g. `header:x-api-key`; falls back to the IP when the header is missing).
    #[serde(default = "d_limit_key")]
    pub key: String,
    pub requests: u32,
    pub per_secs: f64,
    #[serde(default)]
    pub action: LimitAction,
}

fn d_limit_key() -> String {
    "ip".into()
}

/// What an operation does when one of its checks fails.
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OperationAction {
    #[default]
    Block,
    Challenge,
    Delay,
    /// Only record the hit in the decision log.
    Log,
}

/// A per-account budget: `requests` per `per_secs`, bursts up to `requests`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountLimit {
    pub requests: u32,
    pub per_secs: f64,
}

/// A business operation such as checkout, a transfer or a payment callback.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationConfig {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    /// Who performs it: `header:<name>`, `cookie:<name>`, `query:<name>`,
    /// `form:<name>` or `json:<dotted.path>`. Values are hashed, never stored.
    #[serde(default)]
    pub account: Option<String>,
    /// Refuse requests that don't carry the account identifier.
    #[serde(default)]
    pub require_account: bool,
    /// Budget per account (falls back to the client IP when there is no account).
    #[serde(default)]
    pub limit: Option<AccountLimit>,
    /// If set, only these sources may call the operation (e.g. a payment provider).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    /// A value that must be unique (e.g. `json:transaction_id`): a second request with
    /// the same value is refused while the first is in flight or after it succeeded.
    #[serde(default)]
    pub unique: Option<String>,
    #[serde(default = "d_unique_ttl")]
    pub unique_ttl_secs: u64,
    #[serde(default)]
    pub action: OperationAction,
}

fn d_unique_ttl() -> u64 {
    86_400
}

/// A login endpoint to protect against brute force and credential stuffing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginConfig {
    pub name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default = "d_login_methods")]
    pub methods: Vec<String>,
    /// Where the user name is: `form:<name>`, `json:<dotted.path>`, `header:<name>`, …
    pub account: String,
    /// Upstream statuses that mean a failed login.
    #[serde(default = "d_failure_statuses")]
    pub failure_statuses: Vec<u16>,
    /// Failed logins per account (from any IP) within `window_secs` before the account
    /// is protected with `action`. 0 disables.
    #[serde(default = "d_max_failures")]
    pub max_failures: u32,
    /// Distinct accounts one IP may try within `window_secs` (credential stuffing).
    /// 0 disables.
    #[serde(default = "d_max_accounts_per_ip")]
    pub max_accounts_per_ip: u32,
    #[serde(default = "d_login_window")]
    pub window_secs: u64,
    #[serde(default = "d_login_action")]
    pub action: OperationAction,
}

fn d_login_methods() -> Vec<String> {
    vec!["POST".into()]
}
fn d_failure_statuses() -> Vec<u16> {
    vec![401, 403]
}
fn d_max_failures() -> u32 {
    5
}
fn d_max_accounts_per_ip() -> u32 {
    10
}
fn d_login_window() -> u64 {
    900
}
fn d_login_action() -> OperationAction {
    OperationAction::Challenge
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

fn d_listen() -> SocketAddr {
    "0.0.0.0:8080".parse().unwrap()
}
fn d_admin() -> Option<SocketAddr> {
    Some("127.0.0.1:9901".parse().unwrap())
}
fn d_max_body() -> usize {
    10 * 1024 * 1024
}
fn d_upstream_timeout() -> u64 {
    30
}
fn d_delay_max() -> f64 {
    5.0
}
fn d_true() -> bool {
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
fn d_block_score() -> f64 {
    7.0
}
fn d_log_score() -> f64 {
    4.0
}
fn d_inspect_body() -> usize {
    128 * 1024
}
fn d_inspect_file() -> usize {
    64 * 1024
}
fn d_difficulty() -> u32 {
    16
}
fn d_ttl() -> u64 {
    3600
}
fn d_crowdsec_url() -> String {
    "http://127.0.0.1:8080".into()
}
fn d_poll() -> u64 {
    10
}
fn d_feed_block() -> u64 {
    3600
}

impl GatewayConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        let s = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut c = Self::from_toml_str(&s)?;
        if let (Some(g), Some(dir)) = (&c.guard_config, path.parent()) {
            if g.is_relative() {
                c.guard_config = Some(dir.join(g));
            }
        }
        if let (Some(g), Some(dir)) = (&c.geo.database, path.parent()) {
            if g.is_relative() {
                c.geo.database = Some(dir.join(g));
            }
        }
        if let (Some(p), Some(dir)) = (&c.persistence.path, path.parent()) {
            if p.is_relative() {
                c.persistence.path = Some(dir.join(p));
            }
        }
        if let (Some(p), Some(dir)) = (&c.api.spec, path.parent()) {
            if p.is_relative() {
                c.api.spec = Some(dir.join(p));
            }
        }
        if let (Some(id), Some(dir)) = (&mut c.identity, path.parent()) {
            crate::identity::resolve_paths(id, dir);
        }
        if let Some(dir) = path.parent() {
            for p in [&mut c.tls.cert, &mut c.tls.key, &mut c.upstream_ca_file]
                .into_iter()
                .flatten()
            {
                if p.is_relative() {
                    *p = dir.join(&*p);
                }
            }
        }
        Ok(c)
    }

    pub fn from_toml_str(s: &str) -> Result<Self, String> {
        let c: Self = toml::from_str(s).map_err(|e| format!("invalid gateway config: {e}"))?;
        c.validate()?;
        Ok(c)
    }

    /// The layers `detect_layers` lists, in prevent mode: in detect mode no layer is
    /// enforced, so none is set apart. Names [`validate`](Self::validate) refuses are
    /// left out.
    pub fn watched_layers(&self) -> crate::proxy::LayerSet {
        if self.mode != Mode::Prevent {
            return crate::proxy::LayerSet::default();
        }
        (self.detect_layers.iter())
            .filter_map(|l| crate::proxy::Layer::from_name(l))
            .filter(|l| l.unwatchable().is_none())
            .fold(crate::proxy::LayerSet::default(), |s, l| s.with(l))
    }

    /// Checks the values serde can't (ranges, URLs, CIDRs). `load` and `from_toml_str`
    /// call it; so does `Compiled::compile`, for configs built or changed in code.
    pub fn validate(&self) -> Result<(), String> {
        let https = self.upstream.starts_with("https://");
        if !https && !self.upstream.starts_with("http://") {
            return Err("upstream must be an http:// or https:// URL".into());
        }
        if self.upstream_http2 && !https {
            return Err(
                "upstream_http2 needs an https:// upstream (HTTP/2 is negotiated in TLS)".into(),
            );
        }
        if self.upstream_http2 && self.websocket.enabled {
            return Err("upstream_http2 and [websocket] don't go together: WebSocket upgrades need HTTP/1.1 to the upstream".into());
        }
        self.upstream
            .parse::<hyper::Uri>()
            .map_err(|e| format!("bad upstream URL: {e}"))?;
        for l in &self.detect_layers {
            let layer = crate::proxy::Layer::from_name(l)
                .ok_or_else(|| format!("detect_layers: unknown layer {l:?}"))?;
            if let Some(why) = layer.unwatchable() {
                return Err(format!("detect_layers: {l:?} can't only watch: {why}"));
            }
        }
        for list in [
            &self.client_ip.trusted_proxies,
            &self.access.allow,
            &self.access.deny,
            &self.access.challenge,
        ] {
            for c in list {
                Cidr::parse(c).ok_or_else(|| format!("bad IP/CIDR {c:?}"))?;
            }
        }
        if !(0.0..=10.0).contains(&self.waf.block_score)
            || self.waf.log_score > self.waf.block_score
        {
            return Err("waf: need 0 ≤ log_score ≤ block_score ≤ 10".into());
        }
        if self.waf.enabled && self.waf.flag_oversize && self.waf.inspect_body_bytes < 1024 {
            return Err(
                "waf.inspect_body_bytes must be at least 1024 with waf.flag_oversize = true \
                 (every larger body would be flagged)"
                    .into(),
            );
        }
        if !(1..=4).contains(&self.waf.paranoia) {
            return Err("waf.paranoia must be 1–4".into());
        }
        if let Some(d) = self.waf.detection_paranoia {
            if !(self.waf.paranoia..=4).contains(&d) {
                return Err("waf.detection_paranoia must be from waf.paranoia to 4".into());
            }
        }
        if self.api.enforce != SpecEnforce::Off {
            if self.api.spec.is_none() {
                return Err("api.enforce needs api.spec".into());
            }
            if self.api.enforce_paths.is_empty()
                || self.api.enforce_paths.iter().any(|p| !p.starts_with('/'))
            {
                return Err("api.enforce needs api.enforce_paths: the path prefixes the spec covers (e.g. [\"/api/\"])".into());
            }
        }
        let vb = &self.verified_bots;
        if vb.enabled && !(3600..=604_800).contains(&vb.refresh_secs) {
            return Err("verified_bots.refresh_secs must be 3600 to 604800".into());
        }
        let a = &self.authz;
        let deny = |s: u16| (400..=599).contains(&s);
        if !deny(a.challenge_status) || !deny(a.block_status) {
            return Err("authz: challenge_status and block_status must be 4xx or 5xx".into());
        }
        if !a.path_prefix.is_empty() && !a.path_prefix.starts_with('/') {
            return Err("authz.path_prefix must start with /".into());
        }
        let t = &self.tls;
        if t.enabled && (t.cert.is_none() || t.key.is_none()) {
            return Err("tls: set cert and key (PEM files)".into());
        }
        if !matches!(t.min_version.as_str(), "1.2" | "1.3") {
            return Err("tls.min_version must be \"1.2\" or \"1.3\"".into());
        }
        let ws = &self.websocket;
        if !(1..=1_000_000).contains(&ws.max_tunnels)
            || ws.paths.iter().any(|p| !p.starts_with('/'))
        {
            return Err(
                "websocket: need max_tunnels 1–1 000 000 and paths that start with /".into(),
            );
        }
        let ss = &self.sessions;
        if !(2..=4).contains(&ss.block_after)
            || ss.window_secs == 0
            || !(1..=10_000_000).contains(&ss.max_sessions)
        {
            return Err(
                "sessions: need block_after 2–4, window_secs ≥ 1, max_sessions 1–10 000 000".into(),
            );
        }
        let x = &self.exploit_detection;
        if x.enabled && !self.response_inspection.enabled {
            return Err("exploit_detection: needs [response_inspection] enabled = true (it reads the answers that buffers; response_inspection.action = \"log\" leaves leaks unblocked)".into());
        }
        if !(0.0..=self.waf.block_score).contains(&x.probe_score)
            || !(1..=1000).contains(&x.min_samples)
            || !(1..=100_000).contains(&x.extra_records)
            || !x.size_factor.is_finite()
            || x.size_factor < 1.5
            || !x.slow_secs.is_finite()
            || x.slow_secs < 0.1
            || !(1..=10_000_000).contains(&x.max_routes)
        {
            return Err("exploit_detection: need 0 ≤ probe_score ≤ waf.block_score, min_samples 1–1000, extra_records 1–100 000, size_factor ≥ 1.5, slow_secs ≥ 0.1, max_routes 1–10 000 000".into());
        }
        let nd = &self.waf.near_duplicate;
        let similarity_ok = nd.similarity > 0.0 && nd.similarity <= 1.0;
        if !similarity_ok
            || !(0.0..=self.waf.block_score).contains(&nd.min_score)
            || nd.window_secs == 0
            || !(1..=64).contains(&nd.remember)
            || !(1..=10_000_000).contains(&nd.max_clients)
            || nd.ban_after > 1000
        {
            return Err("waf.near_duplicate: need 0 < similarity ≤ 1, 0 ≤ min_score ≤ waf.block_score, window_secs ≥ 1, remember 1–64, max_clients 1–10 000 000, ban_after ≤ 1000".into());
        }
        if self.bans.threshold == 0
            || self.bans.escalation < 1.0
            || !self.bans.escalation.is_finite()
        {
            return Err("bans: need threshold ≥ 1 and escalation ≥ 1".into());
        }
        if self.limits.decision_log_queue_bytes < MIN_LOG_QUEUE_BYTES {
            return Err(format!(
                "limits.decision_log_queue_bytes must be at least {MIN_LOG_QUEUE_BYTES}"
            ));
        }
        if self.limits.body_read_timeout_secs == 0 {
            return Err("limits.body_read_timeout_secs must be at least 1".into());
        }
        if self.limits.write_timeout_secs > MAX_WRITE_TIMEOUT_SECS {
            return Err(format!(
                "limits.write_timeout_secs must be at most {MAX_WRITE_TIMEOUT_SECS} (0 = never)"
            ));
        }
        if self.limits.max_bans == 0 || self.limits.max_intel_entries_per_source == 0 {
            return Err(
                "limits.max_bans and limits.max_intel_entries_per_source must be at least 1".into(),
            );
        }
        if self.limits.shutdown_grace_secs > MAX_SHUTDOWN_GRACE_SECS {
            return Err(format!(
                "limits.shutdown_grace_secs must be at most {MAX_SHUTDOWN_GRACE_SECS}"
            ));
        }
        let p = &self.persistence;
        if p.path
            .as_ref()
            .is_some_and(|f| f.file_name().is_none() || f.to_string_lossy().ends_with('/'))
        {
            return Err("persistence.path must name a file".into());
        }
        if p.interval_secs != 0 && p.interval_secs < MIN_PERSIST_INTERVAL_SECS {
            return Err(format!(
                "persistence.interval_secs must be 0 (save at shutdown only) or at least {MIN_PERSIST_INTERVAL_SECS}"
            ));
        }
        if !(1..=3650).contains(&self.api.zombie_after_days) || self.api.learn_requests == 0 {
            return Err(
                "api: zombie_after_days must be 1 to 3650 and learn_requests at least 1".into(),
            );
        }
        if !(1..=crate::observability::inventory::MAX_CONFIRM_CLIENTS)
            .contains(&self.api.confirm_clients)
        {
            return Err(format!(
                "api.confirm_clients must be 1 to {}",
                crate::observability::inventory::MAX_CONFIRM_CLIENTS
            ));
        }
        if self.api.classify_one_in > 1_000_000 {
            return Err("api.classify_one_in must be 0 (off) to 1000000".into());
        }
        if self.challenge.difficulty > 28 {
            return Err(
                "challenge.difficulty above 28 bits would take minutes in a browser".into(),
            );
        }
        if !self.challenge.secret.is_empty() && self.challenge.secret.len() < 32 {
            return Err("challenge.secret must be at least 32 hex characters".into());
        }
        self.validate_origin_auth()?;
        let d = &self.deception;
        // an odd length would not decode, and the decoys would quietly use the challenge key
        if !d.secret.is_empty()
            && (d.secret.len() < 32
                || d.secret.len() % 2 != 0
                || !d.secret.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(
                "deception.secret must be at least 32 hex characters (an even number)".into(),
            );
        }
        if d.max_body_bytes < 1024 {
            return Err("deception.max_body_bytes must be at least 1024".into());
        }
        let b = &self.block_response;
        for l in &b.standard_layers {
            let ok = (crate::proxy::Layer::ALL.iter()).any(|x| {
                x.as_str() == l
                    && !matches!(
                        x,
                        crate::proxy::Layer::DataLeak | crate::proxy::Layer::Exploit
                    )
            });
            if !ok {
                return Err(format!(
                    "block_response.standard_layers: unknown layer {l:?}"
                ));
            }
        }
        let tarpit_ok = b.tarpit_secs > 0.0 && b.tarpit_secs <= 300.0; // NaN is not ok
        if !tarpit_ok {
            return Err("block_response.tarpit_secs must be above 0 and at most 300".into());
        }
        if b.tarpit_max == 0 {
            return Err("block_response.tarpit_max must be at least 1".into());
        }
        if b.shadow_max == 0 {
            return Err("block_response.shadow_max must be at least 1".into());
        }
        let shadow_ok = b.shadow_timeout_secs > 0.0 && b.shadow_timeout_secs <= 60.0; // not NaN
        if !shadow_ok {
            return Err("block_response.shadow_timeout_secs must be above 0 and at most 60".into());
        }
        if let Some(h) = (b.shadow_strip_headers.iter())
            .find(|h| hyper::header::HeaderName::from_bytes(h.as_bytes()).is_err())
        {
            return Err(format!(
                "block_response.shadow_strip_headers: {h:?} is not a header name"
            ));
        }
        if let Some(u) = &b.shadow_upstream {
            let uri = (u
                .starts_with("http://")
                .then(|| u.parse::<hyper::Uri>().ok()))
            .flatten()
            .filter(|u| u.authority().is_some());
            if uri.is_none() {
                return Err(
                    "block_response.shadow_upstream must be an http://host:port URL".into(),
                );
            }
        }
        if let Some(id) = &self.identity {
            if id.leeway_secs > crate::identity::MAX_LEEWAY_SECS {
                return Err(format!(
                    "identity.leeway_secs must be at most {}",
                    crate::identity::MAX_LEEWAY_SECS
                ));
            }
            if id.user_claim.trim().is_empty() {
                return Err("identity.user_claim must name a claim".into());
            }
            if id.hs256_secret.is_none()
                && id.hs256_secret_env.is_none()
                && id.key_files.is_empty()
                && id.jwks_url.is_none()
            {
                return Err("identity: set hs256_secret_env (or hs256_secret), key_files or jwks_url: without a key no token can be verified".into());
            }
        }
        let b = &self.bola;
        if !(60..=86_400).contains(&b.window_secs) {
            return Err("bola.window_secs must be between 60 and 86400".into());
        }
        let max = crate::policy::bola::MAX_THRESHOLD;
        if [b.unowned, b.distinct, b.sequential, b.not_found]
            .iter()
            .any(|&v| v > max)
        {
            return Err(format!("bola: thresholds must be at most {max}"));
        }
        if b.sequential > crate::policy::bola::store::BLOCK_IDS {
            return Err(format!(
                "bola.sequential must be at most {} (the ids in a block)",
                crate::policy::bola::store::BLOCK_IDS
            ));
        }
        if !(1.0..=100.0).contains(&b.factor) {
            return Err("bola.factor must be between 1 and 100".into());
        }
        if b.shared_after > 4 {
            return Err("bola.shared_after must be at most 4 (0 = never shared)".into());
        }
        if !(1..=1_000_000).contains(&b.max_users) {
            return Err("bola.max_users must be between 1 and 1000000".into());
        }
        if !(16..=4_096).contains(&b.max_ids_per_user) {
            return Err("bola.max_ids_per_user must be between 16 and 4096".into());
        }
        if b.max_response_bytes > 16 * 1024 * 1024 {
            return Err("bola.max_response_bytes must be at most 16 MiB (16777216)".into());
        }
        if b.enabled && !b.endpoints.is_empty() && self.identity.is_none() {
            return Err("bola: needs [identity]: only a verified user can be judged".into());
        }
        if self.crowdsec.push && !self.crowdsec.enabled {
            return Err("crowdsec.push needs crowdsec.enabled".into());
        }
        if self.crowdsec.enabled {
            if !self.crowdsec.url.starts_with("http://") {
                return Err("crowdsec.url must be http:// (local API)".into());
            }
            if self.crowdsec.api_key.is_none() && self.crowdsec.api_key_env.is_none() {
                return Err("crowdsec: set api_key_env (or api_key)".into());
            }
            if self.crowdsec.push
                && self.crowdsec.password.is_none()
                && self.crowdsec.password_env.is_none()
            {
                return Err("crowdsec.push: set password_env (or password) of the machine".into());
            }
            if self.crowdsec.push && self.crowdsec.machine_id.trim().is_empty() {
                return Err("crowdsec.machine_id must not be empty".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_config() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://127.0.0.1:3000\"\n").unwrap();
        assert_eq!(c.mode, Mode::Prevent);
        assert!(c.waf.enabled);
        assert_eq!(c.challenge.difficulty, 16);
    }

    #[test]
    fn rejects_bad_values() {
        // https:// upstreams are fine; other schemes aren't; HTTP/2 needs TLS and no WebSocket
        assert!(GatewayConfig::from_toml_str("upstream = \"https://x\"\n").is_ok());
        assert!(GatewayConfig::from_toml_str("upstream = \"ftp://x\"\n").is_err());
        assert!(
            GatewayConfig::from_toml_str("upstream = \"http://x\"\nupstream_http2 = true\n")
                .unwrap_err()
                .contains("https")
        );
        assert!(
            GatewayConfig::from_toml_str(
                "upstream = \"https://x\"\nupstream_http2 = true\n[websocket]\nenabled = true\n"
            )
            .unwrap_err()
            .contains("websocket")
        );
        assert!(
            GatewayConfig::from_toml_str("upstream = \"https://x\"\nupstream_http2 = true\n")
                .is_ok()
        );
        assert!(
            GatewayConfig::from_toml_str("upstream = \"http://x\"\nmode = \"magic\"\n").is_err()
        );
        assert!(
            GatewayConfig::from_toml_str("upstream = \"http://x\"\n[access]\ndeny = [\"nope\"]\n")
                .is_err()
        );
        assert!(GatewayConfig::from_toml_str("upstream = \"http://x\"\ntypo = 1\n").is_err());
        assert!(
            GatewayConfig::from_toml_str("upstream = \"http://x\"\n[crowdsec]\nenabled = true\n")
                .is_err()
        );
    }

    #[test]
    fn detect_layers_names_every_watchable_layer_and_refuses_the_rest() {
        use crate::proxy::{Layer, LayerSet};
        let parse = |mode: &str, list: &str| {
            GatewayConfig::from_toml_str(&format!(
                "upstream = \"http://x\"\nmode = \"{mode}\"\ndetect_layers = [{list}]\n"
            ))
        };
        // absent: empty, nothing set apart
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert!(c.detect_layers.is_empty() && c.watched_layers().is_empty());
        // every layer of the contract that can only watch, each alone and all together
        let watchable = [
            "deny_list",
            "protocol",
            "rule",
            "geo",
            "rate_limit",
            "operation",
            "challenge_list",
            "waf",
            "behaviour",
            "data_leak",
            "bola",
        ];
        for name in watchable {
            let c = parse("prevent", &format!("{name:?}")).unwrap();
            let l = Layer::from_name(name).unwrap();
            assert_eq!(c.watched_layers(), LayerSet::default().with(l), "{name}");
        }
        let all = watchable.map(|n| format!("{n:?}")).join(", ");
        let c = parse("prevent", &all).unwrap();
        assert_eq!(c.watched_layers().iter().count(), watchable.len());
        // detect mode: accepted and validated, and changes nothing
        let c = parse("detect", &all).unwrap();
        assert!(c.watched_layers().is_empty());
        assert!(parse("detect", "\"wafs\"").is_err());
        // unknown names, and the layers that can't only watch, are refused, naming the key
        for bad in ["wafs", "WAF", "rate-limit", "", "ml"] {
            let e = parse("prevent", &format!("{bad:?}")).unwrap_err();
            assert!(
                e.contains("detect_layers") && e.contains("unknown layer"),
                "{bad}: {e}"
            );
        }
        for (name, hint) in [
            ("trap", "mode = \"detect\""),
            ("reputation", "[crowdsec] push"),
            ("exploit", "[exploit_detection] action"),
            ("session", "[sessions] action"),
            ("crawler", "[verified_bots] fake_action"),
            ("api", "[api] enforce"),
        ] {
            let e = parse("prevent", &format!("\"waf\", {name:?}")).unwrap_err();
            assert!(
                e.contains("detect_layers") && e.contains(name) && e.contains(hint),
                "{name}: {e}"
            );
        }
        assert!(
            parse("prevent", "\"waf\", \"waf\"").is_ok(),
            "a repeat is harmless"
        );
        assert!(
            GatewayConfig::from_toml_str("upstream = \"http://x\"\ndetect_layers = \"waf\"\n")
                .is_err(),
            "a list"
        );
    }

    #[test]
    fn deception_keys() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        let d = &c.deception;
        assert!(!d.enabled && d.ban_accounts && d.challenge_subnet && !d.challenge_fingerprint);
        assert_eq!(d.max_body_bytes, 512 * 1024);
        let bad = |t: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n{t}\n")).is_err()
        };
        assert!(bad("[deception]\nsecret = \"abc\""));
        assert!(bad(
            "[deception]\nsecret = \"00112233445566778899aabbccddeeff0\""
        ));
        assert!(bad(
            "[deception]\nsecret = \"zz112233445566778899aabbccddeeff\""
        ));
        assert!(!bad(
            "[deception]\nsecret = \"00112233445566778899aabbccddeeff\""
        ));
        assert!(bad("[deception]\nmax_body_bytes = 10"));
        assert!(bad("[deception]\nban_secs = 10"), "unknown key");
    }

    #[test]
    fn block_response_keys() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert_eq!(c.block_response.mode, BlockMode::Standard);
        assert_eq!(c.block_response.tarpit_max, 256);
        let bad = |t: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n{t}\n")).is_err()
        };
        assert!(bad("[block_response]\nmode = \"silent\""));
        assert!(bad("[block_response]\nstandard_layers = [\"ratelimit\"]"));
        assert!(bad("[block_response]\nstandard_layers = [\"data_leak\"]"));
        assert!(!bad(
            "[block_response]\nstandard_layers = [\"rate_limit\", \"operation\"]"
        ));
        assert!(bad("[block_response]\ntarpit_secs = 0.0"));
        assert!(bad("[block_response]\ntarpit_secs = 301.0"));
        assert!(
            !bad("[block_response]\ntarpit_secs = 5"),
            "a whole number is fine"
        );
        assert!(bad("[block_response]\ntarpit_max = 0"));
        assert_eq!(c.block_response.shadow_max, 64);
        assert_eq!(c.block_response.shadow_timeout_secs, 5.0);
        assert!(!c.block_response.shadow_forward_credentials);
        assert!(
            c.block_response
                .shadow_strip_headers
                .contains(&"x-api-key".to_string())
        );
        assert!(bad(
            "[block_response]\nshadow_strip_headers = [\"x api key\"]"
        ));
        assert!(!bad(
            "[block_response]\nshadow_strip_headers = [\"X-Session\"]"
        ));
        assert!(bad("[block_response]\nshadow_max = 0"));
        assert!(bad("[block_response]\nshadow_timeout_secs = 0"));
        assert!(bad("[block_response]\nshadow_timeout_secs = 61"));
        assert!(bad("[block_response]\nshadow_timeout_secs = nan"));
        assert!(!bad(
            "[block_response]\nshadow_max = 1\nshadow_timeout_secs = 0.5\nshadow_forward_credentials = true"
        ));
        assert!(bad(
            "[block_response]\nshadow_upstream = \"https://sandbox\""
        ));
        assert!(bad("[block_response]\nshadow_upstream = \"http://\""));
        assert!(!bad(
            "[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://127.0.0.1:9000\""
        ));
    }

    #[test]
    fn origin_auth_validation() {
        let base = "upstream = \"http://127.0.0.1:1\"\n[origin_auth]\nenabled = true\n";
        let ok = format!("{base}secret_env = \"ORIGIN_SECRET\"");
        assert!(GatewayConfig::from_toml_str(&ok).is_ok());
        for (extra, why) in [
            ("", "set secret_env"),
            ("secret = \"short\"", "at least 32"),
            (
                "secret = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
                "too simple",
            ),
            (
                "secret = \"0123456789abcdef 0123456789abcdef\"",
                "visible ASCII",
            ),
            ("secret_env = \"X\"\nheader = \"expect\"", "reserved"),
            (
                "secret_env = \"X\"\nheader = \"content-encoding\"",
                "reserved",
            ),
            (
                "secret_env = \"X\"\nheader = \"X-Forwarded-Proto\"",
                "reserved",
            ),
            (
                "secret_env = \"X\"\nheader = \"accept-encoding\"",
                "reserved",
            ),
            (
                "secret = \"0123456789abcdef0123456789abcdef\"\nsecret_env = \"X\"",
                "not both",
            ),
            ("secret_env = \"X\"\nheader = \"authorization\"", "reserved"),
            (
                "secret_env = \"X\"\nheader = \"x-pattern-guard-auth\"",
                "reserved",
            ),
            (
                "secret_env = \"X\"\nheader = \"bad header\"",
                "not a header name",
            ),
        ] {
            let e = GatewayConfig::from_toml_str(&format!("{base}{extra}")).unwrap_err();
            assert!(e.contains(why), "{extra}: {e}");
        }
        // the secret never shows in debug output
        let inline = format!("{base}secret = \"3f9a1c07e2b84d56a0c9e1f27b3d8a64\"");
        let c = GatewayConfig::from_toml_str(&inline).unwrap();
        let shown = format!("{:?}", c.origin_auth);
        assert!(
            !shown.contains("3f9a1c07") && shown.contains("<redacted>"),
            "{shown}"
        );
        // off by default, and nothing is checked then
        let off = "upstream = \"http://127.0.0.1:1\"\n[origin_auth]\nheader = \"cookie\"\n";
        assert!(
            !GatewayConfig::from_toml_str(off)
                .unwrap()
                .origin_auth
                .enabled
        );
    }

    #[test]
    fn tls_keys() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert!(!c.tls.enabled && c.tls.http2 && c.tls.ja4 && c.tls.min_version == "1.2");
        let bad = |t: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[tls]\n{t}\n")).is_err()
        };
        assert!(bad("enabled = true"), "needs cert and key");
        assert!(bad("min_version = \"1.1\""));
        assert!(bad("ciphers = []"), "unknown key");
        assert!(!bad(
            "enabled = true\ncert = \"c.pem\"\nkey = \"k.pem\"\nmin_version = \"1.3\""
        ));
        // paths are resolved next to the config file
        let dir = std::env::temp_dir().join(format!("pg-tlscfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("gw.toml");
        std::fs::write(&file, "upstream = \"http://x\"\n[tls]\nenabled = true\ncert = \"c.pem\"\nkey = \"/abs/k.pem\"\n").unwrap();
        let c = GatewayConfig::load(&file).unwrap();
        assert_eq!(c.tls.cert.unwrap(), dir.join("c.pem"));
        assert_eq!(c.tls.key.unwrap(), PathBuf::from("/abs/k.pem"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn waf_paranoia() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert_eq!(c.waf.inspect_limits().paranoia, 1);
        let p2 = GatewayConfig::from_toml_str("upstream = \"http://x\"\n[waf]\nparanoia = 2\n");
        assert_eq!(p2.unwrap().waf.inspect_limits().paranoia, 2);
        for bad in ["0", "5"] {
            let t = format!("upstream = \"http://x\"\n[waf]\nparanoia = {bad}\n");
            assert!(GatewayConfig::from_toml_str(&t).is_err(), "{bad}");
        }
    }

    #[test]
    fn waf_inspection_limits() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        let l = c.waf.inspect_limits();
        assert_eq!(
            (
                l.max_body_len,
                l.max_value_len,
                l.max_file_len,
                l.flag_oversize
            ),
            (131072, 131072, 65536, true)
        );
        // a body inspected up to 1 MiB may be one value of 1 MiB; files keep their budget
        let big = "upstream = \"http://x\"\n[waf]\ninspect_body_bytes = 1048576\n";
        let l = GatewayConfig::from_toml_str(&format!("{big}flag_oversize = false\n"))
            .unwrap()
            .waf
            .inspect_limits();
        assert_eq!(
            (
                l.max_body_len,
                l.max_value_len,
                l.max_file_len,
                l.flag_oversize
            ),
            (1 << 20, 1 << 20, 65536, false)
        );
        let l = GatewayConfig::from_toml_str(&format!("{big}inspect_file_bytes = 4096\n"))
            .unwrap()
            .waf
            .inspect_limits();
        assert_eq!((l.max_body_len, l.max_file_len), (1 << 20, 4096));
        // a tiny budget would flag nearly every body
        let tiny = "upstream = \"http://x\"\n[waf]\ninspect_body_bytes = 100\n";
        let e = GatewayConfig::from_toml_str(tiny).unwrap_err();
        assert!(e.contains("waf.inspect_body_bytes"), "{e}");
        assert!(GatewayConfig::from_toml_str(&format!("{tiny}flag_oversize = false\n")).is_ok());
    }

    #[test]
    fn websocket_keys() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert!(!c.websocket.enabled && c.websocket.paths.is_empty());
        assert_eq!(c.websocket.max_tunnels, 10_000);
        let bad = |t: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[websocket]\n{t}\n"))
                .is_err()
        };
        assert!(bad("max_tunnels = 0") && bad("paths = [\"ws\"]") && bad("x = 1"));
        assert!(!bad("enabled = true\npaths = [\"/ws\", \"/socket.io/\"]"));
    }

    #[test]
    fn sessions_keys() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        let s = &c.sessions;
        assert!(!s.enabled && s.action == LeakAction::Log && s.block_accounts);
        assert_eq!(
            (s.block_after, s.window_secs, s.max_sessions),
            (3, 600, 100_000)
        );
        let bad = |t: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[sessions]\n{t}\n"))
                .is_err()
        };
        for t in [
            "block_after = 1",
            "block_after = 5",
            "window_secs = 0",
            "max_sessions = 0",
            "x = 1",
        ] {
            assert!(bad(t), "{t}");
        }
        assert!(!bad("enabled = true\naction = \"block\"\nblock_after = 2"));
    }

    #[test]
    fn exploit_detection_keys() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        let x = &c.exploit_detection;
        assert!(!x.enabled && x.action == LeakAction::Log);
        assert_eq!(
            (x.probe_score, x.min_samples, x.extra_records, x.size_factor),
            (4.0, 5, 3, 3.0)
        );
        let toml = |t: &str| {
            GatewayConfig::from_toml_str(&format!(
                "upstream = \"http://x\"\n[response_inspection]\nenabled = true\n[exploit_detection]\nenabled = true\n{t}\n"
            ))
        };
        assert!(toml("action = \"block\"").is_ok());
        for bad in [
            "probe_score = 8.0",
            "min_samples = 0",
            "extra_records = 0",
            "size_factor = 1.0",
            "slow_secs = 0.0",
            "max_routes = 0",
            "action = \"challenge\"",
            "typo = 1",
        ] {
            assert!(toml(bad).is_err(), "{bad}");
        }
        let e = GatewayConfig::from_toml_str(
            "upstream = \"http://x\"\n[exploit_detection]\nenabled = true\n",
        )
        .unwrap_err();
        assert!(e.contains("response_inspection"), "{e}");
    }

    #[test]
    fn near_duplicate_defaults_and_bounds() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        let nd = &c.waf.near_duplicate;
        assert!(
            nd.enabled,
            "on by default: it only acts on clients with a WAF block"
        );
        assert_eq!(
            (nd.similarity, nd.min_score, nd.ban_after, nd.window_secs),
            (0.5, 4.0, 5, 600)
        );
        assert_eq!((nd.remember, nd.max_clients), (8, 10_000));
        let bad = |l: &str| {
            GatewayConfig::from_toml_str(&format!(
                "upstream = \"http://x\"\n[waf.near_duplicate]\n{l}\n"
            ))
            .is_err()
        };
        for l in [
            "similarity = 0.0",
            "similarity = 1.5",
            "min_score = 8.0",
            "window_secs = 0",
            "remember = 0",
            "remember = 65",
            "max_clients = 0",
            "ban_after = 5000",
            "typo = 1",
        ] {
            assert!(bad(l), "{l}");
        }
        assert!(!bad("enabled = false\nban_after = 0\nsimilarity = 1.0"));
    }

    #[test]
    fn limits() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert_eq!(c.limits.decision_log_queue_bytes, 16 * 1024 * 1024);
        let bad = |l: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[limits]\n{l}\n"))
                .is_err()
        };
        assert!(bad("decision_log_queue_bytes = 1000"));
        assert!(!bad("decision_log_queue_bytes = 65536"));
        assert_eq!(
            (c.limits.max_bans, c.limits.max_intel_entries_per_source),
            (100_000, 500_000)
        );
        assert!(bad("max_bans = 0"));
        assert!(bad("max_intel_entries_per_source = 0"));
        assert_eq!(
            (
                c.limits.body_read_timeout_secs,
                c.limits.body_min_bytes_per_sec,
                c.limits.max_buffered_body_bytes
            ),
            (30, 1024, 256 * 1024 * 1024)
        );
        assert!(bad("body_read_timeout_secs = 0"));
        assert_eq!(c.limits.max_requests_in_flight_per_ip, 256);
        assert!(!bad("max_requests_in_flight_per_ip = 0"));
        assert!(!bad(
            "body_min_bytes_per_sec = 0\nmax_buffered_body_bytes = 0"
        ));
        assert_eq!(c.limits.shutdown_grace_secs, 7);
        assert!(!bad("shutdown_grace_secs = 0"));
        assert!(bad("shutdown_grace_secs = 3601"));
        assert_eq!(c.limits.write_timeout_secs, 60);
        assert!(!bad("write_timeout_secs = 0"), "0 = never");
        assert!(!bad("write_timeout_secs = 86400"));
        assert!(bad("write_timeout_secs = 86401"));
    }

    #[test]
    fn response_budget() {
        let cfg = |extra: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n{extra}\n")).unwrap()
        };
        let c = cfg("");
        assert_eq!(c.limits.max_buffered_response_bytes, 256 * 1024 * 1024);
        assert_eq!(c.response_budget(), Some(256 * 1024 * 1024));
        assert_eq!(
            cfg("[limits]\nmax_buffered_response_bytes = 0").response_budget(),
            None
        );
        // never below what one answer is read ahead for, by the sections that are on
        let small = "[limits]\nmax_buffered_response_bytes = 6000\n";
        assert_eq!(cfg(small).response_budget(), Some(6000));
        let leaks = format!("{small}[response_inspection]\nenabled = true\nmax_bytes = 9000\n");
        assert_eq!(cfg(&leaks).response_budget(), Some(9000));
        let tiny = format!("{small}[response_inspection]\nenabled = true\nmax_bytes = 10\n");
        assert_eq!(
            cfg(&tiny).response_budget(),
            Some(6000),
            "max_bytes is ≥ 1024"
        );
        let decoys = format!("{small}[deception]\nenabled = true\n");
        assert_eq!(cfg(&decoys).response_budget(), Some(512 * 1024));
    }

    #[test]
    fn persistence() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert_eq!(
            (c.persistence.path, c.persistence.interval_secs),
            (None, 300)
        );
        let cfg = |s: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[persistence]\n{s}\n"))
        };
        assert!(cfg("path = \"/var/lib/pattern-guard/state.json\"").is_ok());
        assert!(cfg("path = \"state.json\"\ninterval_secs = 0").is_ok());
        assert!(cfg("path = \"/var/lib/pattern-guard/\"").is_err());
        assert!(cfg("path = \"/\"").is_err());
        assert!(cfg("interval_secs = 5").is_err());
        assert!(cfg("pth = \"x\"").is_err(), "unknown keys are refused");
        // relative to the config file
        let dir = std::env::temp_dir().join(format!("pg-cfg-persist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("gateway.toml");
        std::fs::write(
            &file,
            "upstream = \"http://x\"\n[persistence]\npath = \"state.json\"\n",
        )
        .unwrap();
        let c = GatewayConfig::load(&file).unwrap();
        assert_eq!(c.persistence.path, Some(dir.join("state.json")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api() {
        let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
        assert_eq!(
            (c.api.spec, c.api.zombie_after_days, c.api.learn_requests),
            (None, 30, 100)
        );
        let cfg = |s: &str| {
            GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[api]\n{s}\n"))
        };
        assert!(cfg("spec = \"openapi.yaml\"\nzombie_after_days = 7").is_ok());
        assert!(cfg("zombie_after_days = 0").is_err());
        assert!(cfg("learn_requests = 0").is_err());
        assert_eq!(cfg("").unwrap().api.confirm_clients, 3);
        assert!(cfg("confirm_clients = 1").is_ok());
        assert!(cfg("confirm_clients = 0").is_err());
        assert!(cfg("confirm_clients = 17").is_err());
        assert_eq!(cfg("").unwrap().api.classify_one_in, 10);
        assert!(cfg("classify_one_in = 0").is_ok());
        assert!(cfg("classify_one_in = 1000001").is_err());
        assert!(c.log.mask, "masking is on by default");
        assert!(cfg("specs = \"x\"").is_err(), "unknown keys are refused");
        let dir = std::env::temp_dir().join(format!("pg-cfg-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("gateway.toml");
        std::fs::write(
            &file,
            "upstream = \"http://x\"\n[api]\nspec = \"openapi.json\"\n",
        )
        .unwrap();
        let c = GatewayConfig::load(&file).unwrap();
        assert_eq!(c.api.spec, Some(dir.join("openapi.json")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
