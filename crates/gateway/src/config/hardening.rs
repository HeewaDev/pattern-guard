//! Hardening: `[response_headers]`, `[deception]`, `[block_response]`,
//! `[response_inspection]`, `[exploit_detection]`, `[sessions]`, `[origin_auth]`,
//! `[challenge]` and `[geo]`.

use std::path::PathBuf;

use serde::Deserialize;

use super::core::d_true;
use super::waf::d_log_score;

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

/// See docs/gateway/hardening.md#origin-authentication.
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

fn d_origin_header() -> String {
    "x-origin-auth".into()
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

fn d_difficulty() -> u32 {
    16
}
fn d_ttl() -> u64 {
    3600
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
