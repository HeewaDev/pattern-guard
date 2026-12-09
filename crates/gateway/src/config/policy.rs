//! The request policy: `[[rules]]`, `[[rate_limits]]`, `[[operations]]`, `[[logins]]`,
//! `[bans]`, `[traps]`, `[protocol]`, `[access]` and `[clients]`.

use serde::Deserialize;

use super::core::d_true;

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

/// `[clients]`: the kind of client of each route (see docs/gateway/decisions.md#client-kinds).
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
