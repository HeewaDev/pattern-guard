//! The API sections: `[api]` (discovery, the OpenAPI spec and its enforcement),
//! `[identity]`, `[bola]` and `[authz]`.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use super::core::d_true;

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
