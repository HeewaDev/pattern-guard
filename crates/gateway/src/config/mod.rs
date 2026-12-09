//! `gateway.toml`. See docs/gateway/README.md.
//!
//! [`GatewayConfig`] is the whole file: its top-level keys, `load` and the limits
//! constants are here. Each group of sections has a file with its types and defaults
//! (`core`, `waf`, `policy`, `api`, `intel`, `hardening`); `validate/` checks what serde
//! can't.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

mod api;
mod core;
mod hardening;
mod intel;
mod policy;
#[cfg(test)]
mod tests;
mod validate;
mod waf;

pub use self::core::{
    AdminConfig, ClientIpConfig, LimitsConfig, LogConfig, PersistenceConfig, TlsConfig,
    WebSocketConfig,
};
use self::core::{d_admin, d_delay_max, d_listen, d_max_body, d_true, d_upstream_timeout};
pub use api::{
    ApiConfig, AuthzConfig, BolaAction, BolaConfig, BolaEndpointConfig, IdentityConfig,
    Sensitivity, SpecEnforce,
};
pub use hardening::{
    BlockMode, BlockResponseConfig, ChallengeConfig, DeceptionConfig, ExploitConfig, GeoConfig,
    LeakAction, OriginAuthConfig, ResponseHeadersConfig, ResponseInspectionConfig, SessionsConfig,
};
pub use intel::{
    CrawlerAction, CrowdSecConfig, CustomCrawlerConfig, FeedAction, FeedConfig, FeedKind,
    VerifiedBotsConfig,
};
pub use policy::{
    AccessConfig, AccountLimit, BanConfig, ClientKind, ClientRouteConfig, ClientsConfig,
    HeaderMatch, LimitAction, LoginConfig, OperationAction, OperationConfig, ProtocolConfig,
    RateLimitConfig, RuleAction, RuleConfig, TrapConfig,
};
pub use waf::{NearDuplicateConfig, WafConfig, WafExclusionConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Log what each layer would do and enforce none of it (shadow mode). Not a
    /// pass-through: requests the gateway can't take in are still refused before any
    /// layer runs (a body over `max_body_bytes` gets 413, a slow one 408, one over the
    /// body budget 503, broken framing 400, `[limits]` 429 or a dropped connection),
    /// response and forwarded headers are still rewritten (`[response_headers]`,
    /// `forward_scores`), trap and decoy hits still record bans, and `[deception]` still
    /// injects decoys. See docs/gateway/decisions.md#what-detect-mode-still-does.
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
    /// docs/gateway/decisions.md#watching-some-layers.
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
    /// can't solve (see docs/gateway/decisions.md#client-kinds).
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
    /// Custom firewall rules, evaluated in order (see docs/gateway/rules.md#custom-rules).
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// Rate limits per route and key (see docs/gateway/rules.md#rate-limits).
    #[serde(default)]
    pub rate_limits: Vec<RateLimitConfig>,
    /// Business operations: per-account limits, allowed sources, replay protection
    /// (see docs/gateway/rules.md#business-operations).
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
    /// restarts (see docs/gateway/lifecycle.md#persistence).
    #[serde(default)]
    pub persistence: PersistenceConfig,
    /// Decoys in HTML pages and robots.txt; touching one bans the client (see
    /// docs/gateway/bans-and-deception.md#deception).
    #[serde(default)]
    pub deception: DeceptionConfig,
    /// How an enforced block is answered (see docs/gateway/decisions.md#block-responses).
    #[serde(default)]
    pub block_response: BlockResponseConfig,
    /// API discovery against the application's OpenAPI description (see
    /// docs/gateway/api-and-intel.md#api-discovery).
    #[serde(default)]
    pub api: ApiConfig,
    /// Verified user identity from a JWT (see docs/gateway/identity.md#verified-identity).
    /// Absent = no identity: every request is its client IP.
    #[serde(default)]
    pub identity: Option<IdentityConfig>,
    /// Broken object level authorization: verified users touching objects that aren't
    /// theirs (see docs/gateway/bola.md#bola-detection). Needs `[identity]`.
    #[serde(default)]
    pub bola: BolaConfig,
    /// A secret header added to every upstream request, so the application can refuse
    /// requests that did not come through the gateway.
    #[serde(default)]
    pub origin_auth: OriginAuthConfig,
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

/// Smallest non-zero `persistence.interval_secs`: a save at the default caps takes
/// about a second of CPU.
pub const MIN_PERSIST_INTERVAL_SECS: u64 = 10;

/// Largest `limits.shutdown_grace_secs`: an hour (no request needs longer, and a typo
/// shouldn't make a stop hang for days).
pub const MAX_SHUTDOWN_GRACE_SECS: u64 = 3_600;

/// Largest `limits.write_timeout_secs` (other than 0, never): a day. A client that takes
/// no bytes for longer is gone, and a typo mustn't turn the limit off.
pub const MAX_WRITE_TIMEOUT_SECS: u64 = 86_400;

/// Smallest `limits.decision_log_queue_bytes`: room for the largest line (values and
/// findings are truncated, see `proxy/decision_log.rs`).
pub const MIN_LOG_QUEUE_BYTES: usize = 64 * 1024;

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
}
