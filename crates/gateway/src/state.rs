//! Shared gateway state, split by how long it lives:
//!
//! * [`Compiled`]: everything built from the config (rules, limit and operation
//!   definitions, lists, protocol, geo, security headers, leak signatures, upstream,
//!   the challenge settings, the config itself). It is one immutable snapshot behind
//!   [`State::compiled`], replaced as a whole on a reload. A request reads its body
//!   under the snapshot current when its head arrived, then takes the current one and
//!   keeps it for the decision and the forward, so they never see two configs.
//! * [`Learned`]: what the gateway learns from traffic (behavioural baselines,
//!   reputation and bans, rate buckets, operation and login caches, the API inventory).
//!   It is kept across reloads, and it is what persistence will snapshot.
//! * [`Runtime`]: process plumbing (HTTP client, metrics, decision log, connection
//!   counts, request counter, console throttle, the WAF inspector).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::http::uri::{Authority, Scheme};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use pattern_guard::Guard;
use pattern_guard::waf::Inspector;

use crate::challenge::Challenger;
use crate::config::{GatewayConfig, Mode};
use crate::geo::{GeoDb, GeoPolicy};
use crate::hardening::classify::Classifier;
use crate::hardening::exploit::{Baselines, ExploitDetector};
use crate::hardening::headers::SecurityHeaders;
use crate::hardening::leaks::LeakInspector;
use crate::hardening::origin_auth::OriginAuth;
use crate::identity::Identity;
use crate::intel::IntelStore;
use crate::intel::tasks::IntelTasks;
use crate::ipnet::Cidr;
use crate::observability::apispec::ApiSpec;
use crate::observability::eventlog::EventLog;
use crate::observability::inventory::Inventory;
use crate::observability::metrics::Metrics;
use crate::policy::bans::{self, Bans, Offenders};
use crate::policy::bola::{Bola, BolaState};
use crate::policy::deception::{Deception, Marks};
use crate::policy::near_duplicate::NearDuplicates;
use crate::policy::operations::{OperationCaches, Operations};
use crate::policy::protocol::Protocol;
use crate::policy::rate_limit::{Buckets, Limits};
use crate::policy::rules::RuleSet;
use crate::proxy::{Layer, LayerSet};

pub struct State {
    compiled: RwLock<Arc<Compiled>>,
    pub learned: Learned,
    pub runtime: Runtime,
}

impl State {
    pub fn new(compiled: Compiled, learned: Learned, runtime: Runtime) -> Self {
        Self {
            compiled: RwLock::new(Arc::new(compiled)),
            learned,
            runtime,
        }
    }

    /// The current config snapshot. Take it once per request (or connection) and keep
    /// it: a reload swaps in a new one, and the old one lives on until its last user is
    /// done.
    pub fn compiled(&self) -> Arc<Compiled> {
        self.compiled
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Makes `new` the snapshot that requests from now on take (see `reload`).
    pub(crate) fn replace_compiled(&self, new: Arc<Compiled>) {
        let old = std::mem::replace(
            &mut *self
                .compiled
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            new,
        );
        drop(old); // outside the lock: the last user of a snapshot frees it
    }
}

/// Everything built from the config.
pub struct Compiled {
    pub cfg: GatewayConfig,
    /// The challenge settings and the key that signs challenges and clearance cookies.
    pub challenger: Challenger,
    pub upstream_scheme: Scheme,
    pub upstream_authority: Authority,
    pub trusted: Vec<Cidr>,
    pub allow: Vec<Cidr>,
    pub deny: Vec<Cidr>,
    pub challenge_list: Vec<Cidr>,
    /// `[clients]`: the kind of client of each route (what an unsure verdict becomes).
    pub clients: crate::policy::clients::ClientKinds,
    pub rules: RuleSet,
    pub rate_limits: Limits,
    pub operations: Operations,
    pub bans: Bans,
    pub protocol: Protocol,
    pub security_headers: SecurityHeaders,
    pub leaks: Option<LeakInspector>,
    /// `[exploit_detection]`; `None` when off.
    pub exploit: Option<ExploitDetector>,
    /// The secret header for the upstream (`[origin_auth]`); `secret_env` is read when
    /// the snapshot is compiled.
    pub origin_auth: Option<OriginAuth>,
    /// `[verified_bots]`; `None` when off.
    pub verified_bots: Option<crate::policy::verified_bots::VerifiedBots>,
    /// `[[waf.exclusions]]` and `[waf] exclusion_packages`.
    pub waf_exclusions: crate::policy::waf_exclusions::WafExclusions,
    /// `[admin]`: the admin port's token and browser checks.
    pub admin: crate::admin::auth::AdminAuth,
    /// `[tls]`: the rustls configuration (certificate and key read when compiled, so a
    /// reload picks up renewed files); `None` serves plain HTTP.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub geo_db: Option<GeoDb>,
    pub geo_policy: GeoPolicy,
    /// `[deception]`; `None` when off.
    pub deception: Option<Deception>,
    /// `[api] spec`, read again by every reload.
    pub api_spec: Option<Arc<ApiSpec>>,
    /// Picks responses to classify (`[api] classify_one_in`).
    pub classifier: Option<Classifier>,
    /// `[identity]`: verifies tokens (keys are read when the config is compiled, so a
    /// reload rotates them).
    pub identity: Option<Identity>,
    /// `[bola]`: the object endpoints and thresholds.
    pub bola: Bola,
    /// `detect_layers` in prevent mode: the layers that only watch (empty in detect
    /// mode, and when the key is absent).
    pub watched: LayerSet,
}

impl Compiled {
    /// Validates `cfg` ([`GatewayConfig::validate`]), then compiles and checks every
    /// section (regexes, CIDRs, the geo database). Has no side effects, so a failure
    /// leaves nothing behind.
    pub fn compile(cfg: GatewayConfig) -> Result<Self, String> {
        Self::compile_with(cfg, &Arc::default())
    }

    /// [`compile`](Self::compile), the identity using the keys `jwks` holds for
    /// `[identity] jwks_url` (the runtime's, so a reload keeps them).
    pub fn compile_with(
        cfg: GatewayConfig,
        jwks: &Arc<crate::identity::jwks::RemoteKeys>,
    ) -> Result<Self, String> {
        cfg.validate()?;
        let up: hyper::Uri = cfg
            .upstream
            .parse()
            .map_err(|e| format!("bad upstream: {e}"))?;
        let cidrs = |l: &[String]| l.iter().filter_map(|c| Cidr::parse(c)).collect::<Vec<_>>();
        let geo_db = cfg.geo.database.as_deref().map(GeoDb::load).transpose()?;
        let g = &cfg.geo;
        let needs_geo = !(g.deny_countries.is_empty()
            && g.challenge_countries.is_empty()
            && g.allow_countries.is_empty())
            || cfg.rules.iter().any(|r| !r.countries.is_empty());
        if needs_geo && geo_db.is_none() {
            return Err("country rules are configured but [geo] database is not set".into());
        }
        Ok(Self {
            challenger: Challenger::new(
                &cfg.challenge.secret,
                cfg.challenge.difficulty,
                cfg.challenge.ttl_secs,
            ),
            upstream_scheme: up.scheme().cloned().ok_or("upstream needs a scheme")?,
            upstream_authority: up.authority().cloned().ok_or("upstream needs host:port")?,
            trusted: cidrs(&cfg.client_ip.trusted_proxies),
            allow: cidrs(&cfg.access.allow),
            deny: cidrs(&cfg.access.deny),
            challenge_list: cidrs(&cfg.access.challenge),
            clients: crate::policy::clients::ClientKinds::compile(&cfg.clients)?,
            rules: RuleSet::compile(&cfg.rules)?,
            rate_limits: Limits::compile(&cfg.rate_limits)?,
            operations: Operations::compile(&cfg.operations, &cfg.logins)?,
            bans: Bans::new(cfg.bans.clone(), cfg.traps.clone()),
            protocol: Protocol::new(cfg.protocol.clone()),
            security_headers: SecurityHeaders::new(&cfg.response_headers)?,
            leaks: LeakInspector::new(&cfg.response_inspection),
            exploit: ExploitDetector::new(&cfg.exploit_detection),
            origin_auth: OriginAuth::new(&cfg.origin_auth)?,
            admin: crate::admin::auth::AdminAuth::new(&cfg.admin)?,
            waf_exclusions: crate::policy::waf_exclusions::WafExclusions::compile(&cfg.waf)?,
            verified_bots: crate::policy::verified_bots::VerifiedBots::compile(&cfg.verified_bots)?,
            tls: if cfg.tls.enabled {
                Some(crate::tls::server_config(&cfg.tls)?)
            } else {
                None
            },
            geo_db,
            geo_policy: GeoPolicy::new(&cfg.geo),
            deception: Deception::compile(&cfg.deception),
            classifier: Classifier::new(&cfg),
            api_spec: (cfg.api.spec.as_deref().map(ApiSpec::load))
                .transpose()?
                .map(Arc::new),
            identity: (cfg.identity.as_ref())
                .map(|i| Identity::compile(i).map(|id| id.with_remote(jwks.clone())))
                .transpose()?,
            bola: Bola::compile(&cfg.bola, cfg.identity.is_some())?,
            watched: cfg.watched_layers(),
            cfg,
        })
    }

    /// Whether `layer`'s decisions are enforced: prevent mode, and the layer is not in
    /// `detect_layers`. Every enforcement and its side effects (a ban, a replaced answer)
    /// keys on this.
    pub fn enforces(&self, layer: Layer) -> bool {
        self.cfg.mode == Mode::Prevent && !self.watched.contains(layer)
    }
}

/// What the gateway learns from traffic; kept across reloads.
pub struct Learned {
    /// The behavioural engine: baselines, actor history, cooldowns.
    pub guard: Guard,
    /// Reputation from every source, including the gateway's own bans.
    pub intel: Arc<IntelStore>,
    pub offenders: Offenders,
    pub rate_buckets: Buckets,
    pub operations: OperationCaches,
    /// Shared with the response classifier, which labels routes after the response.
    pub inventory: Arc<Inventory>,
    /// Subnets, fingerprints and accounts marked by a decoy touch.
    pub decoy_marks: Marks,
    /// BOLA: owned objects per user, windows, sharers, endpoint baselines.
    pub bola: BolaState,
    /// Fingerprints of payloads the WAF blocked, per client (`[waf.near_duplicate]`).
    pub near_duplicates: NearDuplicates,
    /// Clean answers per route (`[exploit_detection]`).
    pub exploit: Baselines,
    /// Attack stages per client and account (`[sessions]`).
    pub sessions: crate::policy::sessions::Sessions,
}

impl Learned {
    /// Empty learned state. The caps of the reputation store come from `cfg.limits`.
    pub fn new(cfg: &GatewayConfig, guard: Guard, metrics: &Metrics) -> Self {
        Self {
            guard,
            intel: Arc::new(
                IntelStore::new(cfg.limits.max_intel_entries_per_source)
                    .with_source_cap(bans::SOURCE, cfg.limits.max_bans)
                    .with_eviction_counter(metrics.intel_evicted.clone()),
            ),
            offenders: Offenders::default(),
            rate_buckets: Buckets::default(),
            operations: OperationCaches::default(),
            inventory: Arc::new(Inventory::default()),
            decoy_marks: Marks::default(),
            bola: BolaState::new(cfg.bola.max_users),
            near_duplicates: NearDuplicates::default(),
            exploit: Baselines::default(),
            sessions: crate::policy::sessions::Sessions::default(),
        }
    }
}

/// Process-wide plumbing.
pub struct Runtime {
    /// The WAF. It doesn't depend on the config, and building it is expensive (it
    /// compiles every pattern), so it is built once per process.
    pub waf: Inspector,
    pub metrics: Arc<Metrics>,
    pub log: Option<EventLog>,
    /// The upstream's client: `http://` or `https://` (the system's CAs and
    /// `upstream_ca_file`; HTTP/2 offered with `upstream_http2`).
    pub client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    /// Open connections per peer address (`limits.max_connections_per_ip`).
    pub conns: Mutex<HashMap<IpAddr, u32>>,
    /// Requests being handled per resolved client address
    /// (`limits.max_requests_in_flight_per_ip`).
    pub in_flight: Mutex<HashMap<IpAddr, u32>>,
    pub req_counter: AtomicU64,
    pub console_second: AtomicU64,
    pub console_suppressed: AtomicU64,
    /// CrowdSec and feed tasks, restarted by a reload when their config changes.
    pub intel_tasks: IntelTasks,
    /// Held for the whole of a reload, so two reloads never interleave.
    pub(crate) reload_lock: Mutex<()>,
    /// The latest decisions that weren't a plain allow (the admin port's `/events`).
    pub recent: crate::observability::recent::Recent,
    /// When the gateway started (`/summary`).
    pub started: std::time::Instant,
    /// Traffic per minute and hour for the admin UI (`/analytics`).
    pub analytics: crate::observability::analytics::Analytics,
    /// Keys fetched from `[identity] jwks_url` (kept across reloads).
    pub jwks: Arc<crate::identity::jwks::RemoteKeys>,
    /// `[verified_bots]`: the crawlers' published ranges (kept across reloads).
    pub crawler_ranges: crate::policy::verified_bots::Ranges,
}

impl Runtime {
    /// Starts the decision-log writer when `log.decisions` is set. Fails when the
    /// upstream's TLS can't be set up (`upstream_ca_file`).
    pub fn new(cfg: &GatewayConfig, metrics: Arc<Metrics>) -> Result<Self, String> {
        let client = upstream_client(cfg)?;
        Ok(Self {
            waf: Inspector::new(),
            log: cfg.log.decisions.clone().map(|path| {
                EventLog::start(path, cfg.limits.decision_log_queue_bytes, metrics.clone())
            }),
            metrics,
            client,
            conns: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            req_counter: AtomicU64::new(0),
            console_second: AtomicU64::new(0),
            console_suppressed: AtomicU64::new(0),
            intel_tasks: IntelTasks::default(),
            reload_lock: Mutex::new(()),
            recent: Default::default(),
            started: std::time::Instant::now(),
            analytics: Default::default(),
            jwks: Arc::default(),
            crawler_ranges: Default::default(),
        })
    }
}

/// The upstream's HTTP client: `http://` as before, `https://` with certificate
/// verification against the system's CAs and `upstream_ca_file`.
fn upstream_client(
    cfg: &GatewayConfig,
) -> Result<Client<HttpsConnector<HttpConnector>, Full<Bytes>>, String> {
    let https = cfg.upstream.starts_with("https://");
    let tls = match crate::tls::client_config(cfg.upstream_ca_file.as_deref()) {
        Ok(t) => t,
        // a plain upstream doesn't need trusted CAs
        Err(e) if https || cfg.upstream_ca_file.is_some() => return Err(e),
        Err(_) => rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
    };
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1();
    let connector = if cfg.upstream_http2 {
        builder.enable_http2().wrap_connector(http)
    } else {
        builder.wrap_connector(http)
    };
    let mut client = Client::builder(TokioExecutor::new());
    client.pool_idle_timeout(Duration::from_secs(60));
    Ok(client.build(connector))
}
