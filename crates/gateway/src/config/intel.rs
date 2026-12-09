//! Threat intelligence and crawlers: `[crowdsec]`, `[[feeds]]` and `[verified_bots]`.

use std::path::PathBuf;

use serde::Deserialize;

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

fn d_crowdsec_url() -> String {
    "http://127.0.0.1:8080".into()
}
fn d_poll() -> u64 {
    10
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

fn d_feed_block() -> u64 {
    3600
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
