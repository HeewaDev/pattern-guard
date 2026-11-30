//! `[verified_bots]`: search engines' and AI crawlers' requests recognised by the IP
//! ranges their operators publish, so the behavioural engine doesn't challenge them (a
//! site that challenges Googlebot drops out of search), and clients that only claim to
//! be one of them (a crawler's user agent from elsewhere: a common scanner disguise) are
//! challenged.
//!
//! A request whose User-Agent names a provider's crawler is:
//! - **verified** when its address is in the provider's ranges: the behavioural engine's
//!   challenge, delay or block is skipped (and noted); the WAF, rules, rate limits, bans
//!   and traps still apply;
//! - **fake** when it isn't, once that provider's ranges are loaded: `fake_action`;
//! - neither while the ranges aren't loaded yet (a failed fetch never makes the real
//!   crawler look fake).
//!
//! The ranges are fetched by one background task ([`run`]) at start and every
//! `refresh_secs` (an hour after a failure), keeping the last good list; they live in the
//! runtime ([`Ranges`]), so reloads keep them. Formats: the JSON the providers publish
//! (`{"prefixes": [{"ipv4Prefix": …} | {"ipv6Prefix": …}]}`) or plain text, one address
//! or CIDR per line.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use serde::Deserialize;

use crate::config::{CrawlerAction, VerifiedBotsConfig};
use crate::ipnet::Cidr;
use crate::state::State;

/// A crawler operator: the user-agent tokens of its crawlers (lower case, matched as
/// substrings) and where its ranges are published.
#[derive(Debug, Clone, PartialEq)]
pub struct Provider {
    pub name: String,
    pub user_agents: Vec<String>,
    pub urls: Vec<String>,
}

/// The built-in providers (as published in 2026-11).
pub fn builtin() -> Vec<Provider> {
    let p = |name: &str, uas: &[&str], urls: &[&str]| Provider {
        name: name.into(),
        user_agents: uas.iter().map(|s| s.to_string()).collect(),
        urls: urls.iter().map(|s| s.to_string()).collect(),
    };
    vec![
        p(
            "google",
            &[
                "googlebot",
                "google-inspectiontool",
                "googleother",
                "storebot-google",
                "adsbot-google",
                "mediapartners-google",
            ],
            &[
                "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
                "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
            ],
        ),
        p(
            "bing",
            &["bingbot", "adidxbot", "bingpreview"],
            &["https://www.bing.com/toolbox/bingbot.json"],
        ),
        p(
            "apple",
            &["applebot"],
            &["https://search.developer.apple.com/applebot.json"],
        ),
        p(
            "openai",
            &["gptbot", "oai-searchbot"],
            &[
                "https://openai.com/gptbot.json",
                "https://openai.com/searchbot.json",
            ],
        ),
        p(
            "duckduckgo",
            &["duckduckbot"],
            &["https://duckduckgo.com/duckduckbot.json"],
        ),
    ]
}

/// Most prefixes kept per provider.
const MAX_PREFIXES: usize = 100_000;
/// Largest range list read.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);

/// The compiled `[verified_bots]`.
#[derive(Debug, Clone)]
pub struct VerifiedBots {
    pub providers: Vec<Provider>,
    pub fake_action: CrawlerAction,
}

impl VerifiedBots {
    pub fn compile(cfg: &VerifiedBotsConfig) -> Result<Option<Self>, String> {
        if !cfg.enabled {
            return Ok(None);
        }
        let all = builtin();
        let mut providers = Vec::new();
        for name in &cfg.providers {
            let p = all.iter().find(|p| &p.name == name).ok_or_else(|| {
                let known: Vec<&str> = all.iter().map(|p| p.name.as_str()).collect();
                format!(
                    "verified_bots.providers: unknown {name:?} (one of {})",
                    known.join(", ")
                )
            })?;
            providers.push(p.clone());
        }
        for (i, c) in cfg.custom.iter().enumerate() {
            let what = format!("verified_bots.custom[{i}]");
            if c.name.trim().is_empty() || providers.iter().any(|p| p.name == c.name) {
                return Err(format!("{what}: a name of its own"));
            }
            if c.user_agents.is_empty() || c.user_agents.iter().any(|u| u.trim().len() < 3) {
                return Err(format!("{what}: user_agents (at least 3 characters each)"));
            }
            if c.urls.is_empty() {
                return Err(format!("{what}: urls"));
            }
            for u in &c.urls {
                crate::fetch::check_url(u, &format!("{what}.urls"))?;
            }
            providers.push(Provider {
                name: c.name.clone(),
                user_agents: c
                    .user_agents
                    .iter()
                    .map(|u| u.to_ascii_lowercase())
                    .collect(),
                urls: c.urls.clone(),
            });
        }
        if providers.is_empty() {
            return Err("verified_bots: no providers".into());
        }
        Ok(Some(Self {
            providers,
            fake_action: cfg.fake_action,
        }))
    }

    /// What a request with this User-Agent from `ip` is.
    pub fn check<'a>(&'a self, ranges: &Ranges, user_agent: Option<&str>, ip: IpAddr) -> Claim<'a> {
        let Some(ua) = user_agent else {
            return Claim::None;
        };
        let ua = ua.to_ascii_lowercase();
        let Some(p) = self
            .providers
            .iter()
            .find(|p| p.user_agents.iter().any(|t| ua.contains(t.as_str())))
        else {
            return Claim::None;
        };
        match ranges.contains(&p.name, ip) {
            Some(true) => Claim::Verified(&p.name),
            Some(false) => Claim::Fake(&p.name),
            None => Claim::Unknown(&p.name),
        }
    }
}

/// What a request's User-Agent claims, checked against the provider's ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim<'a> {
    /// No crawler named.
    None,
    Verified(&'a str),
    Fake(&'a str),
    /// The provider's ranges aren't loaded (yet).
    Unknown(&'a str),
}

/// The providers' ranges, fetched by [`run`].
#[derive(Default)]
pub struct Ranges(RwLock<HashMap<String, Arc<Vec<Cidr>>>>);

impl Ranges {
    /// Whether `ip` is in `provider`'s ranges; `None` when they aren't loaded.
    pub fn contains(&self, provider: &str, ip: IpAddr) -> Option<bool> {
        let g = self.0.read().unwrap_or_else(PoisonError::into_inner);
        g.get(provider)
            .map(|list| list.iter().any(|c| c.contains(ip)))
    }

    pub fn store(&self, provider: &str, list: Vec<Cidr>) {
        let mut g = self.0.write().unwrap_or_else(PoisonError::into_inner);
        g.insert(provider.to_string(), Arc::new(list));
    }

    /// Prefixes held per provider (for metrics).
    pub fn sizes(&self) -> Vec<(String, usize)> {
        let g = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let mut v: Vec<(String, usize)> = g.iter().map(|(k, l)| (k.clone(), l.len())).collect();
        v.sort();
        v
    }
}

#[derive(Deserialize)]
struct Published {
    prefixes: Vec<Prefix>,
}

#[derive(Deserialize)]
struct Prefix {
    #[serde(rename = "ipv4Prefix")]
    v4: Option<String>,
    #[serde(rename = "ipv6Prefix")]
    v6: Option<String>,
}

/// The prefixes of a published list: the providers' JSON, or one address or CIDR per
/// line (`#` comments). Errors on anything else, or on an empty list.
pub fn parse(text: &str) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::new();
    if text.trim_start().starts_with('{') {
        let p: Published =
            serde_json::from_str(text).map_err(|e| format!("not a range list: {e}"))?;
        for x in p.prefixes {
            let s =
                x.v4.or(x.v6)
                    .ok_or("a prefix without ipv4Prefix or ipv6Prefix")?;
            out.push(Cidr::parse(&s).ok_or_else(|| format!("bad prefix {s:?}"))?);
        }
    } else {
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            out.push(Cidr::parse(l).ok_or_else(|| format!("bad line {l:?}"))?);
        }
    }
    if out.is_empty() {
        return Err("no prefixes".into());
    }
    if out.len() > MAX_PREFIXES {
        return Err(format!("more than {MAX_PREFIXES} prefixes"));
    }
    Ok(out)
}

/// One provider's ranges: every URL fetched and parsed (all or nothing).
pub async fn fetch(p: &Provider) -> Result<Vec<Cidr>, String> {
    let mut all = Vec::new();
    for u in &p.urls {
        let text = crate::fetch::get(u, MAX_BYTES, TIMEOUT)
            .await
            .map_err(|e| format!("{u}: {e}"))?;
        all.extend(parse(&text).map_err(|e| format!("{u}: {e}"))?);
    }
    Ok(all)
}

/// The refresh task (runs forever; reads the config every round, so reloads apply).
pub async fn run(state: Arc<State>) {
    use std::sync::atomic::Ordering::Relaxed;
    loop {
        let c = state.compiled();
        let wait = match (&c.verified_bots, c.cfg.verified_bots.refresh_secs) {
            (Some(vb), every) => {
                let mut failed = false;
                for p in &vb.providers {
                    match fetch(p).await {
                        Ok(list) => {
                            state.runtime.metrics.crawler_lists_ok.fetch_add(1, Relaxed);
                            state.runtime.crawler_ranges.store(&p.name, list);
                        }
                        Err(e) => {
                            failed = true;
                            state
                                .runtime
                                .metrics
                                .crawler_lists_failed
                                .fetch_add(1, Relaxed);
                            eprintln!(
                                "pattern-guard-gateway: verified_bots {}: {e} (kept the last list)",
                                p.name
                            );
                        }
                    }
                }
                Duration::from_secs(if failed { every.min(3600) } else { every })
            }
            (None, _) => Duration::from_secs(60),
        };
        drop(c);
        tokio::time::sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vb(toml: &str) -> Result<Option<VerifiedBots>, String> {
        let cfg = crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n{toml}"
        ))?;
        VerifiedBots::compile(&cfg.verified_bots)
    }

    #[test]
    fn parses_published_and_plain_lists() {
        let json = r#"{"creationTime":"2026-11-30T00:00:00","prefixes":[{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"66.249.64.0/27"}]}"#;
        let l = parse(json).unwrap();
        assert_eq!(l.len(), 2);
        assert!(l.iter().any(|c| c.contains("66.249.64.7".parse().unwrap())));
        assert!(
            l.iter()
                .any(|c| c.contains("2001:4860:4801:10::1".parse().unwrap()))
        );
        let text = "# uptime monitors\n216.144.250.150\n\n69.162.124.224/28 # a comment\n";
        assert_eq!(parse(text).unwrap().len(), 2);
        assert!(parse("{\"prefixes\":[]}").is_err());
        assert!(parse("not an address").is_err());
        assert!(parse("<html>moved</html>").is_err());
    }

    #[test]
    fn claims_are_verified_fake_or_unknown() {
        let v = vb("[verified_bots]\nenabled = true\nproviders = [\"google\", \"bing\"]\n")
            .unwrap()
            .unwrap();
        let ranges = Ranges::default();
        let gbot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
        let ip = |s: &str| s.parse().unwrap();
        // ranges not loaded: no judgement
        assert_eq!(
            v.check(&ranges, Some(gbot), ip("66.249.64.7")),
            Claim::Unknown("google")
        );
        ranges.store("google", parse("66.249.64.0/27\n").unwrap());
        assert_eq!(
            v.check(&ranges, Some(gbot), ip("66.249.64.7")),
            Claim::Verified("google")
        );
        assert_eq!(
            v.check(&ranges, Some(gbot), ip("198.51.100.7")),
            Claim::Fake("google")
        );
        assert_eq!(
            v.check(&ranges, Some("Mozilla/5.0 Chrome/131"), ip("66.249.64.7")),
            Claim::None
        );
        assert_eq!(v.check(&ranges, None, ip("66.249.64.7")), Claim::None);
        assert_eq!(
            v.check(
                &ranges,
                Some("Mozilla/5.0 (compatible; bingbot/2.0)"),
                ip("66.249.64.7")
            ),
            Claim::Unknown("bing")
        );
    }

    #[test]
    fn config_is_checked() {
        assert!(vb("").unwrap().is_none(), "off by default");
        let all = vb("[verified_bots]\nenabled = true\n").unwrap().unwrap();
        assert_eq!(
            all.providers.len(),
            builtin().len(),
            "every built-in by default"
        );
        assert!(
            vb("[verified_bots]\nenabled = true\nproviders = [\"yandex\"]\n")
                .unwrap_err()
                .contains("google")
        );
        let custom = "[verified_bots]\nenabled = true\nproviders = []\n[[verified_bots.custom]]\nname = \"uptime\"\nuser_agents = [\"UptimeRobot\"]\nurls = [\"https://example.com/ips.txt\"]\n";
        let c = vb(custom).unwrap().unwrap();
        assert_eq!(c.providers[0].user_agents, ["uptimerobot"]);
        assert!(vb(&custom.replace("https://example.com", "http://example.com")).is_err());
        assert!(vb(&custom.replace("UptimeRobot", "x")).is_err());
        assert!(vb("[verified_bots]\nenabled = true\nproviders = []\n").is_err());
    }
}
