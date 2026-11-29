//! `[admin]`: who may use the admin port.
//!
//! - A bearer token (`token_env`): every request but `/healthz` and the UI's static files
//!   sends `Authorization: Bearer <token>`; `/metrics` too unless `metrics_public`. The
//!   token is kept as its SHA-256 and compared in constant time.
//! - Browser checks, with or without a token: a cross-site request (`Sec-Fetch-Site:
//!   cross-site` / `same-site`, or an `Origin` that isn't this host) is refused, so a web
//!   page the operator visits can't lift a ban (CSRF); a browser request must name the
//!   port by an IP address, `localhost` or one of `hosts`, so a name an attacker points
//!   at 127.0.0.1 can't read it (DNS rebinding). Clients that aren't browsers (curl,
//!   Prometheus) send none of these headers and aren't affected.

use std::net::IpAddr;

use hyper::HeaderMap;
use sha2::{Digest, Sha256};

use crate::config::AdminConfig;

/// The compiled `[admin]` section (the token read from `token_env` when compiled, so a
/// reload picks up a new one).
#[derive(Clone)]
pub struct AdminAuth {
    token: Option<[u8; 32]>,
    pub metrics_public: bool,
    hosts: Vec<String>,
}

impl std::fmt::Debug for AdminAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAuth")
            .field("token", &self.token.map(|_| "<redacted>"))
            .field("metrics_public", &self.metrics_public)
            .field("hosts", &self.hosts)
            .finish()
    }
}

/// Why a request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// No token, or the wrong one: 401.
    Unauthorised,
    /// A cross-site browser request, or a browser naming an unknown host: 403.
    Forbidden(&'static str),
}

impl AdminAuth {
    pub fn new(cfg: &AdminConfig) -> Result<Self, String> {
        let token =
            match (&cfg.token_env, &cfg.token) {
                (Some(var), _) => Some(std::env::var(var).map_err(|_| {
                    format!("admin.token_env: environment variable {var} is not set")
                })?),
                (None, t) => t.clone(),
            };
        if let Some(t) = &token {
            if t.len() < 24 || !t.bytes().all(|b| b.is_ascii_graphic()) {
                return Err("admin: the token must be at least 24 visible ASCII characters".into());
            }
        }
        Ok(Self {
            token: token.map(|t| Sha256::digest(t.as_bytes()).into()),
            metrics_public: cfg.metrics_public,
            hosts: cfg.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
        })
    }

    /// Whether a token is required.
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Checks a request's headers: the browser checks always, the token when one is set
    /// and `needs_token`.
    pub fn check(&self, h: &HeaderMap, needs_token: bool) -> Result<(), Refused> {
        browser_check(h, &self.hosts).map_err(Refused::Forbidden)?;
        match &self.token {
            Some(want) if needs_token => {
                let sent = (h.get(hyper::header::AUTHORIZATION))
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.strip_prefix("Bearer "))
                    .map(|t| <[u8; 32]>::from(Sha256::digest(t.trim().as_bytes())));
                match sent {
                    Some(got) if same(&got, want) => Ok(()),
                    _ => Err(Refused::Unauthorised),
                }
            }
            _ => Ok(()),
        }
    }
}

/// Equal digests, in time independent of where they differ.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn browser_check(h: &HeaderMap, hosts: &[String]) -> Result<(), &'static str> {
    let text = |name: &str| h.get(name).and_then(|v| v.to_str().ok());
    let site = text("sec-fetch-site");
    if matches!(site, Some("cross-site" | "same-site")) {
        return Err("cross-site request refused");
    }
    let host = text("host").unwrap_or("");
    if let Some(origin) = h.get(hyper::header::ORIGIN) {
        let authority = (origin.to_str().ok())
            .and_then(|o| o.split_once("://"))
            .map(|(_, a)| a);
        if !authority.is_some_and(|a| a.eq_ignore_ascii_case(host)) {
            return Err("the request's Origin is not this admin port");
        }
    }
    let browser =
        site.is_some() || h.contains_key(hyper::header::ORIGIN) || h.contains_key("sec-fetch-mode");
    if browser && !known_host(host, hosts) {
        return Err("unknown Host for a browser: use an IP address or add it to [admin] hosts");
    }
    Ok(())
}

/// Whether `host` (a Host header: name or address, maybe a port) is an IP address,
/// `localhost` or one of `hosts`.
fn known_host(host: &str, hosts: &[String]) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(n, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                n
            } else {
                host
            }
        })
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name.parse::<IpAddr>().is_ok() || name == "localhost" || hosts.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(token: Option<&str>, hosts: &[&str]) -> AdminAuth {
        AdminAuth::new(&AdminConfig {
            token: token.map(String::from),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
            ..AdminConfig::default()
        })
        .unwrap()
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn token_required_when_set() {
        let a = auth(Some(TOKEN), &[]);
        let ok = format!("Bearer {TOKEN}");
        assert_eq!(a.check(&headers(&[("authorization", &ok)]), true), Ok(()));
        assert_eq!(a.check(&headers(&[]), true), Err(Refused::Unauthorised));
        let wrong = format!("Bearer {TOKEN}x");
        assert_eq!(
            a.check(&headers(&[("authorization", &wrong)]), true),
            Err(Refused::Unauthorised)
        );
        assert_eq!(
            a.check(&headers(&[("authorization", TOKEN)]), true),
            Err(Refused::Unauthorised)
        );
        assert_eq!(
            a.check(&headers(&[]), false),
            Ok(()),
            "the UI's files, /healthz"
        );
        // without a token: open (as before)
        assert_eq!(auth(None, &[]).check(&headers(&[]), true), Ok(()));
        assert!(format!("{a:?}").contains("<redacted>") && !format!("{a:?}").contains("0123"));
    }

    #[test]
    fn short_or_missing_tokens_are_refused() {
        let short = AdminConfig {
            token: Some("short".into()),
            ..AdminConfig::default()
        };
        assert!(AdminAuth::new(&short).is_err());
        let env = AdminConfig {
            token_env: Some("PG_ADMIN_TEST_UNSET".into()),
            ..AdminConfig::default()
        };
        assert!(
            AdminAuth::new(&env)
                .unwrap_err()
                .contains("PG_ADMIN_TEST_UNSET")
        );
    }

    #[test]
    fn browsers_cannot_reach_it_cross_site_or_by_a_rebound_name() {
        let a = auth(None, &["pg-admin.internal"]);
        let check = |pairs: &[(&'static str, &str)]| a.check(&headers(pairs), true);
        // curl, Prometheus: no browser headers, any Host
        assert_eq!(check(&[("host", "pattern-guard:9901")]), Ok(()));
        // the UI itself
        assert_eq!(
            check(&[
                ("host", "127.0.0.1:9901"),
                ("sec-fetch-site", "same-origin"),
                ("origin", "http://127.0.0.1:9901")
            ]),
            Ok(())
        );
        assert_eq!(
            check(&[("host", "[::1]:9901"), ("sec-fetch-site", "none")]),
            Ok(())
        );
        assert_eq!(
            check(&[("host", "localhost:9901"), ("sec-fetch-mode", "navigate")]),
            Ok(())
        );
        assert_eq!(
            check(&[
                ("host", "PG-Admin.internal:9901"),
                ("sec-fetch-site", "same-origin")
            ]),
            Ok(())
        );
        // CSRF: a page elsewhere posting to the admin port
        assert!(check(&[("host", "127.0.0.1:9901"), ("sec-fetch-site", "cross-site")]).is_err());
        assert!(
            check(&[
                ("host", "127.0.0.1:9901"),
                ("origin", "https://evil.example")
            ])
            .is_err()
        );
        assert!(check(&[("host", "127.0.0.1:9901"), ("origin", "null")]).is_err());
        // DNS rebinding: same origin to the browser, but an unknown name
        assert!(
            check(&[
                ("host", "evil.example:9901"),
                ("sec-fetch-site", "same-origin"),
                ("origin", "http://evil.example:9901")
            ])
            .is_err()
        );
        assert!(
            known_host("10.0.0.5", &[])
                && known_host("localhost.", &[])
                && !known_host("10.0.0.5.evil.example", &[])
        );
    }
}
