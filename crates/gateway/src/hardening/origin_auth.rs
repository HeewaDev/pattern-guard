//! Origin authentication: a secret header on every upstream request, so the application
//! (or the web server in front of it) can refuse requests that bypassed the gateway.
//! A firewall that only lets the gateway reach the application is the stronger control;
//! this header is for upstreams that are reachable some other way (a cloud load balancer,
//! a shared network, a public IP that cannot be closed).

use std::env::VarError;

use hyper::header::{HeaderName, HeaderValue};
use hyper::{HeaderMap, Method};
use regex::bytes::Regex;

use crate::config::OriginAuthConfig;

/// Shortest secret accepted. The secret is visible ASCII, so characters and bytes agree.
pub const MIN_SECRET: usize = 32;

/// Fewest different characters a secret may have: `aaaa…` or `abab…` is a placeholder,
/// not a secret. (`openssl rand -hex 16` gives 32 characters with about 14 different ones;
/// fewer than 8 is all but impossible for a random secret.)
const MIN_DISTINCT: usize = 8;

/// Checks a secret (already trimmed): at least `MIN_SECRET` characters, every one visible
/// ASCII (letters, digits, punctuation: what a header carries unchanged and a web-server
/// config can hold without quoting), and not trivially repetitive. `what` names the
/// secret in the message; the message never contains the secret.
pub fn check_secret(secret: &str, what: &str) -> Result<(), String> {
    if !secret.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "{what} must be visible ASCII: letters, digits and punctuation, no spaces, \
             control or non-ASCII characters"
        ));
    }
    if secret.len() < MIN_SECRET {
        return Err(format!("{what} must be at least {MIN_SECRET} characters"));
    }
    let mut seen = [false; 128];
    for b in secret.bytes() {
        seen[b as usize] = true;
    }
    if seen.iter().filter(|&&s| s).count() < MIN_DISTINCT {
        return Err(format!(
            "{what} is too simple (fewer than {MIN_DISTINCT} different characters); \
             generate one with `openssl rand -hex 32`"
        ));
    }
    Ok(())
}

pub struct OriginAuth {
    name: HeaderName,
    value: HeaderValue,
    /// The secret as a literal pattern, for [`OriginAuth::redact`].
    pattern: Regex,
}

impl OriginAuth {
    /// `None` when disabled. Reads `secret_env` now (at start-up and on every reload), so
    /// a missing variable stops start-up and a reload is refused.
    pub fn new(cfg: &OriginAuthConfig) -> Result<Option<Self>, String> {
        if !cfg.enabled {
            return Ok(None);
        }
        let (secret, what) = match (&cfg.secret_env, &cfg.secret) {
            (Some(var), _) => match std::env::var(var) {
                Ok(v) => (v, format!("origin_auth: the secret in {var}")),
                Err(VarError::NotPresent) => {
                    return Err(format!(
                        "origin_auth: environment variable {var} is not set"
                    ));
                }
                Err(VarError::NotUnicode(_)) => {
                    return Err(format!(
                        "origin_auth: environment variable {var} is not valid Unicode"
                    ));
                }
            },
            (None, Some(s)) => (s.clone(), "origin_auth.secret".to_string()),
            (None, None) => return Err("origin_auth: set secret_env (or secret)".into()),
        };
        let secret = secret.trim();
        check_secret(secret, &what)?;
        let name = HeaderName::from_bytes(cfg.header.to_ascii_lowercase().as_bytes())
            .map_err(|_| format!("origin_auth.header: {:?} is not a header name", cfg.header))?;
        let mut value =
            HeaderValue::from_str(secret).map_err(|_| format!("{what} is not a header value"))?;
        // kept out of debug output and HTTP/2 header compression tables
        value.set_sensitive(true);
        let pattern = Regex::new(&regex::escape(secret)).map_err(|e| e.to_string())?;
        Ok(Some(Self {
            name,
            value,
            pattern,
        }))
    }

    /// On a request to the upstream: replaces any copy the client sent. A `TRACE` (or
    /// IIS's `TRACK`) request carries no secret, and loses the client's copy: the upstream
    /// echoes such a request, headers included, in its response body (Apache does by
    /// default, `TraceEnable On`), and `[protocol]` refuses it only in prevent mode.
    pub fn apply(&self, method: &Method, h: &mut HeaderMap) {
        if *method == Method::TRACE || method.as_str().eq_ignore_ascii_case("TRACK") {
            h.remove(&self.name);
        } else {
            h.insert(self.name.clone(), self.value.clone());
        }
    }

    /// On a response to the client: an application that echoes request headers (debug
    /// pages, error pages) must not reveal the secret.
    pub fn strip(&self, h: &mut HeaderMap) {
        h.remove(&self.name);
    }

    /// Overwrites every copy of the secret in a response body with `*`, keeping its length
    /// (so `Content-Length` stays right). `true` when there was one. Debug and error pages
    /// echo request headers in the body (phpinfo, Django and Laravel debug pages, Spring's
    /// `/actuator/httpexchanges`); the gateway sees the bodies `[response_inspection]`
    /// buffers.
    pub fn redact(&self, body: &mut [u8]) -> bool {
        let found: Vec<(usize, usize)> = self
            .pattern
            .find_iter(body)
            .map(|m| (m.start(), m.end()))
            .collect();
        for &(start, end) in &found {
            body[start..end].fill(b'*');
        }
        !found.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(toml: &str) -> OriginAuthConfig {
        toml::from_str(toml).unwrap()
    }

    const SECRET: &str = "3f9a1c07e2b84d56a0c9e1f27b3d8a64";

    fn auth() -> OriginAuth {
        OriginAuth::new(&cfg(&format!(
            "enabled = true\nheader = \"X-Origin-Auth\"\nsecret = \"{SECRET}\""
        )))
        .unwrap()
        .unwrap()
    }

    #[test]
    fn replaces_client_copies_and_strips_echoes() {
        let a = auth();
        let mut h = HeaderMap::new();
        h.append("x-origin-auth", HeaderValue::from_static("forged"));
        h.append("x-origin-auth", HeaderValue::from_static("forged-too"));
        a.apply(&Method::GET, &mut h);
        let all: Vec<_> = h.get_all("x-origin-auth").iter().collect();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0], SECRET);
        assert!(all[0].is_sensitive());
        a.strip(&mut h);
        assert!(h.get("x-origin-auth").is_none());
    }

    /// TRACE is echoed by the upstream: it gets no secret, and the client's copy goes.
    #[test]
    fn trace_never_carries_the_secret() {
        let a = auth();
        for m in [Method::TRACE, Method::from_bytes(b"TRACK").unwrap()] {
            let mut h = HeaderMap::new();
            h.insert("x-origin-auth", HeaderValue::from_static("forged"));
            a.apply(&m, &mut h);
            assert!(h.get("x-origin-auth").is_none(), "{m}");
        }
    }

    #[test]
    fn echoes_in_a_body_are_redacted() {
        let a = auth();
        let mut body =
            format!("<td>HTTP_X_ORIGIN_AUTH</td><td>{SECRET}</td> and {SECRET}.").into_bytes();
        let len = body.len();
        assert!(a.redact(&mut body));
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains(SECRET), "{text}");
        assert_eq!(text.len(), len);
        assert!(text.contains(&"*".repeat(SECRET.len())));
        let mut clean = b"<p>Welcome back, O'Brien</p>".to_vec();
        assert!(!a.redact(&mut clean));
    }

    #[test]
    fn disabled_short_weak_or_missing_secrets() {
        assert!(OriginAuth::new(&cfg("")).unwrap().is_none());
        let short = cfg("enabled = true\nsecret = \"tooshort\"");
        let e = OriginAuth::new(&short).err().unwrap();
        assert!(e.contains("at least 32 characters"), "{e}");
        let weak = cfg(&format!("enabled = true\nsecret = \"{}\"", "ab".repeat(20)));
        let e = OriginAuth::new(&weak).err().unwrap();
        assert!(e.contains("too simple"), "{e}");
        // 32 bytes but not ASCII (`é` is two bytes): refused, and the message says why
        let accented = cfg(&format!(
            "enabled = true\nsecret = \"{}\"",
            "é0123456789abcdef".repeat(2)
        ));
        let e = OriginAuth::new(&accented).err().unwrap();
        assert!(e.contains("visible ASCII"), "{e}");
        let spaced = cfg("enabled = true\nsecret = \"0123456789 abcdef0123456789abcdef\"");
        assert!(
            OriginAuth::new(&spaced)
                .err()
                .unwrap()
                .contains("visible ASCII")
        );
        let missing = cfg("enabled = true\nsecret_env = \"PG_TEST_ORIGIN_SECRET_UNSET_7F3A\"");
        let e = OriginAuth::new(&missing).err().unwrap();
        assert!(
            e.contains("PG_TEST_ORIGIN_SECRET_UNSET_7F3A") && e.contains("not set"),
            "{e}"
        );
        // the secret itself is never in a message
        for c in [short, weak, accented] {
            let e = OriginAuth::new(&c).err().unwrap();
            assert!(!e.contains("tooshort") && !e.contains("abab"), "{e}");
        }
    }
}
