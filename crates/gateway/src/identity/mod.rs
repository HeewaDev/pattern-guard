//! Verified user identity (`[identity]`): a JWT from a header or cookie, checked at the
//! gateway (see [`jwt`] for exactly what is checked).
//!
//! Only a verified token gives an identity. A missing, malformed, unsigned, forged,
//! expired or foreign token gives none, and the request is handled as before: by its
//! client IP, with nothing from the token trusted. The user is the configured claim
//! (`sub`), kept only as a 64-bit SHA-256 hash of the issuer and that claim
//! ([`User::hash`], and [`Claim`] for `[bola]`); neither the token nor the claim is
//! stored or logged.
//!
//! Verifications are cached per token (keyed by 128 bits of its SHA-256, at most
//! [`MAX_CACHED_TOKENS`]), so a session's repeated token costs one signature check; the
//! expiry is still checked on every request. The cache belongs to the compiled config,
//! so a reload (new keys, a new secret) starts it empty.

mod fetch;
pub mod jwks;
pub mod jwt;
pub mod keys;

use std::num::NonZeroUsize;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError};

use hyper::header::HeaderMap;
use lru::LruCache;
use sha2::{Digest, Sha256};

use crate::config::IdentityConfig;
use jwt::{Key, Material, Reject, Verified, Verifier};

/// Verified tokens remembered (≈ 100 bytes each).
pub const MAX_CACHED_TOKENS: usize = 16_384;
/// Shortest HS256 secret: RFC 7518 §3.2 wants a key as long as the hash (256 bits).
pub const MIN_SECRET_BYTES: usize = 32;
/// Most keys loaded from `key_files` (and the secret).
pub const MAX_KEYS: usize = 64;
/// Longest `leeway_secs`.
pub const MAX_LEEWAY_SECS: u64 = 300;

/// A verified user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct User {
    /// SHA-256 of the issuer and the user claim, 64 bits kept.
    pub hash: u64,
    /// How `[bola]` recognises a response that names this user as an object's owner;
    /// `None` when tokens may come from several issuers ([`Identity::compile`]). Never
    /// logged.
    pub claim: Option<Claim>,
}

/// The user claim, bound to its issuer: 64 bits of SHA-256 of the issuer's hash and the
/// claim. Answers name an owner without an issuer, so [`Claim::matches`] reads a value
/// under this claim's issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Claim {
    issuer: u64,
    hash: u64,
}

impl Claim {
    pub fn new(issuer: &str, claim: &str) -> Self {
        let issuer = crate::policy::hash("issuer", issuer);
        Self {
            issuer,
            hash: Self::of(issuer, claim),
        }
    }

    fn of(issuer: u64, value: &str) -> u64 {
        crate::policy::hash(&format!("user-claim:{issuer:016x}"), value)
    }

    /// Whether `value` (from an answer) is this claim.
    pub fn matches(&self, value: &str) -> bool {
        Self::of(self.issuer, value) == self.hash
    }
}

impl User {
    /// How the user is logged: 16 hex digits of the hash.
    pub fn id(&self) -> String {
        format!("{:016x}", self.hash)
    }
}

/// Where the token is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// A header; for `authorization`, the `Bearer` scheme.
    Header(String),
    Cookie(String),
}

impl Source {
    fn parse(spec: &str) -> Result<Self, String> {
        match spec.split_once(':') {
            Some(("header", h)) if !h.is_empty() => Ok(Source::Header(h.to_ascii_lowercase())),
            Some(("cookie", c)) if !c.is_empty() => Ok(Source::Cookie(c.to_string())),
            _ => Err(format!(
                "identity.token {spec:?}: expected header:<name> or cookie:<name>"
            )),
        }
    }

    /// The token, if exactly one is present. Two candidates (two `Authorization`
    /// headers, a cookie set twice) give none: the application might read the other.
    fn token<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let t = match self {
            Source::Header(name) => {
                let values = headers
                    .get_all(name.as_str())
                    .iter()
                    .map(|v| v.to_str().unwrap_or(""));
                let v = only_one(values)?.trim();
                match v.split_once(' ') {
                    Some((scheme, t)) if scheme.eq_ignore_ascii_case("bearer") => t.trim(),
                    _ if name == "authorization" => return None,
                    _ => v,
                }
            }
            Source::Cookie(name) => only_one(
                headers
                    .get_all("cookie")
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .flat_map(|v| v.split(';'))
                    .filter_map(|kv| {
                        let (k, v) = kv.split_once('=')?;
                        (k.trim() == name).then(|| v.trim())
                    }),
            )?,
        };
        (!t.is_empty()).then_some(t)
    }
}

/// The only item of `it`; none if it has none or several.
fn only_one<'a>(mut it: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let first = it.next()?;
    it.next().is_none().then_some(first)
}

/// What the token of a request gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// No token.
    None,
    Verified(User),
    Rejected(Reject),
}

#[derive(Clone, Copy)]
struct Cached {
    user: User,
    exp: u64,
    nbf: Option<u64>,
}

/// `[identity]`, compiled: the key material, where the token is, and the cache.
pub struct Identity {
    source: Source,
    verifier: Verifier,
    /// The behavioural engine's actor is the user (`user:<hash>`) instead of the IP.
    pub engine_actor: bool,
    /// Users carry their [`Claim`]: tokens come from one issuer.
    claims: bool,
    /// `jwks_url` and the keys fetched from it (attached by [`Identity::with_remote`]).
    jwks_url: Option<String>,
    remote: Option<Arc<jwks::RemoteKeys>>,
    cache: Mutex<LruCache<u128, Cached>>,
}

impl Identity {
    /// Reads the secret (from the config or its environment variable) and every key
    /// file. Every problem is an error naming the key.
    ///
    /// Users carry a [`Claim`] only when every token comes from one issuer: `issuer` is
    /// set, or all keys come from one place (the secret, or a single key file). With
    /// several signers and no pinned issuer, a claim may name different people at
    /// different issuers (one that lets users pick their `sub` could name anyone), and an
    /// answer naming an owner can't tell which.
    pub fn compile(c: &IdentityConfig) -> Result<Self, String> {
        let source = Source::parse(&c.token)?;
        let mut keys: Vec<Key> = Vec::new();
        let secret = match (&c.hs256_secret, &c.hs256_secret_env) {
            (Some(s), _) => Some(s.clone()),
            (None, Some(var)) => Some(std::env::var(var).map_err(|_| {
                format!("identity.hs256_secret_env: environment variable {var} is not set")
            })?),
            (None, None) => None,
        };
        if let Some(s) = secret {
            if s.len() < MIN_SECRET_BYTES {
                return Err(format!(
                    "identity: the HS256 secret must be at least {MIN_SECRET_BYTES} bytes"
                ));
            }
            keys.push(Key {
                kid: None,
                material: Material::Hmac(s.into_bytes()),
            });
        }
        for f in &c.key_files {
            keys.extend(keys::load(f)?);
        }
        if let Some(u) = &c.jwks_url {
            check_jwks_url(u)?;
            if !(60..=86_400).contains(&c.jwks_refresh_secs) {
                return Err("identity.jwks_refresh_secs must be 60 to 86400".into());
            }
        }
        if keys.is_empty() && c.jwks_url.is_none() {
            return Err(
                "identity: set hs256_secret_env (or hs256_secret), key_files or jwks_url: without a key no token can be verified"
                    .into(),
            );
        }
        if keys.len() > MAX_KEYS {
            return Err(format!("identity: more than {MAX_KEYS} keys"));
        }
        let sources = usize::from(c.hs256_secret.is_some() || c.hs256_secret_env.is_some())
            + c.key_files.len()
            + usize::from(c.jwks_url.is_some());
        Ok(Self {
            source,
            verifier: Verifier {
                keys,
                issuer: c.issuer.clone(),
                audience: c.audience.clone(),
                leeway: c.leeway_secs,
                user_claim: c.user_claim.clone(),
            },
            engine_actor: c.engine_actor,
            claims: c.issuer.is_some() || sources == 1,
            jwks_url: c.jwks_url.clone(),
            remote: None,
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(MAX_CACHED_TOKENS).expect("non-zero"),
            )),
        })
    }

    /// Uses the keys `remote` holds for `jwks_url` (the runtime's, kept across reloads).
    pub fn with_remote(mut self, remote: Arc<jwks::RemoteKeys>) -> Self {
        self.remote = self.jwks_url.is_some().then_some(remote);
        self
    }

    /// The verified user of a request at `now` (Unix seconds).
    pub fn check(&self, headers: &HeaderMap, now: u64) -> Outcome {
        let Some(token) = self.source.token(headers) else {
            return Outcome::None;
        };
        if token.len() > jwt::MAX_TOKEN_BYTES {
            return Outcome::Rejected(Reject::TooLarge);
        }
        let d = Sha256::digest(token.as_bytes());
        let key = u128::from_be_bytes(d[..16].try_into().expect("16 bytes"));
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied();
        if let Some(c) = cached {
            let v = Verified {
                user: String::new(),
                issuer: String::new(),
                exp: c.exp,
                nbf: c.nbf,
            };
            return match v.valid_at(now, self.verifier.leeway) {
                Ok(()) => Outcome::Verified(c.user),
                Err(r) => Outcome::Rejected(r),
            };
        }
        let fetched = match (&self.remote, &self.jwks_url) {
            (Some(r), Some(u)) => r.keys_for(u),
            _ => None,
        };
        let extra: &[Key] = fetched.as_deref().map_or(&[], Vec::as_slice);
        let result = self.verifier.verify_with(token, now, extra);
        if let (Err(Reject::Algorithm | Reject::Signature), Some(r)) = (&result, &self.remote) {
            // no key verifies it: perhaps the provider rotated its keys
            r.ask_refresh(now);
        }
        match result {
            Ok(v) => {
                let user = User {
                    hash: crate::policy::hash("user", &format!("{}\0{}", v.issuer, v.user)),
                    claim: self.claims.then(|| Claim::new(&v.issuer, &v.user)),
                };
                self.cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .put(
                        key,
                        Cached {
                            user,
                            exp: v.exp,
                            nbf: v.nbf,
                        },
                    );
                Outcome::Verified(user)
            }
            Err(r) => Outcome::Rejected(r),
        }
    }

    /// [`Identity::check`], counted in `pattern_guard_identity_tokens_total`.
    pub fn user(&self, headers: &HeaderMap, now: u64, counts: &TokenCounts) -> Option<User> {
        match self.check(headers, now) {
            Outcome::None => None,
            Outcome::Verified(u) => {
                counts.verified.fetch_add(1, Relaxed);
                Some(u)
            }
            Outcome::Rejected(r) => {
                match r.group() {
                    "expired" => &counts.expired,
                    "claims" => &counts.claims,
                    _ => &counts.invalid,
                }
                .fetch_add(1, Relaxed);
                None
            }
        }
    }
}

/// Tokens seen, by result (`pattern_guard_identity_tokens_total`).
#[derive(Default)]
pub struct TokenCounts {
    /// `jwks_url` fetches that worked / failed, and the keys the last one gave.
    pub jwks_ok: AtomicU64,
    pub jwks_failed: AtomicU64,
    pub jwks_keys: AtomicU64,
    pub verified: AtomicU64,
    /// Malformed, unsigned, unknown algorithm or key, bad signature, ambiguous.
    pub invalid: AtomicU64,
    /// `exp` past or `nbf` ahead.
    pub expired: AtomicU64,
    /// No `exp`, wrong `iss` or `aud`, no usable user claim.
    pub claims: AtomicU64,
}

/// Resolves relative `key_files` against the config file's directory.
/// `jwks_url`: `https://`, or `http://` to this machine (a sidecar, tests).
fn check_jwks_url(u: &str) -> Result<(), String> {
    let uri: hyper::Uri = u
        .parse()
        .map_err(|_| "identity.jwks_url is not a URL".to_string())?;
    let host = uri.host().unwrap_or("");
    match uri.scheme_str() {
        Some("https") if !host.is_empty() => Ok(()),
        Some("http") if ["127.0.0.1", "localhost", "[::1]", "::1"].contains(&host) => Ok(()),
        _ => Err(
            "identity.jwks_url must be https:// (http:// only to 127.0.0.1 or localhost)".into(),
        ),
    }
}

pub(crate) fn resolve_paths(c: &mut IdentityConfig, dir: &std::path::Path) {
    for f in &mut c.key_files {
        if f.is_relative() {
            *f = dir.join(&*f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::jwt::tests::{EC_PK8, RSA_PK8, SECRET, sign_with};
    use super::*;
    use crate::config::GatewayConfig;
    use hyper::header::HeaderValue;

    const NOW: u64 = 1_800_000_000;
    const TESTDATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/identity/testdata");

    fn identity(extra: &str) -> Identity {
        let cfg = GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n[identity]\nhs256_secret = \"{}\"\nkey_files = [\"{TESTDATA}/jwks.json\"]\n{extra}\n",
            std::str::from_utf8(SECRET).unwrap()
        ))
        .unwrap();
        Identity::compile(cfg.identity.as_ref().unwrap()).unwrap()
    }

    fn bearer(t: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {t}")).unwrap(),
        );
        h
    }

    fn token(sub: &str, exp: u64) -> String {
        sign_with(
            "HS256",
            "",
            &format!(r#"{{"sub":"{sub}","exp":{exp}}}"#),
            SECRET,
        )
    }

    #[test]
    fn jwks_urls_are_https_or_local() {
        for ok in [
            "https://idp.example/.well-known/jwks.json",
            "http://127.0.0.1:8080/jwks",
            "http://localhost/jwks",
        ] {
            assert!(check_jwks_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://idp.example/jwks",
            "ftp://idp.example/jwks",
            "jwks.json",
            "https:///jwks",
        ] {
            assert!(check_jwks_url(bad).is_err(), "{bad}");
        }
        // a jwks_url alone is enough keys; the refresh interval is bounded
        let cfg = |extra: &str| {
            GatewayConfig::from_toml_str(&format!(
                "upstream = \"http://x\"\n[identity]\njwks_url = \"https://idp.example/jwks\"\n{extra}"
            ))
        };
        let compile = |extra: &str| {
            Identity::compile(cfg(extra).unwrap().identity.as_ref().unwrap()).map(|_| ())
        };
        assert!(compile("").is_ok());
        assert!(
            compile("jwks_refresh_secs = 10\n")
                .unwrap_err()
                .contains("jwks_refresh_secs")
        );
    }

    #[test]
    fn bearer_tokens_from_every_key_source() {
        let id = identity("");
        let c = format!(r#"{{"sub":"u1","exp":{}}}"#, NOW + 60);
        let hs = sign_with("HS256", "", &c, SECRET);
        let rs = sign_with("RS256", r#","kid":"rsa-1""#, &c, RSA_PK8);
        let es = sign_with("ES256", r#","kid":"ec-1""#, &c, EC_PK8);
        let users: Vec<Outcome> = [hs, rs, es]
            .iter()
            .map(|t| id.check(&bearer(t), NOW))
            .collect();
        assert!(matches!(users[0], Outcome::Verified(_)), "{users:?}");
        assert!(users.iter().all(|u| *u == users[0]), "same user: {users:?}");
        let other = id.check(&bearer(&token("u2", NOW + 60)), NOW);
        assert_ne!(other, users[0]);
        assert_eq!(id.check(&HeaderMap::new(), NOW), Outcome::None);
    }

    #[test]
    fn only_one_unambiguous_token_counts() {
        let id = identity("");
        let t = token("u1", NOW + 60);
        let mut h = bearer(&t);
        h.append(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {t}")).unwrap(),
        );
        assert_eq!(
            id.check(&h, NOW),
            Outcome::None,
            "two Authorization headers"
        );
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!("Basic {t}")).unwrap(),
        );
        assert_eq!(id.check(&h, NOW), Outcome::None, "not Bearer");
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!("bearer   {t}")).unwrap(),
        );
        assert!(matches!(id.check(&h, NOW), Outcome::Verified(_)));

        let id = identity("token = \"cookie:jwt\"");
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            HeaderValue::from_str(&format!("a=1; jwt={t}")).unwrap(),
        );
        assert!(matches!(id.check(&h, NOW), Outcome::Verified(_)));
        h.append(
            "cookie",
            HeaderValue::from_str(&format!("jwt={t}")).unwrap(),
        );
        assert_eq!(id.check(&h, NOW), Outcome::None, "the cookie twice");
    }

    #[test]
    fn claims_only_when_tokens_come_from_one_issuer() {
        let claim = |id: &Identity, payload: &str| match id
            .check(&bearer(&sign_with("HS256", "", payload, SECRET)), NOW)
        {
            Outcome::Verified(u) => u.claim,
            other => panic!("{other:?}"),
        };
        let plain = format!(r#"{{"sub":"u1","exp":{}}}"#, NOW + 60);
        // the secret and a key file: two signers, no pinned issuer
        assert_eq!(claim(&identity(""), &plain), None);
        // a pinned issuer
        let pinned = identity("issuer = \"https://id.example\"");
        let with_iss = format!(
            r#"{{"sub":"u1","iss":"https://id.example","exp":{}}}"#,
            NOW + 60
        );
        let c = claim(&pinned, &with_iss).expect("one issuer");
        assert!(c.matches("u1") && !c.matches("u2"));
        assert_eq!(c, Claim::new("https://id.example", "u1"));
        // one key source
        let cfg = GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n[identity]\nhs256_secret = \"{}\"\n",
            std::str::from_utf8(SECRET).unwrap()
        ))
        .unwrap();
        let single = Identity::compile(cfg.identity.as_ref().unwrap()).unwrap();
        assert_eq!(claim(&single, &plain), Some(Claim::new("", "u1")));
        assert_ne!(Claim::new("", "u1"), Claim::new("https://id.example", "u1"));
    }

    #[test]
    fn cached_tokens_still_expire() {
        let id = identity("");
        let t = token("u1", NOW + 10);
        assert!(matches!(id.check(&bearer(&t), NOW), Outcome::Verified(_)));
        assert!(
            matches!(id.check(&bearer(&t), NOW + 40), Outcome::Verified(_)),
            "leeway"
        );
        assert_eq!(
            id.check(&bearer(&t), NOW + 41),
            Outcome::Rejected(Reject::Expired)
        );
        // a rejected token is not cached as valid
        let forged = format!("{}x", &t[..t.len() - 1]);
        assert!(matches!(
            id.check(&bearer(&forged), NOW),
            Outcome::Rejected(_)
        ));
    }

    #[test]
    fn config_errors_name_the_key() {
        let bad = |extra: &str| {
            let cfg = GatewayConfig::from_toml_str(&format!(
                "upstream = \"http://127.0.0.1:1\"\n[identity]\n{extra}\n"
            ));
            match cfg {
                Err(e) => e,
                Ok(c) => match Identity::compile(c.identity.as_ref().unwrap()) {
                    Err(e) => e,
                    Ok(_) => String::new(),
                },
            }
        };
        assert!(bad("").contains("hs256_secret_env"));
        assert!(bad("hs256_secret = \"short\"").contains("at least 32 bytes"));
        assert!(bad("hs256_secret_env = \"PG_TEST_UNSET_SECRET_VAR\"").contains("not set"));
        assert!(bad(&format!("key_files = [\"{TESTDATA}/rsa1024.pub.pem\"]")).contains("2048"));
        assert!(
            bad("token = \"query:jwt\"\nhs256_secret = \"0123456789abcdef0123456789abcdef\"")
                .contains("identity.token")
        );
        assert!(
            bad("leeway_secs = 3600\nhs256_secret = \"0123456789abcdef0123456789abcdef\"")
                .contains("leeway_secs")
        );
        assert!(
            bad("user_claim = \"\"\nhs256_secret = \"0123456789abcdef0123456789abcdef\"")
                .contains("user_claim")
        );
        assert!(bad("typo = 1").contains("unknown field"));
    }
}
