//! JSON Web Token verification (RFC 7519 / 7515, compact form only).
//!
//! Only what the gateway needs, done strictly:
//!
//! * **The key decides the algorithm.** Every configured [`Key`] has one algorithm,
//!   fixed when it was loaded (an HS256 secret, an RSA key for RS256, a P-256 key for
//!   ES256). A token's `alg` header only selects among the keys of that algorithm, so
//!   `alg: none`, an unknown algorithm or a token that claims HS256 while the gateway
//!   holds an RSA key (the classic key-confusion attack: the public key used as an HMAC
//!   secret) has no key and fails. `jwk`, `jku`, `x5u` and `x5c` header parameters are
//!   ignored: a token never brings its own key. A `crit` header is refused, since no
//!   extension is understood.
//! * **Claims before signatures, both required.** `exp` must be present and not past
//!   (with `leeway`), `nbf` not in the future, `iss` and `aud` must match when
//!   configured, and the user claim must be a non-empty string or an integer. These cheap
//!   checks run first, so an expired or foreign token never costs a signature check; the
//!   signature is then verified with each candidate key (at most [`MAX_KEY_TRIES`]).
//! * **Strict encoding.** base64url without padding and with canonical trailing bits,
//!   tokens of at most [`MAX_TOKEN_BYTES`], JSON objects only, and no duplicate
//!   top-level names in the header or the claims (two readers that pick different
//!   duplicates would disagree on who the user is).
//!
//! HS256 uses `hmac` + `sha2` with a constant-time comparison; RS256 (PKCS #1 v1.5,
//! 2048–8192-bit keys) and ES256 (P-256, the 64-byte `r || s` form) use `ring`.

use std::collections::HashMap;
use std::fmt;

use hmac::{Hmac, Mac};
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::{Deserialize, de};
use serde_json::Value;
use sha2::Sha256;

/// Longest token read. Real tokens are well under 2 KiB; the cap bounds the work an
/// arbitrary header can cause.
pub const MAX_TOKEN_BYTES: usize = 8 * 1024;
/// Most keys tried for one token (keys of its algorithm whose `kid` doesn't rule them
/// out). A token without a `kid` against many keys would otherwise cost one signature
/// check per key.
pub const MAX_KEY_TRIES: usize = 4;
/// Longest user claim accepted.
pub const MAX_USER_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Hs256,
    Rs256,
    Es256,
}

impl Alg {
    pub fn as_str(self) -> &'static str {
        match self {
            Alg::Hs256 => "HS256",
            Alg::Rs256 => "RS256",
            Alg::Es256 => "ES256",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "HS256" => Some(Alg::Hs256),
            "RS256" => Some(Alg::Rs256),
            "ES256" => Some(Alg::Es256),
            _ => None,
        }
    }
}

/// Key material; its kind fixes the algorithm.
#[derive(Clone)]
pub enum Material {
    /// An HS256 secret (at least 32 bytes).
    Hmac(Vec<u8>),
    /// An RSA public key: big-endian modulus and exponent, without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// A P-256 public key as an uncompressed point (`0x04 || x || y`).
    P256(Vec<u8>),
}

/// A verification key: its material, the algorithm it implies and an optional `kid`.
#[derive(Clone)]
pub struct Key {
    pub kid: Option<String>,
    pub material: Material,
}

impl Key {
    pub fn alg(&self) -> Alg {
        match self.material {
            Material::Hmac(_) => Alg::Hs256,
            Material::Rsa { .. } => Alg::Rs256,
            Material::P256(_) => Alg::Es256,
        }
    }

    fn verifies(&self, message: &[u8], sig: &[u8]) -> bool {
        match &self.material {
            Material::Hmac(secret) => {
                let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
                    return false;
                };
                mac.update(message);
                mac.verify_slice(sig).is_ok()
            }
            Material::Rsa { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, sig)
                .is_ok(),
            Material::P256(point) => {
                sig.len() == 64
                    && UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                        .verify(message, sig)
                        .is_ok()
            }
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // never the secret
        write!(f, "Key({}, kid {:?})", self.alg().as_str(), self.kid)
    }
}

/// Why a token gives no identity. Grouped for the metrics by [`Reject::group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    TooLarge,
    Malformed,
    /// `alg` is `none`, unknown, or no configured key has it.
    Algorithm,
    /// A `crit` header: an extension this verifier doesn't implement.
    Critical,
    /// No candidate key verifies the signature.
    Signature,
    Expired,
    NotYetValid,
    /// `exp` missing or not a number.
    NoExpiry,
    Issuer,
    Audience,
    /// The user claim is missing, empty, too long or not a string or integer.
    NoUser,
}

impl Reject {
    /// The `result` label of `pattern_guard_identity_tokens_total`.
    pub fn group(self) -> &'static str {
        match self {
            Reject::Expired | Reject::NotYetValid => "expired",
            Reject::NoExpiry | Reject::Issuer | Reject::Audience | Reject::NoUser => "claims",
            _ => "invalid",
        }
    }
}

/// What a verified token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The user claim (`sub` by default), integers as decimal text.
    pub user: String,
    /// The `iss` claim, or empty.
    pub issuer: String,
    pub exp: u64,
    pub nbf: Option<u64>,
}

impl Verified {
    /// Whether the token is valid at `now` (Unix seconds), with `leeway`.
    pub fn valid_at(&self, now: u64, leeway: u64) -> Result<(), Reject> {
        if now > self.exp.saturating_add(leeway) {
            return Err(Reject::Expired);
        }
        if self.nbf.is_some_and(|nbf| nbf > now.saturating_add(leeway)) {
            return Err(Reject::NotYetValid);
        }
        Ok(())
    }
}

pub struct Verifier {
    pub keys: Vec<Key>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub leeway: u64,
    pub user_claim: String,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Value>,
}

impl Verifier {
    /// Verifies a compact JWS `token` at `now` (Unix seconds).
    pub fn verify(&self, token: &str, now: u64) -> Result<Verified, Reject> {
        self.verify_with(token, now, &[])
    }

    /// [`verify`](Self::verify) with `extra` keys too (those fetched from `jwks_url`).
    pub fn verify_with(&self, token: &str, now: u64, extra: &[Key]) -> Result<Verified, Reject> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(Reject::TooLarge);
        }
        let mut parts = token.split('.');
        let (Some(h64), Some(p64), Some(s64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Reject::Malformed);
        };
        let header: Header = decode_json(h64)?;
        if header.crit.is_some() {
            return Err(Reject::Critical);
        }
        let alg = Alg::parse(&header.alg).ok_or(Reject::Algorithm)?;
        let candidates = self.candidates(alg, header.kid.as_deref(), extra);
        if candidates.is_empty() {
            return Err(Reject::Algorithm);
        }
        let claims: Claims = decode_json(p64)?;
        let verified = self.check_claims(&claims.0)?;
        verified.valid_at(now, self.leeway)?;
        if s64.is_empty() {
            return Err(Reject::Signature);
        }
        let sig = b64url_decode(s64).ok_or(Reject::Malformed)?;
        let message = &token.as_bytes()[..h64.len() + 1 + p64.len()];
        if candidates.iter().any(|k| k.verifies(message, &sig)) {
            Ok(verified)
        } else {
            Err(Reject::Signature)
        }
    }

    /// The keys of `alg` that may have signed a token with this `kid`: those with that
    /// exact `kid` if there are any, else those without a `kid`; without a `kid` in the
    /// token, every key of `alg`. At most [`MAX_KEY_TRIES`].
    fn candidates<'k>(&'k self, alg: Alg, kid: Option<&str>, extra: &'k [Key]) -> Vec<&'k Key> {
        let of_alg = || {
            self.keys
                .iter()
                .chain(extra)
                .filter(move |k| k.alg() == alg)
        };
        let mut keys: Vec<&Key> = match kid {
            Some(kid) => {
                let exact: Vec<&Key> = of_alg().filter(|k| k.kid.as_deref() == Some(kid)).collect();
                if exact.is_empty() {
                    of_alg().filter(|k| k.kid.is_none()).collect()
                } else {
                    exact
                }
            }
            None => of_alg().collect(),
        };
        keys.truncate(MAX_KEY_TRIES);
        keys
    }

    fn check_claims(&self, c: &HashMap<String, Value>) -> Result<Verified, Reject> {
        let exp = c
            .get("exp")
            .and_then(numeric_date)
            .ok_or(Reject::NoExpiry)?;
        let nbf = match c.get("nbf") {
            None => None,
            Some(v) => Some(numeric_date(v).ok_or(Reject::NotYetValid)?),
        };
        let issuer = match c.get("iss") {
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err(Reject::Issuer),
            None => String::new(),
        };
        if self.issuer.as_ref().is_some_and(|want| *want != issuer) {
            return Err(Reject::Issuer);
        }
        if let Some(want) = &self.audience {
            let ok = match c.get("aud") {
                Some(Value::String(s)) => s == want,
                Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(want)),
                _ => false,
            };
            if !ok {
                return Err(Reject::Audience);
            }
        }
        let user = match c.get(&self.user_claim) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) if n.is_u64() || n.is_i64() => n.to_string(),
            _ => return Err(Reject::NoUser),
        };
        if user.is_empty() || user.len() > MAX_USER_BYTES {
            return Err(Reject::NoUser);
        }
        Ok(Verified {
            user,
            issuer,
            exp,
            nbf,
        })
    }
}

/// A NumericDate (RFC 7519 §2): seconds since the epoch, possibly fractional; negative
/// or non-finite values are not dates.
fn numeric_date(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    let f = v.as_f64()?;
    (f.is_finite() && f >= 0.0).then(|| f.min(u64::MAX as f64) as u64)
}

fn decode_json<T: de::DeserializeOwned>(part: &str) -> Result<T, Reject> {
    let bytes = b64url_decode(part).ok_or(Reject::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| Reject::Malformed)
}

/// The claims set: a JSON object whose top-level names are unique.
struct Claims(HashMap<String, Value>);

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Claims;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Claims, A::Error> {
                let mut out = HashMap::new();
                while let Some((k, v)) = m.next_entry::<String, Value>()? {
                    if out.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate claim"));
                    }
                }
                Ok(Claims(out))
            }
        }
        d.deserialize_map(V)
    }
}

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Strict base64url without padding (RFC 7515 §2): only the URL-safe alphabet, no `=`,
/// and the unused bits of the last character must be zero (one encoding per value).
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    decode(s.as_bytes(), URL)
}

/// Standard base64 as in PEM bodies: whitespace ignored, `=` padding optional.
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let body = {
        let mut end = clean.len();
        while end > 0 && clean[end - 1] == b'=' {
            end -= 1;
        }
        if clean.len() - end > 2 {
            return None;
        }
        &clean[..end]
    };
    decode(body, STD)
}

fn decode(s: &[u8], alphabet: &[u8; 64]) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let value = |c: u8| alphabet.iter().position(|&a| a == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut acc = 0u32;
        for &c in chunk {
            acc = (acc << 6) | value(c)?;
        }
        match chunk.len() {
            4 => out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]),
            3 => {
                if acc & 0b11 != 0 {
                    return None;
                }
                out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]);
            }
            2 => {
                if acc & 0b1111 != 0 {
                    return None;
                }
                out.push((acc >> 4) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// base64url without padding (tests and the demo shop's tokens).
pub fn b64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(URL[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests;
