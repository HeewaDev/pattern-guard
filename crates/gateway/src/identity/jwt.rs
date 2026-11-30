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
pub(crate) mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};

    pub(crate) const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
    pub(crate) const RSA_PK8: &[u8] = include_bytes!("testdata/rsa.pk8");
    pub(crate) const RSA2_PK8: &[u8] = include_bytes!("testdata/rsa2.pk8");
    pub(crate) const EC_PK8: &[u8] = include_bytes!("testdata/ec.pk8");
    pub(crate) const RSA_PUB: &str = include_str!("testdata/rsa.pub.pem");
    const NOW: u64 = 1_800_000_000;

    pub(crate) fn sign_with(alg: &str, header_extra: &str, claims: &str, key: &[u8]) -> String {
        let header = format!(r#"{{"alg":"{alg}","typ":"JWT"{header_extra}}}"#);
        let msg = format!(
            "{}.{}",
            b64url_encode(header.as_bytes()),
            b64url_encode(claims.as_bytes())
        );
        let rng = SystemRandom::new();
        let sig = match alg {
            "HS256" => {
                let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
                mac.update(msg.as_bytes());
                mac.finalize().into_bytes().to_vec()
            }
            "RS256" => {
                let kp = RsaKeyPair::from_pkcs8(key).unwrap();
                let mut sig = vec![0; kp.public().modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng, msg.as_bytes(), &mut sig)
                    .unwrap();
                sig
            }
            "ES256" => {
                let kp = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    key,
                    &rng,
                )
                .unwrap();
                kp.sign(&rng, msg.as_bytes()).unwrap().as_ref().to_vec()
            }
            _ => Vec::new(),
        };
        format!("{msg}.{}", b64url_encode(&sig))
    }

    fn claims(extra: &str) -> String {
        format!(r#"{{"sub":"user-42","exp":{}{extra}}}"#, NOW + 600)
    }

    fn rsa_key() -> Key {
        let kp = RsaKeyPair::from_pkcs8(RSA_PK8).unwrap();
        let c: RsaPublicKeyComponents<Vec<u8>> = kp.public().into();
        Key {
            kid: Some("rsa-1".into()),
            material: Material::Rsa { n: c.n, e: c.e },
        }
    }

    fn ec_key() -> Key {
        let kp = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            EC_PK8,
            &SystemRandom::new(),
        )
        .unwrap();
        Key {
            kid: None,
            material: Material::P256(kp.public_key().as_ref().to_vec()),
        }
    }

    fn hmac_key() -> Key {
        Key {
            kid: None,
            material: Material::Hmac(SECRET.to_vec()),
        }
    }

    fn verifier(keys: Vec<Key>) -> Verifier {
        Verifier {
            keys,
            issuer: None,
            audience: None,
            leeway: 30,
            user_claim: "sub".into(),
        }
    }

    #[test]
    fn base64url_is_strict() {
        for s in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            assert_eq!(
                b64url_decode(&b64url_encode(s.as_bytes())).unwrap(),
                s.as_bytes()
            );
        }
        assert_eq!(b64url_encode(b"\xfb\xff"), "-_8");
        assert!(b64url_decode("Zm9v=").is_none(), "no padding");
        assert!(b64url_decode("Zm+v").is_none(), "standard alphabet");
        assert!(b64url_decode("Zh").is_none(), "non-canonical trailing bits");
        assert!(b64url_decode("Z").is_none());
        assert_eq!(b64_decode("Zm9v\nYmE=").unwrap(), b"fooba");
        assert!(b64_decode("Zm9vYg===").is_none());
    }

    #[test]
    fn verifies_hs256_rs256_and_es256() {
        let v = verifier(vec![hmac_key(), rsa_key(), ec_key()]);
        for (alg, key) in [("HS256", SECRET), ("RS256", RSA_PK8), ("ES256", EC_PK8)] {
            let t = sign_with(alg, "", &claims(r#","iss":"https://id""#), key);
            let got = v.verify(&t, NOW).unwrap_or_else(|e| panic!("{alg}: {e:?}"));
            assert_eq!(
                (got.user.as_str(), got.issuer.as_str()),
                ("user-42", "https://id")
            );
        }
        // a numeric subject
        let t = sign_with(
            "HS256",
            "",
            &format!(r#"{{"sub":42,"exp":{}}}"#, NOW + 5),
            SECRET,
        );
        assert_eq!(v.verify(&t, NOW).unwrap().user, "42");
    }

    #[test]
    fn alg_none_and_unknown_algorithms_are_refused() {
        let v = verifier(vec![hmac_key(), rsa_key()]);
        let c = b64url_encode(claims("").as_bytes());
        for header in [
            r#"{"alg":"none"}"#,
            r#"{"alg":"None"}"#,
            r#"{"alg":"NONE","typ":"JWT"}"#,
            r#"{"alg":"HS512"}"#,
            r#"{"alg":"PS256"}"#,
            r#"{"alg":""}"#,
        ] {
            let h = b64url_encode(header.as_bytes());
            assert_eq!(
                v.verify(&format!("{h}.{c}."), NOW),
                Err(Reject::Algorithm),
                "{header}"
            );
        }
        let h = b64url_encode(br#"{"typ":"JWT"}"#);
        assert_eq!(v.verify(&format!("{h}.{c}.x"), NOW), Err(Reject::Malformed));
        // an HS256 token where only an RSA key is configured: nothing to check it with
        let only_rsa = verifier(vec![rsa_key()]);
        let t = sign_with("HS256", "", &claims(""), SECRET);
        assert_eq!(only_rsa.verify(&t, NOW), Err(Reject::Algorithm));
    }

    #[test]
    fn key_confusion_fails() {
        // The classic attack: sign HS256 with the server's RSA *public* key as the HMAC
        // secret, hoping the verifier uses "the key" with the algorithm the token names.
        let v = verifier(vec![rsa_key()]);
        let forged = sign_with("HS256", "", &claims(""), RSA_PUB.as_bytes());
        assert_eq!(v.verify(&forged, NOW), Err(Reject::Algorithm));
        // with an HMAC secret configured as well, the forgery is checked against the
        // secret only, and fails
        let v = verifier(vec![rsa_key(), hmac_key()]);
        assert_eq!(v.verify(&forged, NOW), Err(Reject::Signature));
        // an RS256 signature presented as ES256 (and the reverse)
        let rs = sign_with("RS256", "", &claims(""), RSA_PK8);
        let v = verifier(vec![rsa_key(), ec_key()]);
        let (_, rest) = rs.split_once('.').unwrap();
        let es_header = b64url_encode(br#"{"alg":"ES256"}"#);
        assert_eq!(
            v.verify(&format!("{es_header}.{rest}"), NOW),
            Err(Reject::Signature)
        );
        // a token that brings its own key in the header is checked with ours
        let embedded = sign_with(
            "RS256",
            r#","jwk":{"kty":"RSA","n":"x","e":"AQAB"}"#,
            &claims(""),
            RSA2_PK8,
        );
        assert_eq!(v.verify(&embedded, NOW), Err(Reject::Signature));
    }

    #[test]
    fn forged_or_tampered_signatures_fail() {
        let v = verifier(vec![hmac_key(), rsa_key(), ec_key()]);
        for (alg, key) in [("HS256", SECRET), ("RS256", RSA_PK8), ("ES256", EC_PK8)] {
            let t = sign_with(alg, "", &claims(""), key);
            // another subject, same signature
            let (h, rest) = t.split_once('.').unwrap();
            let (_, sig) = rest.split_once('.').unwrap();
            let evil =
                b64url_encode(format!(r#"{{"sub":"admin","exp":{}}}"#, NOW + 600).as_bytes());
            assert_eq!(
                v.verify(&format!("{h}.{evil}.{sig}"), NOW),
                Err(Reject::Signature),
                "{alg}"
            );
            // a flipped signature bit
            let mut raw = b64url_decode(sig).unwrap();
            raw[3] ^= 1;
            let flipped = format!(
                "{h}.{}.{}",
                rest.split_once('.').unwrap().0,
                b64url_encode(&raw)
            );
            assert_eq!(v.verify(&flipped, NOW), Err(Reject::Signature), "{alg}");
            // no signature at all
            let bare = format!("{h}.{}.", rest.split_once('.').unwrap().0);
            assert_eq!(v.verify(&bare, NOW), Err(Reject::Signature), "{alg}");
        }
        // signed by a key the gateway doesn't have
        let other = sign_with("RS256", "", &claims(""), RSA2_PK8);
        assert_eq!(v.verify(&other, NOW), Err(Reject::Signature));
        // an HS256 secret that differs in one byte
        let mut near = SECRET.to_vec();
        near[0] ^= 1;
        let t = sign_with("HS256", "", &claims(""), &near);
        assert_eq!(v.verify(&t, NOW), Err(Reject::Signature));
    }

    #[test]
    fn expiry_and_not_before_with_leeway() {
        let v = verifier(vec![hmac_key()]);
        let at = |exp: u64, extra: &str| {
            let t = sign_with(
                "HS256",
                "",
                &format!(r#"{{"sub":"u","exp":{exp}{extra}}}"#),
                SECRET,
            );
            v.verify(&t, NOW)
        };
        assert!(at(NOW, "").is_ok());
        assert!(at(NOW - 30, "").is_ok(), "within the leeway");
        assert_eq!(at(NOW - 31, ""), Err(Reject::Expired));
        assert!(at(NOW + 60, &format!(r#","nbf":{}"#, NOW + 30)).is_ok());
        assert_eq!(
            at(NOW + 60, &format!(r#","nbf":{}"#, NOW + 31)),
            Err(Reject::NotYetValid)
        );
        assert!(at(NOW + 60, r#","nbf":1.5e9"#).is_ok(), "fractional dates");
        let t = sign_with("HS256", "", r#"{"sub":"u"}"#, SECRET);
        assert_eq!(v.verify(&t, NOW), Err(Reject::NoExpiry), "exp is required");
        let t = sign_with("HS256", "", r#"{"sub":"u","exp":"tomorrow"}"#, SECRET);
        assert_eq!(v.verify(&t, NOW), Err(Reject::NoExpiry));
        let t = sign_with("HS256", "", r#"{"sub":"u","exp":-1}"#, SECRET);
        assert_eq!(v.verify(&t, NOW), Err(Reject::NoExpiry));
        // an expired token is refused before its signature is checked
        let t = sign_with(
            "HS256",
            "",
            &format!(r#"{{"sub":"u","exp":{}}}"#, NOW - 99),
            b"wrong-wrong-wrong-wrong-wrong-wrong",
        );
        assert_eq!(v.verify(&t, NOW), Err(Reject::Expired));
    }

    #[test]
    fn issuer_audience_and_user_claim() {
        let mut v = verifier(vec![hmac_key()]);
        v.issuer = Some("https://id.example".into());
        v.audience = Some("shop".into());
        let t = |c: &str| sign_with("HS256", "", c, SECRET);
        let e = NOW + 60;
        let ok = format!(r#"{{"sub":"u","exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
        assert!(v.verify(&t(&ok), NOW).is_ok());
        let arr =
            format!(r#"{{"sub":"u","exp":{e},"iss":"https://id.example","aud":["x","shop"]}}"#);
        assert!(v.verify(&t(&arr), NOW).is_ok());
        let other_iss = format!(r#"{{"sub":"u","exp":{e},"iss":"https://evil","aud":"shop"}}"#);
        assert_eq!(v.verify(&t(&other_iss), NOW), Err(Reject::Issuer));
        let no_iss = format!(r#"{{"sub":"u","exp":{e},"aud":"shop"}}"#);
        assert_eq!(v.verify(&t(&no_iss), NOW), Err(Reject::Issuer));
        let other_aud =
            format!(r#"{{"sub":"u","exp":{e},"iss":"https://id.example","aud":"admin"}}"#);
        assert_eq!(v.verify(&t(&other_aud), NOW), Err(Reject::Audience));
        let no_sub = format!(r#"{{"exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
        assert_eq!(v.verify(&t(&no_sub), NOW), Err(Reject::NoUser));
        let empty = format!(r#"{{"sub":" ","exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
        assert_eq!(v.verify(&t(&empty), NOW), Err(Reject::NoUser));
        let obj =
            format!(r#"{{"sub":{{"id":1}},"exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
        assert_eq!(v.verify(&t(&obj), NOW), Err(Reject::NoUser));
        let mut v = verifier(vec![hmac_key()]);
        v.user_claim = "uid".into();
        let uid = format!(r#"{{"sub":"ignored","uid":"7","exp":{e}}}"#);
        assert_eq!(v.verify(&t(&uid), NOW).unwrap().user, "7");
    }

    #[test]
    fn structure_is_strict() {
        let v = verifier(vec![hmac_key()]);
        let good = sign_with("HS256", "", &claims(""), SECRET);
        assert!(v.verify(&good, NOW).is_ok());
        assert_eq!(v.verify("a.b", NOW), Err(Reject::Malformed));
        assert_eq!(v.verify(&format!("{good}.x"), NOW), Err(Reject::Malformed));
        assert_eq!(v.verify("", NOW), Err(Reject::Malformed));
        let big = "a".repeat(MAX_TOKEN_BYTES + 1);
        assert_eq!(v.verify(&big, NOW), Err(Reject::TooLarge));
        // duplicate claims: two readers could pick different users
        let dup = sign_with(
            "HS256",
            "",
            &format!(r#"{{"sub":"victim","sub":"attacker","exp":{}}}"#, NOW + 60),
            SECRET,
        );
        assert_eq!(v.verify(&dup, NOW), Err(Reject::Malformed));
        let dup_alg = sign_with("HS256", r#","alg":"none""#, &claims(""), SECRET);
        assert_eq!(v.verify(&dup_alg, NOW), Err(Reject::Malformed));
        let crit = sign_with(
            "HS256",
            r#","crit":["b64"],"b64":false"#,
            &claims(""),
            SECRET,
        );
        assert_eq!(v.verify(&crit, NOW), Err(Reject::Critical));
        let not_object = sign_with("HS256", "", "[1,2]", SECRET);
        assert_eq!(v.verify(&not_object, NOW), Err(Reject::Malformed));
        // padding or the standard alphabet in a part
        let (h, rest) = good.split_once('.').unwrap();
        assert_eq!(
            v.verify(&format!("{h}=.{rest}"), NOW),
            Err(Reject::Malformed)
        );
    }

    #[test]
    fn kid_selects_the_key_and_tries_are_capped() {
        let mut other = rsa_key();
        other.kid = Some("old".into());
        if let Material::Rsa { n, .. } = &mut other.material {
            n[5] ^= 1; // not the signing key
        }
        let good = rsa_key(); // kid rsa-1
        let v = verifier(vec![other.clone(), good.clone()]);
        let t = sign_with("RS256", r#","kid":"rsa-1""#, &claims(""), RSA_PK8);
        assert!(v.verify(&t, NOW).is_ok());
        let wrong_kid = sign_with("RS256", r#","kid":"old""#, &claims(""), RSA_PK8);
        assert_eq!(v.verify(&wrong_kid, NOW), Err(Reject::Signature));
        let no_kid = sign_with("RS256", "", &claims(""), RSA_PK8);
        assert!(v.verify(&no_kid, NOW).is_ok(), "every key of the algorithm");
        // an unknown kid falls back to keys without one (a PEM file)
        let mut pem = good.clone();
        pem.kid = None;
        let v = verifier(vec![other.clone(), pem]);
        let unknown = sign_with("RS256", r#","kid":"new""#, &claims(""), RSA_PK8);
        assert!(v.verify(&unknown, NOW).is_ok());
        // never more than MAX_KEY_TRIES keys for one token
        let mut keys = vec![other.clone(); MAX_KEY_TRIES];
        keys.iter_mut().for_each(|k| k.kid = None);
        keys.push(good);
        let v = verifier(keys);
        assert_eq!(v.verify(&no_kid, NOW), Err(Reject::Signature));
    }
}
