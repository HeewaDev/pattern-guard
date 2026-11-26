//! Verification keys from files: PEM public keys and JWKS documents.
//!
//! * **PEM**: `PUBLIC KEY` blocks (SubjectPublicKeyInfo) holding an RSA key or a P-256
//!   key, and `RSA PUBLIC KEY` blocks (PKCS #1). A file may hold several. Private keys
//!   and certificates are refused with a hint, so a private key is never loaded by
//!   mistake.
//! * **JWKS** (a file starting with `{`): the `keys` of type `RSA` and `EC` / `P-256`
//!   meant for signatures. Keys marked for encryption (`use: enc`), whose `key_ops` lack
//!   `verify`, whose `alg` is another algorithm (PS256, RS512, …), symmetric (`oct`) or
//!   on other curves are skipped; a file without one usable key is an error.
//!
//! The key type fixes the algorithm (RSA → RS256, P-256 → ES256). RSA keys must have
//! 2048 to 8192 bits and an odd exponent ≥ 3 (what `ring` verifies with).

use std::path::Path;

use serde::Deserialize;

use super::jwt::{Key, Material, b64_decode, b64url_decode};

/// Largest key file read.
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;

/// Every key in `path`, or an error naming the file.
pub fn load(path: &Path) -> Result<Vec<Key>, String> {
    let what = format!("identity.key_files: {}", path.display());
    let meta = std::fs::metadata(path).map_err(|e| format!("{what}: {e}"))?;
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(format!("{what}: larger than 1 MiB"));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{what}: {e}"))?;
    let keys = if text.trim_start().starts_with('{') {
        jwks(&text)
    } else {
        pem(&text)
    }
    .map_err(|e| format!("{what}: {e}"))?;
    if keys.is_empty() {
        return Err(format!(
            "{what}: no usable RS256 or ES256 public key (RSA 2048–8192 bits, EC P-256)"
        ));
    }
    Ok(keys)
}

/// The keys of the PEM blocks in `text`.
pub fn pem(text: &str) -> Result<Vec<Key>, String> {
    let mut keys = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let label_end = after.find("-----").ok_or("an unterminated PEM header")?;
        let label = &after[..label_end];
        let body_start = &after[label_end + 5..];
        let end_marker = format!("-----END {label}-----");
        let body_end = body_start
            .find(&end_marker)
            .ok_or_else(|| format!("no END line for {label}"))?;
        let der =
            b64_decode(&body_start[..body_end]).ok_or_else(|| format!("{label}: bad base64"))?;
        let material = match label {
            "PUBLIC KEY" => spki(&der)?,
            "RSA PUBLIC KEY" => rsa_public_key(&der)?,
            l if l.contains("PRIVATE KEY") => {
                return Err(format!(
                    "{l}: a private key; give the public key (openssl pkey -pubout)"
                ));
            }
            "CERTIFICATE" => {
                return Err(
                    "a certificate; give its public key (openssl x509 -pubkey -noout)".into(),
                );
            }
            l => return Err(format!("unsupported PEM block {l:?}")),
        };
        keys.push(Key {
            kid: None,
            material,
        });
        rest = &body_start[body_end + end_marker.len()..];
    }
    Ok(keys)
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    use_: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

/// The signature keys of a JWKS document (see the module docs for what is skipped).
pub fn jwks(text: &str) -> Result<Vec<Key>, String> {
    let set: Jwks = serde_json::from_str(text).map_err(|e| format!("not a JWKS: {e}"))?;
    let mut keys = Vec::new();
    for (i, k) in set.keys.into_iter().enumerate() {
        let for_signatures = k.use_.as_deref().is_none_or(|u| u == "sig")
            && k.key_ops
                .as_ref()
                .is_none_or(|ops| ops.iter().any(|o| o == "verify"));
        if !for_signatures {
            continue;
        }
        // base64url as RFC 7518 says; trailing padding tolerated in a config file
        let field = |v: &Option<String>, name: &str| -> Result<Vec<u8>, String> {
            let v = v
                .as_deref()
                .ok_or_else(|| format!("key {i}: no {name:?}"))?;
            b64url_decode(v.trim_end_matches('='))
                .ok_or_else(|| format!("key {i}: {name:?} is not base64url"))
        };
        let material = match (k.kty.as_str(), k.alg.as_deref()) {
            ("RSA", None | Some("RS256")) => rsa(
                strip_zeros(&field(&k.n, "n")?),
                strip_zeros(&field(&k.e, "e")?),
            )
            .map_err(|e| format!("key {i}: {e}"))?,
            ("EC", None | Some("ES256")) if k.crv.as_deref() == Some("P-256") => {
                let (x, y) = (field(&k.x, "x")?, field(&k.y, "y")?);
                if x.len() != 32 || y.len() != 32 {
                    return Err(format!("key {i}: P-256 coordinates must be 32 bytes"));
                }
                let mut point = Vec::with_capacity(65);
                point.push(4);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                Material::P256(point)
            }
            _ => continue, // oct, OKP, other curves, other algorithms
        };
        keys.push(Key {
            kid: k.kid,
            material,
        });
    }
    Ok(keys)
}

fn strip_zeros(b: &[u8]) -> Vec<u8> {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    b[first..].to_vec()
}

fn rsa(n: Vec<u8>, e: Vec<u8>) -> Result<Material, String> {
    if !(256..=1024).contains(&n.len()) {
        return Err(format!(
            "RSA keys must have 2048 to 8192 bits (this one has {})",
            n.len() * 8
        ));
    }
    let odd = e.last().is_some_and(|b| b & 1 == 1);
    if e.is_empty() || e.len() > 4 || !odd || (e.len() == 1 && e[0] < 3) {
        return Err("unsupported RSA exponent".into());
    }
    Ok(Material::Rsa { n, e })
}

// ---- a minimal DER reader: just enough for SubjectPublicKeyInfo ----

/// OID 1.2.840.113549.1.1.1
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// OID 1.2.840.10045.2.1
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID 1.2.840.10045.3.1.7 (P-256)
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// The next element: `(tag, contents)`.
    fn next(&mut self) -> Result<(u8, &'a [u8]), String> {
        let bad = || "malformed DER".to_string();
        let (&tag, rest) = self.0.split_first().ok_or_else(bad)?;
        let (&first, mut rest) = rest.split_first().ok_or_else(bad)?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 2 || rest.len() < n {
                return Err(bad());
            }
            let len = rest[..n]
                .iter()
                .fold(0usize, |a, &b| (a << 8) | usize::from(b));
            rest = &rest[n..];
            len
        };
        if rest.len() < len {
            return Err(bad());
        }
        let (contents, after) = rest.split_at(len);
        self.0 = after;
        Ok((tag, contents))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        match self.next()? {
            (t, c) if t == tag => Ok(c),
            _ => Err("unexpected DER structure".into()),
        }
    }
}

/// SubjectPublicKeyInfo ::= SEQUENCE { SEQUENCE { OID, params }, BIT STRING }
fn spki(der: &[u8]) -> Result<Material, String> {
    let mut outer = Der(Der(der).expect(0x30)?);
    let mut alg = Der(outer.expect(0x30)?);
    let oid = alg.expect(0x06)?;
    let bits = outer.expect(0x03)?;
    let key = match bits.split_first() {
        Some((0, key)) => key,
        _ => return Err("malformed public key bits".into()),
    };
    if oid == RSA_ENCRYPTION {
        return rsa_public_key(key);
    }
    if oid == EC_PUBLIC_KEY {
        if alg.expect(0x06)? != PRIME256V1 {
            return Err("only the P-256 curve is supported for EC keys (ES256)".into());
        }
        if key.len() != 65 || key[0] != 4 {
            return Err("EC key: expected an uncompressed P-256 point".into());
        }
        return Ok(Material::P256(key.to_vec()));
    }
    Err("unsupported key type (RSA and EC P-256 public keys are)".into())
}

/// RSAPublicKey ::= SEQUENCE { INTEGER n, INTEGER e }
fn rsa_public_key(der: &[u8]) -> Result<Material, String> {
    let mut seq = Der(Der(der).expect(0x30)?);
    let n = strip_zeros(seq.expect(0x02)?);
    let e = strip_zeros(seq.expect(0x02)?);
    rsa(n, e)
}

#[cfg(test)]
mod tests {
    use super::super::jwt::Alg;
    use super::*;

    const TESTDATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/identity/testdata");

    fn file(name: &str) -> std::path::PathBuf {
        Path::new(TESTDATA).join(name)
    }

    #[test]
    fn pem_files() {
        let rsa = load(&file("rsa.pub.pem")).unwrap();
        assert_eq!(rsa.len(), 1);
        assert_eq!(rsa[0].alg(), Alg::Rs256);
        let ec = load(&file("ec.pub.pem")).unwrap();
        assert_eq!(ec[0].alg(), Alg::Es256);
        // PKCS #1 gives the same key as SubjectPublicKeyInfo
        let pkcs1 = load(&file("rsa.pkcs1.pem")).unwrap();
        match (&rsa[0].material, &pkcs1[0].material) {
            (Material::Rsa { n: a, e: x }, Material::Rsa { n: b, e: y }) => {
                assert_eq!((a, x), (b, y))
            }
            _ => panic!("not RSA"),
        }
        // several blocks in one file
        let both = format!(
            "{}\n{}",
            std::fs::read_to_string(file("rsa.pub.pem")).unwrap(),
            std::fs::read_to_string(file("ec.pub.pem")).unwrap()
        );
        assert_eq!(pem(&both).unwrap().len(), 2);
    }

    #[test]
    fn weak_or_wrong_keys_are_refused() {
        let e = load(&file("rsa1024.pub.pem")).unwrap_err();
        assert!(e.contains("2048 to 8192 bits"), "{e}");
        let e = load(&file("ec384.pub.pem")).unwrap_err();
        assert!(e.contains("P-256"), "{e}");
        let e = pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").unwrap_err();
        assert!(e.contains("private key"), "{e}");
        let e = pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap_err();
        assert!(e.contains("certificate"), "{e}");
        assert!(pem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").is_err());
        assert!(pem("-----BEGIN PUBLIC KEY-----\nAAAA").is_err());
        let e = load(&file("missing.pem")).unwrap_err();
        assert!(
            e.contains("identity.key_files") && e.contains("missing.pem"),
            "{e}"
        );
        let dir = std::env::temp_dir().join(format!("pg-keys-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("empty.pem"), "nothing here\n").unwrap();
        assert!(
            load(&dir.join("empty.pem"))
                .unwrap_err()
                .contains("no usable")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jwks_keeps_signature_keys_only() {
        let keys = load(&file("jwks.json")).unwrap();
        let got: Vec<(Option<&str>, Alg)> =
            keys.iter().map(|k| (k.kid.as_deref(), k.alg())).collect();
        // enc-1 (use: enc), ps-1 (PS256) and hmac-1 (oct) are skipped
        assert_eq!(
            got,
            [(Some("rsa-1"), Alg::Rs256), (Some("ec-1"), Alg::Es256)]
        );
        // the JWKS RSA key is the PEM one
        let pem_key = load(&file("rsa.pub.pem")).unwrap();
        match (&keys[0].material, &pem_key[0].material) {
            (Material::Rsa { n: a, .. }, Material::Rsa { n: b, .. }) => assert_eq!(a, b),
            _ => panic!("not RSA"),
        }
        assert!(jwks(r#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#).is_err());
        assert!(jwks(r#"{"keys":[{"kty":"EC","crv":"P-256","x":"AQAB","y":"AQAB"}]}"#).is_err());
        assert_eq!(
            jwks(r#"{"keys":[{"kty":"EC","crv":"P-384","x":"AQAB","y":"AQAB"}]}"#)
                .unwrap()
                .len(),
            0
        );
        assert!(jwks("{\"nokeys\":1}").is_err());
    }
}
