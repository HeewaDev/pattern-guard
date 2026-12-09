use super::*;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};

pub(crate) const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";
pub(crate) const RSA_PK8: &[u8] = include_bytes!("../testdata/rsa.pk8");
pub(crate) const RSA2_PK8: &[u8] = include_bytes!("../testdata/rsa2.pk8");
pub(crate) const EC_PK8: &[u8] = include_bytes!("../testdata/ec.pk8");
pub(crate) const RSA_PUB: &str = include_str!("../testdata/rsa.pub.pem");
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
            let kp =
                EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, key, &rng)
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
        let evil = b64url_encode(format!(r#"{{"sub":"admin","exp":{}}}"#, NOW + 600).as_bytes());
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
    let arr = format!(r#"{{"sub":"u","exp":{e},"iss":"https://id.example","aud":["x","shop"]}}"#);
    assert!(v.verify(&t(&arr), NOW).is_ok());
    let other_iss = format!(r#"{{"sub":"u","exp":{e},"iss":"https://evil","aud":"shop"}}"#);
    assert_eq!(v.verify(&t(&other_iss), NOW), Err(Reject::Issuer));
    let no_iss = format!(r#"{{"sub":"u","exp":{e},"aud":"shop"}}"#);
    assert_eq!(v.verify(&t(&no_iss), NOW), Err(Reject::Issuer));
    let other_aud = format!(r#"{{"sub":"u","exp":{e},"iss":"https://id.example","aud":"admin"}}"#);
    assert_eq!(v.verify(&t(&other_aud), NOW), Err(Reject::Audience));
    let no_sub = format!(r#"{{"exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
    assert_eq!(v.verify(&t(&no_sub), NOW), Err(Reject::NoUser));
    let empty = format!(r#"{{"sub":" ","exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
    assert_eq!(v.verify(&t(&empty), NOW), Err(Reject::NoUser));
    let obj = format!(r#"{{"sub":{{"id":1}},"exp":{e},"iss":"https://id.example","aud":"shop"}}"#);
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
