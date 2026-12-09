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
    let compile =
        |extra: &str| Identity::compile(cfg(extra).unwrap().identity.as_ref().unwrap()).map(|_| ());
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
