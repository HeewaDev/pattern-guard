//! `[identity]`: verified tokens name the user, keys from the provider's `jwks_url`.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::harness::{
    JWT_SECRET, jwt, log_lines, send, start_gateway, start_gateway_for, start_upstream,
};

/// The decision-log lines once `n` are there (or after 2 s).
#[tokio::test]
async fn verified_tokens_name_the_user_and_others_name_nobody() {
    let dir = std::env::temp_dir().join(format!("pg_gw_identity_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[identity]\nhs256_secret = \"{JWT_SECRET}\"\n[log]\ndecisions = \"{}\"\ninclude_allowed = true",
        log.display()
    ))
    .await;
    let good = jwt("alice", JWT_SECRET);
    let forged = jwt("alice", "another-secret-another-secret-0002");
    let none = format!(
        "{}.{}.",
        pattern_guard_gateway::identity::jwt::b64url_encode(br#"{"alg":"none"}"#),
        good.split('.').nth(1).unwrap()
    );
    for t in [&good, &forged, &none, &good] {
        let auth = format!("Bearer {t}");
        let r = send(gw.addr, "GET", "/account", &[("authorization", &auth)], "").await;
        assert_eq!(r.status, StatusCode::OK, "identity never blocks");
    }
    let lines = log_lines(&log, 4).await;
    let users: Vec<Option<&str>> = lines
        .iter()
        .map(|l| l["pattern_guard"]["user"].as_str())
        .collect();
    assert_eq!(users.len(), 4);
    let alice = users[0].expect("a verified token names the user");
    assert_eq!(alice.len(), 16, "a 64-bit hash");
    assert_eq!(users, [Some(alice), None, None, Some(alice)]);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        !text.contains("alice") && !text.contains(&good[..20]),
        "never raw"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_identity_tokens_total{result=\"verified\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_identity_tokens_total{result=\"invalid\"} 2"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An RS256 token for `sub` with `kid`, signed with a PKCS #8 RSA key, valid for an hour.
fn rs256(sub: &str, kid: &str, pk8: &[u8]) -> String {
    use pattern_guard_gateway::identity::jwt::b64url_encode;
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let msg = format!(
        "{}.{}",
        b64url_encode(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#).as_bytes()),
        b64url_encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#).as_bytes())
    );
    let kp = RsaKeyPair::from_pkcs8(pk8).unwrap();
    let mut sig = vec![0; kp.public().modulus_len()];
    kp.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        msg.as_bytes(),
        &mut sig,
    )
    .unwrap();
    format!("{msg}.{}", b64url_encode(&sig))
}

#[tokio::test]
async fn identity_keys_come_from_the_providers_jwks_url() {
    // the identity provider: serves the JWKS, counts fetches
    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = l.local_addr().unwrap();
    let f2 = fetches.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let f = f2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    f.fetch_add(1, Ordering::Relaxed);
                    let ok = req.uri().path() == "/.well-known/jwks.json";
                    async move {
                        let mut r = Response::new(Full::new(Bytes::from(if ok {
                            include_str!("../../src/identity/testdata/jwks.json")
                        } else {
                            ""
                        })));
                        if !ok {
                            *r.status_mut() = StatusCode::NOT_FOUND;
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let up = start_upstream().await;
    let gw = start_gateway_for(
        up,
        &format!(
            "mode = \"detect\"\n[identity]\njwks_url = \"http://{idp}/.well-known/jwks.json\"\n"
        ),
    )
    .await;
    // fetched at start (no key file, no secret)
    let metric = |m: &str, name: &str| -> u64 {
        m.lines()
            .find_map(|l| l.strip_prefix(name)?.trim().parse().ok())
            .unwrap_or(0)
    };
    let mut waited = 0;
    loop {
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        if metric(&m, "pattern_guard_jwks_keys ") == 2 || waited > 50 {
            assert_eq!(metric(&m, "pattern_guard_jwks_keys "), 2, "{m}");
            assert_eq!(
                metric(&m, "pattern_guard_jwks_refreshes_total{result=\"ok\"} "),
                1
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert_eq!(fetches.load(Ordering::Relaxed), 1);
    // a token signed with the provider's key verifies; one from an unknown key doesn't
    let good = format!(
        "Bearer {}",
        rs256(
            "alice",
            "rsa-1",
            include_bytes!("../../src/identity/testdata/rsa.pk8")
        )
    );
    let forged = format!(
        "Bearer {}",
        rs256(
            "mallory",
            "rotated-2",
            include_bytes!("../../src/identity/testdata/rsa2.pk8")
        )
    );
    send(
        gw.addr,
        "GET",
        "/account",
        &[("authorization", good.as_str())],
        "",
    )
    .await;
    send(
        gw.addr,
        "GET",
        "/account",
        &[("authorization", forged.as_str())],
        "",
    )
    .await;
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert_eq!(
        metric(
            &m,
            "pattern_guard_identity_tokens_total{result=\"verified\"} "
        ),
        1,
        "{m}"
    );
    assert_eq!(
        metric(
            &m,
            "pattern_guard_identity_tokens_total{result=\"invalid\"} "
        ),
        1
    );
}
