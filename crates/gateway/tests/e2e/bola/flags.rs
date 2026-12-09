//! What is flagged: an enumerating user (and not normal users), parameter pollution.

use hyper::StatusCode;

use super::shop::{as_user, as_user_with, bola_config, bola_lines, start_shop};
use crate::harness::{log_lines, send, start_gateway_toml};

#[tokio::test]
async fn bola_flags_an_enumerating_user_and_not_normal_users() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("detect.jsonl");
    let _ = std::fs::remove_file(&log);
    // every client here is 127.0.0.1, which the engine would see as one actor walking ids
    // (and whose lists, blocked, would teach nothing): it trusts the address, so this is
    // about `[bola]` alone
    let guard = dir.join("guard.toml");
    std::fs::write(&guard, "[guard.actors.\"ip:127.0.0.1\"]\ntrusted = true\n").unwrap();
    let extra = format!(
        "mode = \"detect\"\nguard_config = {:?}",
        guard.display().to_string()
    );
    let gw = start_gateway_toml(&bola_config(shop, &log, &extra)).await;
    let a = gw.addr;
    let ok = StatusCode::OK;

    // customers list their orders, open them (again), create one and open it
    for (user, first) in [("alice", 100), ("bob", 200)] {
        assert_eq!(
            as_user(a, user, "GET", &format!("/api/orders?owner={user}")).await,
            ok
        );
        for round in 0..2 {
            for id in first..first + 5 {
                assert_eq!(
                    as_user(a, user, "GET", &format!("/api/orders/{id}")).await,
                    ok
                );
            }
            if round == 0 {
                let created = as_user(a, user, "POST", "/api/orders").await;
                assert_eq!(created, StatusCode::CREATED);
            }
        }
    }
    assert_eq!(as_user(a, "alice", "GET", "/api/orders/900").await, ok);
    assert_eq!(as_user(a, "bob", "GET", "/api/orders/901").await, ok);
    // mallory lists hers, opens one, then walks through alice's and on
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    assert_eq!(as_user(a, "mallory", "GET", "/api/orders/300").await, ok);
    for id in 100..108 {
        let s = as_user(a, "mallory", "GET", &format!("/api/orders/{id}")).await;
        assert_eq!(s, ok, "detect mode: nothing is enforced");
    }
    // ... and names another order next to her own
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders/301?id=102").await,
        ok
    );

    let n = 2 * (1 + 10 + 1 + 1) + 2 + 8 + 1;
    let lines = log_lines(&log, n).await;
    assert_eq!(lines.len(), n);
    let lines = bola_lines(&lines);
    let mallory = lines[n - 11].0.clone();
    assert_eq!(lines[n - 11].1, "/api/orders?owner=mallory");
    let flagged: Vec<_> = lines.iter().filter(|l| !l.2.is_null()).collect();
    assert!(
        flagged.iter().all(|l| l.0 == mallory),
        "only mallory: {flagged:?}"
    );
    let urls: Vec<&str> = flagged.iter().map(|l| l.1.as_str()).collect();
    assert_eq!(
        urls,
        [
            "/api/orders/104",
            "/api/orders/105",
            "/api/orders/106",
            "/api/orders/107",
            "/api/orders/301?id=102"
        ],
        "the fifth foreign order on"
    );
    let first = &flagged[0].2;
    assert_eq!(
        first["signals"],
        serde_json::json!(["unowned", "sequential"])
    );
    assert_eq!(first["endpoint"], "orders");
    assert_eq!(first["action"], "log");
    assert_eq!(first["unowned"], serde_json::json!([5, 5]));
    assert_eq!(first["object"].as_str().unwrap().len(), 16, "a hash");
    assert_eq!(flagged[4].2["signals"], serde_json::json!(["pollution"]));
    let text = std::fs::read_to_string(&log).unwrap();
    for l in text.lines() {
        let pg = serde_json::from_str::<serde_json::Value>(l).unwrap()["pattern_guard"].to_string();
        assert!(
            !pg.contains("mallory") && !pg.contains("alice"),
            "no raw user: {pg}"
        );
    }
    let line: serde_json::Value = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|l| l["pattern_guard"]["bola"].is_object())
        .unwrap();
    assert_eq!(line["http"]["url"], "/api/orders/104");
    assert_eq!(line["event_type"], "alert");
    // (the behavioural engine may want this walk challenged; a log-only signal never
    // takes the attribution)
    assert_ne!(line["pattern_guard"]["layer"], "bola");
    assert!(
        line["pattern_guard"]["reasons"]
            .to_string()
            .contains("bola:orders:unowned+sequential user="),
        "{line}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for want in [
        "pattern_guard_bola_flagged_requests_total 5",
        "pattern_guard_bola_signals_total{signal=\"unowned\"} 4",
        "pattern_guard_bola_signals_total{signal=\"sequential\"} 4",
        "pattern_guard_bola_signals_total{signal=\"pollution\"} 1",
        "pattern_guard_bola_users 3",
    ] {
        assert!(m.contains(want), "{want}\n{m}");
    }

    // prevent mode with action = "block" (and a threshold of 2): her second foreign
    // order is refused; her own orders, and everyone else's own, are still served
    let log = dir.join("prevent.jsonl");
    let _ = std::fs::remove_file(&log);
    let toml = bola_config(shop, &log, "mode = \"prevent\"").replace(
        "[[bola.endpoints]]",
        "[bola]\naction = \"block\"\nunowned = 2\n[[bola.endpoints]]",
    );
    let gw = start_gateway_toml(&toml).await;
    let a = gw.addr;
    assert_eq!(
        as_user(a, "alice", "GET", "/api/orders?owner=alice").await,
        ok
    );
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    assert_eq!(as_user(a, "mallory", "GET", "/api/orders/100").await, ok);
    let blocked = as_user(a, "mallory", "GET", "/api/orders/150").await;
    assert_eq!(blocked, StatusCode::FORBIDDEN);
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders/302").await,
        ok,
        "hers"
    );
    assert_eq!(
        as_user(a, "alice", "GET", "/api/orders/104").await,
        ok,
        "alice's"
    );
    let lines = log_lines(&log, 6).await;
    let line = lines
        .iter()
        .find(|l| l["http"]["status"] == 403)
        .expect("the block is logged");
    assert_eq!(line["http"]["url"], "/api/orders/150");
    assert_eq!(line["pattern_guard"]["layer"], "bola");
    assert_eq!(line["pattern_guard"]["action"], "block");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_blocked_total{layer=\"bola\"} 1"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_parameter_pollution_variants_are_flagged() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_hpp_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("hpp.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway_toml(&bola_config(shop, &log, "mode = \"detect\"")).await;
    let a = gw.addr;
    let ok = StatusCode::OK;
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    let padded = format!("/api/orders/301?{}id=102", "&".repeat(600));
    let form = "application/x-www-form-urlencoded";
    let json = "application/json";
    let requests: [(&str, &str, &str, &str, bool); 8] = [
        ("GET", &padded, form, "", true),
        ("GET", "/api/orders/301?id=301&id=102", form, "", true),
        ("PATCH", "/api/orders/301", form, "id=301&id=102", true),
        ("PATCH", "/api/orders/301", form, "id=102&id=301", true),
        (
            "PUT",
            "/api/orders/301",
            json,
            r#"{"id":301,"note":"x","id":102}"#,
            true,
        ),
        (
            "PUT",
            "/api/orders/301",
            json,
            r#"{"id":301,"note":"a&id=102"}"#,
            false,
        ),
        ("GET", "/api/orders/301?id=301&id=0301", form, "", false),
        ("PATCH", "/api/orders/301", form, "id=301&note=x", false),
    ];
    for (method, path, ct, body, _) in &requests {
        let s = as_user_with(a, "mallory", method, path, ct, body).await;
        assert_eq!(s, ok, "detect mode");
    }
    let lines = log_lines(&log, 1 + requests.len()).await;
    let bola = bola_lines(&lines);
    for (i, (method, path, _, body, want)) in requests.iter().enumerate() {
        let got = &bola[i + 1].2;
        if *want {
            assert_eq!(
                got["signals"],
                serde_json::json!(["pollution"]),
                "{method} {path} {body}"
            );
        } else {
            assert!(got.is_null(), "{method} {path} {body}: {got}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
