//! What a user owns: kept across a restart, never vouched for by other resources'
//! ids, always reachable, and no address banned.

use std::time::Duration;

use hyper::StatusCode;

use super::shop::{as_user, bola_config, bola_lines, start_shop};
use crate::harness::{log_lines, run_gateway, send, start_gateway_toml};

#[tokio::test]
async fn bola_owned_objects_survive_a_restart() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg-e2e-bola-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let config = |log: &str| {
        let extra = format!(
            "mode = \"detect\"\n[persistence]\npath = {:?}\ninterval_secs = 0",
            path.display().to_string()
        );
        bola_config(shop, &dir.join(log), &extra).replace(
            "[[bola.endpoints]]",
            "[bola]\nunowned = 3\nsequential = 0\n[[bola.endpoints]]",
        )
    };
    let stopped = |server: tokio::task::JoinHandle<Result<(), String>>| async {
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("graceful shutdown")
            .unwrap()
            .unwrap()
    };
    // first run: alice lists her orders
    let (addr, stop, server) = run_gateway(&config("one.jsonl")).await;
    let list = as_user(addr, "alice", "GET", "/api/orders?owner=alice").await;
    assert_eq!(list, StatusCode::OK);
    stop.send(()).unwrap();
    stopped(server).await;
    let saved = std::fs::read_to_string(dir.join("state.json.bola")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(v["users"].as_array().unwrap().len(), 1);
    assert!(
        !saved.contains("alice") && !saved.contains("\"100\""),
        "hashed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("state.json.bola"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // second run: she opens them straight away (a cached list); mallory does the same
    let (addr, stop, server) = run_gateway(&config("two.jsonl")).await;
    for user in ["alice", "mallory"] {
        for id in 100..105 {
            let s = as_user(addr, user, "GET", &format!("/api/orders/{id}")).await;
            assert_eq!(s, StatusCode::OK);
        }
    }
    let lines = log_lines(&dir.join("two.jsonl"), 10).await;
    let flagged: Vec<String> = bola_lines(&lines)
        .into_iter()
        .filter(|l| !l.2.is_null())
        .map(|l| l.1)
        .collect();
    assert_eq!(
        flagged,
        ["/api/orders/102", "/api/orders/103", "/api/orders/104"],
        "mallory's third foreign order on; none of alice's own"
    );
    assert_ne!(
        lines[9]["pattern_guard"]["user"],
        lines[0]["pattern_guard"]["user"]
    );
    stop.send(()).unwrap();
    stopped(server).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_ids_of_other_resources_never_vouch_and_never_push_out_owned_ones() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_ns_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("ns.jsonl");
    let _ = std::fs::remove_file(&log);
    let toml = bola_config(shop, &log, "mode = \"detect\"").replace(
        "[[bola.endpoints]]",
        "[bola]\nunowned = 3\n[[bola.endpoints]]",
    );
    let gw = start_gateway_toml(&toml).await;
    let a = gw.addr;
    let ok = StatusCode::OK;
    // alice lists her orders, loads the 2 000-product catalog (more than both of her
    // Bloom generations hold), then opens her orders
    assert_eq!(
        as_user(a, "alice", "GET", "/api/orders?owner=alice").await,
        ok
    );
    assert_eq!(as_user(a, "alice", "GET", "/api/products").await, ok);
    for id in 100..105 {
        let s = as_user(a, "alice", "GET", &format!("/api/orders/{id}")).await;
        assert_eq!(s, ok);
    }
    // mallory loads the catalog (products 1–2000 are not orders 1–2000), then reads
    // alice's orders
    assert_eq!(as_user(a, "mallory", "GET", "/api/products").await, ok);
    for id in 100..105 {
        let s = as_user(a, "mallory", "GET", &format!("/api/orders/{id}")).await;
        assert_eq!(s, ok);
    }
    let lines = log_lines(&log, 13).await;
    assert_eq!(lines.len(), 13);
    let flagged: Vec<(String, String)> = bola_lines(&lines)
        .into_iter()
        .filter(|l| !l.2.is_null())
        .map(|l| (l.0, l.1))
        .collect();
    let mallory = bola_lines(&lines)[7].0.clone();
    assert_eq!(
        flagged,
        ["/api/orders/102", "/api/orders/103", "/api/orders/104"]
            .map(|u| (mallory.clone(), u.to_string())),
        "mallory's third foreign order on; none of alice's own"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_bola_learned_ids_total 5"),
        "only alice's orders: {m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_users_reach_their_own_objects_even_with_block_and_no_ip_is_banned() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_block_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("block.jsonl");
    let _ = std::fs::remove_file(&log);
    // the default thresholds; three enforced blocks would ban an IP. (The behavioural
    // engine trusts the address: this is about `[bola]` alone, and the engine would
    // stop a client walking through sixty orders in id order.)
    let guard = dir.join("guard.toml");
    std::fs::write(&guard, "[guard.actors.\"ip:127.0.0.1\"]\ntrusted = true\n").unwrap();
    let extra = format!(
        "mode = \"prevent\"\nguard_config = {:?}\n[bans]\nthreshold = 3",
        guard.display().to_string()
    );
    let toml = bola_config(shop, &log, &extra).replace(
        "[[bola.endpoints]]",
        "[bola]\naction = \"block\"\n[[bola.endpoints]]",
    );
    let gw = start_gateway_toml(&toml).await;
    let a = gw.addr;
    let ok = StatusCode::OK;
    // carol opens all sixty of her orders, twice: more than `distinct` (50), all hers
    assert_eq!(
        as_user(a, "carol", "GET", "/api/orders?owner=carol").await,
        ok
    );
    for round in 0..2 {
        for id in 400..460 {
            let s = as_user(a, "carol", "GET", &format!("/api/orders/{id}")).await;
            assert_eq!(s, ok, "round {round}, order {id}");
        }
    }
    // mallory, behind the same address, walks through other customers' orders: refused
    // from the fifth on, and only her
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    let mut refused = 0;
    for id in 100..110 {
        let s = as_user(a, "mallory", "GET", &format!("/api/orders/{id}")).await;
        refused += usize::from(s == StatusCode::FORBIDDEN);
    }
    assert_eq!(refused, 6);
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders/302").await,
        ok,
        "hers"
    );
    assert_eq!(
        as_user(a, "carol", "GET", "/api/orders/459").await,
        ok,
        "the address isn't banned"
    );
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("127.0.0.1"), "{bans}");
    let lines = log_lines(&log, 2 + 120 + 10 + 2).await;
    let blocked: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|l| l["http"]["status"] == 403)
        .collect();
    assert_eq!(blocked.len(), 6);
    assert!(
        blocked
            .iter()
            .all(|l| l["pattern_guard"]["layer"] == "bola")
    );
    assert!(
        (lines.iter()).all(|l| !l["pattern_guard"]["reasons"].to_string().contains("banned")),
        "no ban"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
