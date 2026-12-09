use std::path::PathBuf;

use crate::config::{GatewayConfig, Mode};

#[test]
fn minimal_config() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://127.0.0.1:3000\"\n").unwrap();
    assert_eq!(c.mode, Mode::Prevent);
    assert!(c.waf.enabled);
    assert_eq!(c.challenge.difficulty, 16);
}

#[test]
fn rejects_bad_values() {
    // https:// upstreams are fine; other schemes aren't; HTTP/2 needs TLS and no WebSocket
    assert!(GatewayConfig::from_toml_str("upstream = \"https://x\"\n").is_ok());
    assert!(GatewayConfig::from_toml_str("upstream = \"ftp://x\"\n").is_err());
    assert!(
        GatewayConfig::from_toml_str("upstream = \"http://x\"\nupstream_http2 = true\n")
            .unwrap_err()
            .contains("https")
    );
    assert!(
        GatewayConfig::from_toml_str(
            "upstream = \"https://x\"\nupstream_http2 = true\n[websocket]\nenabled = true\n"
        )
        .unwrap_err()
        .contains("websocket")
    );
    assert!(
        GatewayConfig::from_toml_str("upstream = \"https://x\"\nupstream_http2 = true\n").is_ok()
    );
    assert!(GatewayConfig::from_toml_str("upstream = \"http://x\"\nmode = \"magic\"\n").is_err());
    assert!(
        GatewayConfig::from_toml_str("upstream = \"http://x\"\n[access]\ndeny = [\"nope\"]\n")
            .is_err()
    );
    assert!(GatewayConfig::from_toml_str("upstream = \"http://x\"\ntypo = 1\n").is_err());
    assert!(
        GatewayConfig::from_toml_str("upstream = \"http://x\"\n[crowdsec]\nenabled = true\n")
            .is_err()
    );
}

#[test]
fn detect_layers_names_every_watchable_layer_and_refuses_the_rest() {
    use crate::proxy::{Layer, LayerSet};
    let parse = |mode: &str, list: &str| {
        GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\nmode = \"{mode}\"\ndetect_layers = [{list}]\n"
        ))
    };
    // absent: empty, nothing set apart
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert!(c.detect_layers.is_empty() && c.watched_layers().is_empty());
    // every layer of the contract that can only watch, each alone and all together
    let watchable = [
        "deny_list",
        "protocol",
        "rule",
        "geo",
        "rate_limit",
        "operation",
        "challenge_list",
        "waf",
        "behaviour",
        "data_leak",
        "bola",
    ];
    for name in watchable {
        let c = parse("prevent", &format!("{name:?}")).unwrap();
        let l = Layer::from_name(name).unwrap();
        assert_eq!(c.watched_layers(), LayerSet::default().with(l), "{name}");
    }
    let all = watchable.map(|n| format!("{n:?}")).join(", ");
    let c = parse("prevent", &all).unwrap();
    assert_eq!(c.watched_layers().iter().count(), watchable.len());
    // detect mode: accepted and validated, and changes nothing
    let c = parse("detect", &all).unwrap();
    assert!(c.watched_layers().is_empty());
    assert!(parse("detect", "\"wafs\"").is_err());
    // unknown names, and the layers that can't only watch, are refused, naming the key
    for bad in ["wafs", "WAF", "rate-limit", "", "ml"] {
        let e = parse("prevent", &format!("{bad:?}")).unwrap_err();
        assert!(
            e.contains("detect_layers") && e.contains("unknown layer"),
            "{bad}: {e}"
        );
    }
    for (name, hint) in [
        ("trap", "mode = \"detect\""),
        ("reputation", "[crowdsec] push"),
        ("exploit", "[exploit_detection] action"),
        ("session", "[sessions] action"),
        ("crawler", "[verified_bots] fake_action"),
        ("api", "[api] enforce"),
    ] {
        let e = parse("prevent", &format!("\"waf\", {name:?}")).unwrap_err();
        assert!(
            e.contains("detect_layers") && e.contains(name) && e.contains(hint),
            "{name}: {e}"
        );
    }
    assert!(
        parse("prevent", "\"waf\", \"waf\"").is_ok(),
        "a repeat is harmless"
    );
    assert!(
        GatewayConfig::from_toml_str("upstream = \"http://x\"\ndetect_layers = \"waf\"\n").is_err(),
        "a list"
    );
}

#[test]
fn tls_keys() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert!(!c.tls.enabled && c.tls.http2 && c.tls.ja4 && c.tls.min_version == "1.2");
    let bad = |t: &str| {
        GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[tls]\n{t}\n")).is_err()
    };
    assert!(bad("enabled = true"), "needs cert and key");
    assert!(bad("min_version = \"1.1\""));
    assert!(bad("ciphers = []"), "unknown key");
    assert!(!bad(
        "enabled = true\ncert = \"c.pem\"\nkey = \"k.pem\"\nmin_version = \"1.3\""
    ));
    // paths are resolved next to the config file
    let dir = std::env::temp_dir().join(format!("pg-tlscfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("gw.toml");
    std::fs::write(
        &file,
        "upstream = \"http://x\"\n[tls]\nenabled = true\ncert = \"c.pem\"\nkey = \"/abs/k.pem\"\n",
    )
    .unwrap();
    let c = GatewayConfig::load(&file).unwrap();
    assert_eq!(c.tls.cert.unwrap(), dir.join("c.pem"));
    assert_eq!(c.tls.key.unwrap(), PathBuf::from("/abs/k.pem"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn websocket_keys() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert!(!c.websocket.enabled && c.websocket.paths.is_empty());
    assert_eq!(c.websocket.max_tunnels, 10_000);
    let bad = |t: &str| {
        GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[websocket]\n{t}\n"))
            .is_err()
    };
    assert!(bad("max_tunnels = 0") && bad("paths = [\"ws\"]") && bad("x = 1"));
    assert!(!bad("enabled = true\npaths = [\"/ws\", \"/socket.io/\"]"));
}

#[test]
fn limits() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert_eq!(c.limits.decision_log_queue_bytes, 16 * 1024 * 1024);
    let bad = |l: &str| {
        GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[limits]\n{l}\n")).is_err()
    };
    assert!(bad("decision_log_queue_bytes = 1000"));
    assert!(!bad("decision_log_queue_bytes = 65536"));
    assert_eq!(
        (c.limits.max_bans, c.limits.max_intel_entries_per_source),
        (100_000, 500_000)
    );
    assert!(bad("max_bans = 0"));
    assert!(bad("max_intel_entries_per_source = 0"));
    assert_eq!(
        (
            c.limits.body_read_timeout_secs,
            c.limits.body_min_bytes_per_sec,
            c.limits.max_buffered_body_bytes
        ),
        (30, 1024, 256 * 1024 * 1024)
    );
    assert!(bad("body_read_timeout_secs = 0"));
    assert_eq!(c.limits.max_requests_in_flight_per_ip, 256);
    assert!(!bad("max_requests_in_flight_per_ip = 0"));
    assert!(!bad(
        "body_min_bytes_per_sec = 0\nmax_buffered_body_bytes = 0"
    ));
    assert_eq!(c.limits.shutdown_grace_secs, 7);
    assert!(!bad("shutdown_grace_secs = 0"));
    assert!(bad("shutdown_grace_secs = 3601"));
    assert_eq!(c.limits.write_timeout_secs, 60);
    assert!(!bad("write_timeout_secs = 0"), "0 = never");
    assert!(!bad("write_timeout_secs = 86400"));
    assert!(bad("write_timeout_secs = 86401"));
}

#[test]
fn response_budget() {
    let cfg = |extra: &str| {
        GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n{extra}\n")).unwrap()
    };
    let c = cfg("");
    assert_eq!(c.limits.max_buffered_response_bytes, 256 * 1024 * 1024);
    assert_eq!(c.response_budget(), Some(256 * 1024 * 1024));
    assert_eq!(
        cfg("[limits]\nmax_buffered_response_bytes = 0").response_budget(),
        None
    );
    // never below what one answer is read ahead for, by the sections that are on
    let small = "[limits]\nmax_buffered_response_bytes = 6000\n";
    assert_eq!(cfg(small).response_budget(), Some(6000));
    let leaks = format!("{small}[response_inspection]\nenabled = true\nmax_bytes = 9000\n");
    assert_eq!(cfg(&leaks).response_budget(), Some(9000));
    let tiny = format!("{small}[response_inspection]\nenabled = true\nmax_bytes = 10\n");
    assert_eq!(
        cfg(&tiny).response_budget(),
        Some(6000),
        "max_bytes is ≥ 1024"
    );
    let decoys = format!("{small}[deception]\nenabled = true\n");
    assert_eq!(cfg(&decoys).response_budget(), Some(512 * 1024));
}

#[test]
fn persistence() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert_eq!(
        (c.persistence.path, c.persistence.interval_secs),
        (None, 300)
    );
    let cfg = |s: &str| {
        GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[persistence]\n{s}\n"))
    };
    assert!(cfg("path = \"/var/lib/pattern-guard/state.json\"").is_ok());
    assert!(cfg("path = \"state.json\"\ninterval_secs = 0").is_ok());
    assert!(cfg("path = \"/var/lib/pattern-guard/\"").is_err());
    assert!(cfg("path = \"/\"").is_err());
    assert!(cfg("interval_secs = 5").is_err());
    assert!(cfg("pth = \"x\"").is_err(), "unknown keys are refused");
    // relative to the config file
    let dir = std::env::temp_dir().join(format!("pg-cfg-persist-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("gateway.toml");
    std::fs::write(
        &file,
        "upstream = \"http://x\"\n[persistence]\npath = \"state.json\"\n",
    )
    .unwrap();
    let c = GatewayConfig::load(&file).unwrap();
    assert_eq!(c.persistence.path, Some(dir.join("state.json")));
    let _ = std::fs::remove_dir_all(&dir);
}
