use crate::config::{BlockMode, GatewayConfig, LeakAction};

#[test]
fn deception_keys() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    let d = &c.deception;
    assert!(!d.enabled && d.ban_accounts && d.challenge_subnet && !d.challenge_fingerprint);
    assert_eq!(d.max_body_bytes, 512 * 1024);
    let bad =
        |t: &str| GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n{t}\n")).is_err();
    assert!(bad("[deception]\nsecret = \"abc\""));
    assert!(bad(
        "[deception]\nsecret = \"00112233445566778899aabbccddeeff0\""
    ));
    assert!(bad(
        "[deception]\nsecret = \"zz112233445566778899aabbccddeeff\""
    ));
    assert!(!bad(
        "[deception]\nsecret = \"00112233445566778899aabbccddeeff\""
    ));
    assert!(bad("[deception]\nmax_body_bytes = 10"));
    assert!(bad("[deception]\nban_secs = 10"), "unknown key");
}

#[test]
fn block_response_keys() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert_eq!(c.block_response.mode, BlockMode::Standard);
    assert_eq!(c.block_response.tarpit_max, 256);
    let bad =
        |t: &str| GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n{t}\n")).is_err();
    assert!(bad("[block_response]\nmode = \"silent\""));
    assert!(bad("[block_response]\nstandard_layers = [\"ratelimit\"]"));
    assert!(bad("[block_response]\nstandard_layers = [\"data_leak\"]"));
    assert!(!bad(
        "[block_response]\nstandard_layers = [\"rate_limit\", \"operation\"]"
    ));
    assert!(bad("[block_response]\ntarpit_secs = 0.0"));
    assert!(bad("[block_response]\ntarpit_secs = 301.0"));
    assert!(
        !bad("[block_response]\ntarpit_secs = 5"),
        "a whole number is fine"
    );
    assert!(bad("[block_response]\ntarpit_max = 0"));
    assert_eq!(c.block_response.shadow_max, 64);
    assert_eq!(c.block_response.shadow_timeout_secs, 5.0);
    assert!(!c.block_response.shadow_forward_credentials);
    assert!(
        c.block_response
            .shadow_strip_headers
            .contains(&"x-api-key".to_string())
    );
    assert!(bad(
        "[block_response]\nshadow_strip_headers = [\"x api key\"]"
    ));
    assert!(!bad(
        "[block_response]\nshadow_strip_headers = [\"X-Session\"]"
    ));
    assert!(bad("[block_response]\nshadow_max = 0"));
    assert!(bad("[block_response]\nshadow_timeout_secs = 0"));
    assert!(bad("[block_response]\nshadow_timeout_secs = 61"));
    assert!(bad("[block_response]\nshadow_timeout_secs = nan"));
    assert!(!bad(
        "[block_response]\nshadow_max = 1\nshadow_timeout_secs = 0.5\nshadow_forward_credentials = true"
    ));
    assert!(bad(
        "[block_response]\nshadow_upstream = \"https://sandbox\""
    ));
    assert!(bad("[block_response]\nshadow_upstream = \"http://\""));
    assert!(!bad(
        "[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://127.0.0.1:9000\""
    ));
}

#[test]
fn origin_auth_validation() {
    let base = "upstream = \"http://127.0.0.1:1\"\n[origin_auth]\nenabled = true\n";
    let ok = format!("{base}secret_env = \"ORIGIN_SECRET\"");
    assert!(GatewayConfig::from_toml_str(&ok).is_ok());
    for (extra, why) in [
        ("", "set secret_env"),
        ("secret = \"short\"", "at least 32"),
        (
            "secret = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
            "too simple",
        ),
        (
            "secret = \"0123456789abcdef 0123456789abcdef\"",
            "visible ASCII",
        ),
        ("secret_env = \"X\"\nheader = \"expect\"", "reserved"),
        (
            "secret_env = \"X\"\nheader = \"content-encoding\"",
            "reserved",
        ),
        (
            "secret_env = \"X\"\nheader = \"X-Forwarded-Proto\"",
            "reserved",
        ),
        (
            "secret_env = \"X\"\nheader = \"accept-encoding\"",
            "reserved",
        ),
        (
            "secret = \"0123456789abcdef0123456789abcdef\"\nsecret_env = \"X\"",
            "not both",
        ),
        ("secret_env = \"X\"\nheader = \"authorization\"", "reserved"),
        (
            "secret_env = \"X\"\nheader = \"x-pattern-guard-auth\"",
            "reserved",
        ),
        (
            "secret_env = \"X\"\nheader = \"bad header\"",
            "not a header name",
        ),
    ] {
        let e = GatewayConfig::from_toml_str(&format!("{base}{extra}")).unwrap_err();
        assert!(e.contains(why), "{extra}: {e}");
    }
    // the secret never shows in debug output
    let inline = format!("{base}secret = \"3f9a1c07e2b84d56a0c9e1f27b3d8a64\"");
    let c = GatewayConfig::from_toml_str(&inline).unwrap();
    let shown = format!("{:?}", c.origin_auth);
    assert!(
        !shown.contains("3f9a1c07") && shown.contains("<redacted>"),
        "{shown}"
    );
    // off by default, and nothing is checked then
    let off = "upstream = \"http://127.0.0.1:1\"\n[origin_auth]\nheader = \"cookie\"\n";
    assert!(
        !GatewayConfig::from_toml_str(off)
            .unwrap()
            .origin_auth
            .enabled
    );
}

#[test]
fn sessions_keys() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    let s = &c.sessions;
    assert!(!s.enabled && s.action == LeakAction::Log && s.block_accounts);
    assert_eq!(
        (s.block_after, s.window_secs, s.max_sessions),
        (3, 600, 100_000)
    );
    let bad = |t: &str| {
        GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[sessions]\n{t}\n"))
            .is_err()
    };
    for t in [
        "block_after = 1",
        "block_after = 5",
        "window_secs = 0",
        "max_sessions = 0",
        "x = 1",
    ] {
        assert!(bad(t), "{t}");
    }
    assert!(!bad("enabled = true\naction = \"block\"\nblock_after = 2"));
}

#[test]
fn exploit_detection_keys() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    let x = &c.exploit_detection;
    assert!(!x.enabled && x.action == LeakAction::Log);
    assert_eq!(
        (x.probe_score, x.min_samples, x.extra_records, x.size_factor),
        (4.0, 5, 3, 3.0)
    );
    let toml = |t: &str| {
        GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n[response_inspection]\nenabled = true\n[exploit_detection]\nenabled = true\n{t}\n"
        ))
    };
    assert!(toml("action = \"block\"").is_ok());
    for bad in [
        "probe_score = 8.0",
        "min_samples = 0",
        "extra_records = 0",
        "size_factor = 1.0",
        "slow_secs = 0.0",
        "max_routes = 0",
        "action = \"challenge\"",
        "typo = 1",
    ] {
        assert!(toml(bad).is_err(), "{bad}");
    }
    let e = GatewayConfig::from_toml_str(
        "upstream = \"http://x\"\n[exploit_detection]\nenabled = true\n",
    )
    .unwrap_err();
    assert!(e.contains("response_inspection"), "{e}");
}
