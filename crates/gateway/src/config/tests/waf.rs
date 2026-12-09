use crate::config::GatewayConfig;

#[test]
fn waf_paranoia() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert_eq!(c.waf.inspect_limits().paranoia, 1);
    let p2 = GatewayConfig::from_toml_str("upstream = \"http://x\"\n[waf]\nparanoia = 2\n");
    assert_eq!(p2.unwrap().waf.inspect_limits().paranoia, 2);
    for bad in ["0", "5"] {
        let t = format!("upstream = \"http://x\"\n[waf]\nparanoia = {bad}\n");
        assert!(GatewayConfig::from_toml_str(&t).is_err(), "{bad}");
    }
}

#[test]
fn waf_inspection_limits() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    let l = c.waf.inspect_limits();
    assert_eq!(
        (
            l.max_body_len,
            l.max_value_len,
            l.max_file_len,
            l.flag_oversize
        ),
        (131072, 131072, 65536, true)
    );
    // a body inspected up to 1 MiB may be one value of 1 MiB; files keep their budget
    let big = "upstream = \"http://x\"\n[waf]\ninspect_body_bytes = 1048576\n";
    let l = GatewayConfig::from_toml_str(&format!("{big}flag_oversize = false\n"))
        .unwrap()
        .waf
        .inspect_limits();
    assert_eq!(
        (
            l.max_body_len,
            l.max_value_len,
            l.max_file_len,
            l.flag_oversize
        ),
        (1 << 20, 1 << 20, 65536, false)
    );
    let l = GatewayConfig::from_toml_str(&format!("{big}inspect_file_bytes = 4096\n"))
        .unwrap()
        .waf
        .inspect_limits();
    assert_eq!((l.max_body_len, l.max_file_len), (1 << 20, 4096));
    // a tiny budget would flag nearly every body
    let tiny = "upstream = \"http://x\"\n[waf]\ninspect_body_bytes = 100\n";
    let e = GatewayConfig::from_toml_str(tiny).unwrap_err();
    assert!(e.contains("waf.inspect_body_bytes"), "{e}");
    assert!(GatewayConfig::from_toml_str(&format!("{tiny}flag_oversize = false\n")).is_ok());
}

#[test]
fn near_duplicate_defaults_and_bounds() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    let nd = &c.waf.near_duplicate;
    assert!(
        nd.enabled,
        "on by default: it only acts on clients with a WAF block"
    );
    assert_eq!(
        (nd.similarity, nd.min_score, nd.ban_after, nd.window_secs),
        (0.5, 4.0, 5, 600)
    );
    assert_eq!((nd.remember, nd.max_clients), (8, 10_000));
    let bad = |l: &str| {
        GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n[waf.near_duplicate]\n{l}\n"
        ))
        .is_err()
    };
    for l in [
        "similarity = 0.0",
        "similarity = 1.5",
        "min_score = 8.0",
        "window_secs = 0",
        "remember = 0",
        "remember = 65",
        "max_clients = 0",
        "ban_after = 5000",
        "typo = 1",
    ] {
        assert!(bad(l), "{l}");
    }
    assert!(!bad("enabled = false\nban_after = 0\nsimilarity = 1.0"));
}
