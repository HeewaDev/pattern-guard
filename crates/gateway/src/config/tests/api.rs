use crate::config::GatewayConfig;

#[test]
fn api() {
    let c = GatewayConfig::from_toml_str("upstream = \"http://x\"\n").unwrap();
    assert_eq!(
        (c.api.spec, c.api.zombie_after_days, c.api.learn_requests),
        (None, 30, 100)
    );
    let cfg =
        |s: &str| GatewayConfig::from_toml_str(&format!("upstream = \"http://x\"\n[api]\n{s}\n"));
    assert!(cfg("spec = \"openapi.yaml\"\nzombie_after_days = 7").is_ok());
    assert!(cfg("zombie_after_days = 0").is_err());
    assert!(cfg("learn_requests = 0").is_err());
    assert_eq!(cfg("").unwrap().api.confirm_clients, 3);
    assert!(cfg("confirm_clients = 1").is_ok());
    assert!(cfg("confirm_clients = 0").is_err());
    assert!(cfg("confirm_clients = 17").is_err());
    assert_eq!(cfg("").unwrap().api.classify_one_in, 10);
    assert!(cfg("classify_one_in = 0").is_ok());
    assert!(cfg("classify_one_in = 1000001").is_err());
    assert!(c.log.mask, "masking is on by default");
    assert!(cfg("specs = \"x\"").is_err(), "unknown keys are refused");
    let dir = std::env::temp_dir().join(format!("pg-cfg-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("gateway.toml");
    std::fs::write(
        &file,
        "upstream = \"http://x\"\n[api]\nspec = \"openapi.json\"\n",
    )
    .unwrap();
    let c = GatewayConfig::load(&file).unwrap();
    assert_eq!(c.api.spec, Some(dir.join("openapi.json")));
    let _ = std::fs::remove_dir_all(&dir);
}
