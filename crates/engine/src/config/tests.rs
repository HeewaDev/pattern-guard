use super::*;

#[test]
fn config_parse() {
    let s = r#"[guard]
window_secs = 60
burst_max_events = 3
"#;
    let config = Config::from_toml_str(s).unwrap();
    assert_eq!(config.guard.window_secs, 60);
    assert_eq!(config.guard.burst_max_events, Some(3));
    assert_eq!(config.guard.mode, Mode::Hybrid);
    assert_eq!(config.guard.time_source, TimeSource::Event);
}

#[test]
fn empty_config_is_valid_and_rules_off() {
    let config = Config::from_toml_str("").unwrap();
    assert!(!config.guard.for_actor("x").rules_enabled());
    assert_eq!(config.guard.max_actors.map(|n| n.get()), Some(100_000));
}

#[test]
fn config_for_actor_inherits_parent_window() {
    let s = r#"[guard]
window_secs = 120
burst_max_events = 100
[guard.actors."bot"]
burst_max_events = 5
"#;
    let config = Config::from_toml_str(s).unwrap();
    let eff = config.guard.for_actor("bot");
    assert_eq!(eff.burst_max_events, Some(5));
    assert_eq!(eff.window_secs, 120);
    let other = config.guard.for_actor("other");
    assert_eq!(other.burst_max_events, Some(100));
    assert_eq!(other.window_secs, 120);
}

#[test]
fn config_for_actor_override_interval() {
    let s = r#"[guard]
interval_secs = 2.0
[guard.actors."fast"]
interval_secs = 0.5
"#;
    let config = Config::from_toml_str(s).unwrap();
    assert_eq!(config.guard.for_actor("fast").interval_secs, Some(0.5));
    assert_eq!(config.guard.for_actor("other").interval_secs, Some(2.0));
}

#[test]
fn trusted_actor() {
    let s = r#"[guard.actors."ip:10.0.0.1"]
trusted = true
"#;
    let config = Config::from_toml_str(s).unwrap();
    assert!(config.guard.for_actor("ip:10.0.0.1").trusted);
    assert!(!config.guard.for_actor("ip:10.0.0.2").trusted);
}

#[test]
fn risk_combine_deserializes() {
    let config = Config::from_toml_str("[guard]\nrisk_combine = \"weighted_sum\"\n").unwrap();
    assert_eq!(config.guard.risk_combine, RiskCombine::WeightedSum);
}

#[test]
fn invalid_values_rejected() {
    assert!(Config::from_toml_str("[guard]\nrisk_combine = \"nope\"\n").is_err());
    assert!(Config::from_toml_str("[guard]\nmode = \"magic\"\n").is_err());
    assert!(Config::from_toml_str("[guard]\nallow_below = 0.9\nwarn_below = 0.5\n").is_err());
    assert!(Config::from_toml_str("[guard]\nburst_max_events = 0\n").is_err());
    assert!(Config::from_toml_str("[guard]\nchallenge_below = 0.5\n").is_err());
    assert!(
        Config::from_toml_str("[guard.actors.\"a\"]\nwarn_below = 2.0\n").is_err(),
        "per-actor bands are validated too"
    );
}

#[test]
fn challenge_band() {
    let config = Config::from_toml_str("[guard]\nchallenge_below = 0.95\n").unwrap();
    let eff = config.guard.for_actor("a");
    assert_eq!(eff.risk_to_decision(0.9), Decision::Challenge);
    assert_eq!(eff.risk_to_decision(0.97), Decision::Block);
    let plain = Config::default().guard.for_actor("a");
    assert_eq!(plain.risk_to_decision(0.9), Decision::Block);
}

#[test]
fn max_actors_optional() {
    let config = Config::from_toml_str("[guard]\nmax_actors = 64\n").unwrap();
    assert_eq!(config.guard.max_actors.map(|n| n.get()), Some(64));
}
