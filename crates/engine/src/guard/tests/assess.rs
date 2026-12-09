//! Decisions, rules, cooldowns, clocks and reloads.

use crate::config::TimeSource;
use crate::guard::*;
use std::num::NonZeroUsize;
use std::time::{Duration, SystemTime};

fn at(t: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_secs_f64(t)
}

#[test]
fn log_replay_uses_event_time() {
    // A light user (1 req / 5 min for a day) replayed instantly must not trip burst.
    let g = Guard::from_toml_str("[guard]\nmode = \"rules\"\nburst_max_events = 100\n").unwrap();
    let mut last = Decision::Allow;
    for i in 0..288 {
        last = g.check(&Event::new("user:7", "GET", "/home", at(300.0 * i as f64)));
    }
    assert_eq!(last, Decision::Allow);
}

#[test]
fn two_requests_two_seconds_apart_are_fine() {
    let g = Guard::from_toml_str("[guard]\nmode = \"rules\"\ninterval_secs = 2.0\n").unwrap();
    g.check(&Event::new("ip:1.2.3.4", "GET", "/", at(0.0)));
    assert_eq!(
        g.check(&Event::new("ip:1.2.3.4", "GET", "/pricing", at(2.1))),
        Decision::Allow
    );
}

#[test]
fn rules_still_work_and_cooldown_holds() {
    let g = Guard::from_toml_str(
        "[guard]\nmode = \"rules\"\nwindow_secs = 5\nburst_max_events = 3\ncooldown_secs = 30\n",
    )
    .unwrap();
    let mut ds = Vec::new();
    for i in 0..8 {
        ds.push(g.check(&Event::new("demo", "run", "x", at(i as f64 * 0.1))));
    }
    assert_eq!(ds[0], Decision::Allow);
    assert_eq!(ds[7], Decision::Block);
    // window (5s) has expired, but the cooldown keeps blocking until 0.7 + 30s
    let a = g.assess(&Event::new("demo", "run", "x", at(20.0)));
    assert_eq!(a.decision, Decision::Block);
    assert_eq!(a.reasons[0].signal, "cooldown");
    assert_eq!(
        g.check(&Event::new("demo", "run", "x", at(40.0))),
        Decision::Allow
    );
}

#[test]
fn single_block_does_not_start_cooldown() {
    let g = Guard::from_toml_str(
        "[guard]\nmode = \"rules\"\nwindow_secs = 5\nburst_max_events = 2\ncooldown_secs = 30\n",
    )
    .unwrap();
    for i in 0..4 {
        g.check(&Event::new("a", "GET", "/", at(i as f64 * 0.1))); // 4th = one block
    }
    assert_eq!(
        g.check(&Event::new("a", "GET", "/", at(20.0))),
        Decision::Allow
    );
}

#[test]
fn trusted_actor_always_allowed() {
    let g = Guard::from_toml_str(
        "[guard]\nmode = \"rules\"\nburst_max_events = 1\n[guard.actors.\"ip:10.0.0.1\"]\ntrusted = true\n",
    )
    .unwrap();
    for i in 0..50 {
        let a = g.assess(&Event::new("ip:10.0.0.1", "GET", "/", at(i as f64 * 0.01)));
        assert_eq!(a.decision, Decision::Allow);
        assert_eq!(a.bot_score, 99);
    }
}

#[test]
fn rules_mode_skips_model() {
    let g = Guard::from_toml_str("[guard]\nmode = \"rules\"\n").unwrap();
    let a = g.assess(&Event::new("a", "GET", "/", at(0.0)));
    assert_eq!(a.model_risk, 0.0);
    assert_eq!(a.features, [0.0; N_FEATURES]);
}

#[test]
fn system_clock_mode() {
    let g = Guard::from_toml_str(
        "[guard]\ntime_source = \"system\"\nmode = \"rules\"\nburst_max_events = 2\n",
    )
    .unwrap();
    // event timestamps are ignored; all three land in the same instant
    for i in 0..3 {
        g.check(&Event::new("a", "GET", "/", at(i as f64 * 1000.0)));
    }
    assert!(g.check_with_risk(&Event::new("a", "GET", "/", at(0.0))).1 > 0.0);
}

#[test]
fn reload_keeps_what_was_learned_and_applies_the_new_config() {
    let cfg = |burst: u32| {
        Config::from_toml_str(&format!(
            "[guard]\nmode = \"rules\"\nwindow_secs = 60\nburst_max_events = {burst}\n"
        ))
        .unwrap()
    };
    let g = Guard::new(cfg(10)).unwrap();
    for i in 0..5 {
        let a = g.assess(&Event::new("a", "GET", "/", at(i as f64)));
        assert_eq!(a.rules_risk, 0.0);
    }
    assert_eq!(g.reload(cfg(5)).unwrap(), ReloadReport::default());
    assert_eq!(g.config().guard.burst_max_events, Some(5));
    // the five requests before the reload still count
    let a = g.assess(&Event::new("a", "GET", "/", at(5.0)));
    assert!(a.rules_risk > 0.0, "{a:?}");
    assert_eq!(
        g.assess(&Event::new("b", "GET", "/", at(5.0))).rules_risk,
        0.0
    );
}

#[test]
fn reload_keeps_keys_that_shape_learned_state() {
    let g = Guard::from_toml_str("[guard]\nwarn_below = 0.5\n").unwrap();
    let kept = g
        .reload(
            Config::from_toml_str(
                "[guard]\nwarn_below = 0.55\ntime_source = \"system\"\nmax_actors = 10\n\
                 [guard.adaptive]\nwarmup_secs = 1\n",
            )
            .unwrap(),
        )
        .unwrap()
        .kept;
    assert_eq!(
        kept,
        ["guard.time_source", "guard.max_actors", "guard.adaptive"]
    );
    let c = g.config();
    assert_eq!(c.guard.warn_below, 0.55, "the rest applies");
    assert_eq!(c.guard.time_source, TimeSource::Event);
    assert_eq!(c.guard.max_actors, NonZeroUsize::new(100_000));
    assert_eq!(c.guard.adaptive.warmup_secs, 300.0);
}

#[test]
fn reload_refuses_a_model_for_another_feature_layout() {
    let dir = std::env::temp_dir().join(format!("pg_reload_model_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let full = Model::builtin().to_toml_string();
    let older = full.replacen(
        &format!("name = \"{}\"", FEATURE_NAMES[0]),
        "name = \"renamed\"",
        1,
    );
    std::fs::write(dir.join("old.toml"), older.replace("built-in", "older")).unwrap();
    std::fs::write(dir.join("new.toml"), full.replace("built-in", "retrained")).unwrap();
    let g = Guard::from_toml_str("").unwrap();
    let load = |m: &str| Config::from_toml_str(&format!("[guard]\nmodel = {:?}\n", dir.join(m)));
    let e = g.reload(load("old.toml").unwrap()).unwrap_err().to_string();
    assert!(e.contains("feature layout"), "{e}");
    assert!(g.model().description.starts_with("built-in"), "kept");
    assert!(g.reload(load("missing.toml").unwrap()).is_err());
    assert!(g.reload(load("new.toml").unwrap()).is_ok());
    assert!(g.model().description.starts_with("retrained"));
    // startup stays lenient: an older model still loads …
    let old = Guard::new(load("old.toml").unwrap()).unwrap();
    // … and the rest of the config can still be reloaded with it (one warning)
    let r = old.reload(load("old.toml").unwrap()).unwrap();
    assert!(r.model_warning.unwrap().contains("feature layout"));
    assert_eq!(
        old.reload(load("old.toml").unwrap()).unwrap().model_warning,
        None
    );
    // switching it to a model that fits is fine, and back is not
    assert!(old.reload(load("new.toml").unwrap()).is_ok());
    assert!(old.reload(load("old.toml").unwrap()).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bot_score_bounds() {
    let g = Guard::from_toml_str("").unwrap();
    let a = g.assess(&Event::new("a", "GET", "/", at(0.0)));
    assert!((1..=99).contains(&a.bot_score));
}
