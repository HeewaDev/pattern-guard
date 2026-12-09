use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use hyper::Request;

use super::*;

const BASE: &str = "upstream = \"http://127.0.0.1:1\"\n";

fn cfg(toml: &str) -> GatewayConfig {
    GatewayConfig::from_toml_str(&format!("{BASE}{toml}")).unwrap()
}

fn state(toml: &str) -> Arc<State> {
    crate::build_state(cfg(toml)).unwrap()
}

fn get(path: &str) -> hyper::http::request::Parts {
    Request::get(path).body(()).unwrap().into_parts().0
}

fn counts(state: &State) -> (u64, u64) {
    let m = &state.runtime.metrics;
    (m.reloads_ok.load(Relaxed), m.reloads_failed.load(Relaxed))
}

const IP: &str = "203.0.113.9";

#[test]
fn a_valid_change_applies() {
    let st = state("mode = \"detect\"\n");
    let ip: IpAddr = IP.parse().unwrap();
    assert!(
        st.compiled()
            .rules
            .evaluate(ip, &get("/admin"), None)
            .terminal
            .is_none()
    );
    let r = reload(
        &st,
        cfg("mode = \"prevent\"\n[[rules]]\nname = \"admin\"\npath = \"/admin\"\naction = \"block\"\n"),
    )
    .unwrap();
    assert!(r.kept.is_empty() && r.tasks.is_empty());
    let c = st.compiled();
    assert_eq!(c.cfg.mode, crate::config::Mode::Prevent);
    assert!(
        c.rules
            .evaluate(ip, &get("/admin"), None)
            .terminal
            .is_some()
    );
    assert_eq!(counts(&st), (1, 0));
}

#[test]
fn detect_layers_reload_with_the_mode() {
    use crate::proxy::Layer;
    let st = state("mode = \"prevent\"\ndetect_layers = [\"behaviour\"]\n");
    let c = st.compiled();
    assert!(!c.enforces(Layer::Behaviour) && c.enforces(Layer::Waf));
    // the engine is enforced too, once taken off the list
    reload(&st, cfg("mode = \"prevent\"\n")).unwrap();
    assert!(st.compiled().enforces(Layer::Behaviour));
    // the WAF watched instead
    reload(&st, cfg("mode = \"prevent\"\ndetect_layers = [\"waf\"]\n")).unwrap();
    let c = st.compiled();
    assert!(c.enforces(Layer::Behaviour) && !c.enforces(Layer::Waf));
    // detect mode enforces nothing, whatever the list
    reload(&st, cfg("mode = \"detect\"\ndetect_layers = [\"waf\"]\n")).unwrap();
    let c = st.compiled();
    assert!(c.watched.is_empty());
    assert!(Layer::ALL.iter().all(|l| !c.enforces(*l)));
    // a refused name keeps the running config
    let before = st.compiled();
    let refused = GatewayConfig::from_toml_str(&format!(
        "{BASE}mode = \"prevent\"\ndetect_layers = [\"trap\"]\n"
    ));
    assert!(refused.is_err());
    let mut sneaked = cfg("mode = \"prevent\"\n");
    sneaked.detect_layers = vec!["reputation".into()];
    assert!(reload(&st, sneaked).unwrap_err().contains("detect_layers"));
    assert!(Arc::ptr_eq(&before, &st.compiled()));
}

#[test]
fn an_invalid_change_keeps_the_running_config() {
    let st = state("[[rules]]\nname = \"admin\"\npath = \"/admin\"\naction = \"block\"\n");
    let before = st.compiled();
    let bad = [
        // compile errors, each a different section
        "[[rules]]\nname = \"x\"\npath_regex = \"(\"\naction = \"block\"\n",
        "[[rate_limits]]\nname = \"x\"\nkey = \"cookie\"\nrequests = 1\nper_secs = 1\n",
        "[[operations]]\nname = \"x\"\naccount = \"form:user\"\n",
        "[geo]\ndeny_countries = [\"ZZ\"]\n",
        "[crowdsec]\nenabled = true\napi_key_env = \"PG_RELOAD_TEST_UNSET\"\n",
        "guard_config = \"/nonexistent/guard.toml\"\n",
        "[[clients.routes]]\npath_regex = \"(\"\nkind = \"server\"\n",
    ];
    for (i, b) in bad.iter().enumerate() {
        let e = reload(&st, cfg(b)).unwrap_err();
        assert!(!e.is_empty());
        assert!(Arc::ptr_eq(&before, &st.compiled()), "{b}");
        assert_eq!(counts(&st), (0, i as u64 + 1));
    }
    assert!(
        reload(
            &st,
            cfg("[[rules]]\nname = \"x\"\npath_regex = \"(\"\naction = \"block\"\n")
        )
        .unwrap_err()
        .contains("rule \"x\""),
        "the error names the section"
    );
    // a config that doesn't parse is refused before anything is compiled
    let dir = std::env::temp_dir().join(format!("pg_reload_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("gateway.toml");
    std::fs::write(&path, format!("{BASE}typo = 1\n")).unwrap();
    assert!(reload_from_path(&st, &path).unwrap_err().contains("typo"));
    std::fs::write(&path, format!("{BASE}[[rules]]\nname = \"x\"\n")).unwrap();
    let e = reload_from_path(&st, &path).unwrap_err();
    assert!(
        !e.contains('\n') && e.contains("line 2") && e.ends_with("missing field `action`"),
        "{e}"
    );
    assert!(Arc::ptr_eq(&before, &st.compiled()));
    std::fs::write(&path, format!("{BASE}mode = \"detect\"\n")).unwrap();
    assert!(reload_from_path(&st, &path).is_ok());
    assert_eq!(st.compiled().cfg.mode, crate::config::Mode::Detect);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restart_only_keys_keep_their_running_values() {
    let st = state("listen = \"127.0.0.1:8080\"\n");
    let r = reload(
        &st,
        cfg(
            "listen = \"127.0.0.1:9999\"\nadmin_listen = \"127.0.0.1:9998\"\n\
             [log]\ndecisions = \"/nonexistent/decisions.jsonl\"\ninclude_allowed = true\n\
             [limits]\nmax_bans = 5\nmax_intel_entries_per_source = 6\n\
             decision_log_queue_bytes = 65536\nmax_connections_per_ip = 3\n\
             shutdown_grace_secs = 2\n\
             [persistence]\npath = \"/nonexistent/state.json\"\ninterval_secs = 60\n",
        ),
    )
    .unwrap();
    assert_eq!(r.kept, RESTART_ONLY[..7]);
    let c = st.compiled();
    assert_eq!(c.cfg.listen.port(), 8080);
    assert_eq!(c.cfg.admin_listen.unwrap().port(), 9901);
    assert_eq!(c.cfg.log.decisions, None);
    assert_eq!(c.cfg.limits.max_bans, 100_000);
    assert_eq!(c.cfg.persistence.path, None);
    // the other keys of the same sections apply
    assert!(c.cfg.log.include_allowed);
    assert_eq!(c.cfg.limits.max_connections_per_ip, 3);
    assert_eq!(c.cfg.limits.shutdown_grace_secs, 2);
    assert_eq!(c.cfg.persistence.interval_secs, 60);
    // the upstream's TLS settings: the client is built once
    let mut tls = cfg("listen = \"127.0.0.1:8080\"\n");
    tls.upstream = "https://127.0.0.1:1".into();
    tls.upstream_ca_file = Some("/nonexistent/ca.pem".into());
    tls.upstream_http2 = true;
    let r = reload(&st, tls).unwrap();
    assert_eq!(r.kept, RESTART_ONLY[7..]);
    let c = st.compiled();
    assert_eq!(
        (c.cfg.upstream.as_str(), c.cfg.upstream_http2),
        ("https://127.0.0.1:1", false)
    );
}

#[test]
fn client_kinds_reload() {
    use crate::config::ClientKind;
    let st = state("");
    let post = hyper::Method::POST;
    let kind = || st.compiled().clients.kind(&post, "/webhooks/pay");
    assert_eq!(kind(), ClientKind::Browser);
    let hooks =
        "[[clients.routes]]\npath = \"/webhooks/\"\nmethods = [\"POST\"]\nkind = \"server\"\n";
    reload(&st, cfg(hooks)).unwrap();
    assert_eq!(kind(), ClientKind::Server);
    // a bad route is refused with everything else, naming its entry
    let e = reload(
        &st,
        cfg(&format!("{hooks}[[clients.routes]]\nkind = \"app\"\n")),
    )
    .unwrap_err();
    assert!(e.contains("clients.routes[1]"), "{e}");
    assert_eq!(kind(), ClientKind::Server);
    reload(&st, cfg("[clients]\ndefault = \"app\"\n")).unwrap();
    assert_eq!(kind(), ClientKind::App);
    reload(&st, cfg("")).unwrap();
    assert_eq!(kind(), ClientKind::Browser);
}

#[test]
fn learned_state_of_a_surviving_rate_limit_is_kept() {
    let limit = |name: &str| {
        format!(
            "[[rate_limits]]\nname = \"{name}\"\npath = \"/{name}\"\nrequests = 1\nper_secs = 3600\n"
        )
    };
    let st = state(&format!("{}{}", limit("login"), limit("search")));
    let ip: IpAddr = IP.parse().unwrap();
    let check = |path: &str| {
        st.compiled()
            .rate_limits
            .check(&st.learned.rate_buckets, ip, &get(path))
    };
    assert!(check("/login").is_none() && check("/search").is_none());
    assert!(check("/login").is_some(), "budget spent");
    // "search" removed, a new limit in front of "login"
    let r = reload(&st, cfg(&format!("{}{}", limit("api"), limit("login")))).unwrap();
    assert_eq!(r.forgotten, 1, "the bucket of \"search\"");
    assert!(check("/login").is_some(), "still spent after the reload");
    assert!(check("/api").is_none());
    // brought back: a fresh bucket
    reload(&st, cfg(&format!("{}{}", limit("login"), limit("search")))).unwrap();
    assert!(check("/search").is_none());
    assert!(check("/login").is_some());
}

#[test]
fn learned_state_survives_and_the_challenge_key_is_kept() {
    let st = state("[challenge]\ndifficulty = 8\n");
    let ip: IpAddr = IP.parse().unwrap();
    let cookie = st.compiled().challenger.clearance_cookie(ip);
    let cookie = cookie.split(';').next().unwrap().to_string();
    st.learned.intel.add(
        crate::ipnet::Cidr::parse("192.0.2.1").unwrap(),
        crate::intel::IntelEntry {
            action: crate::intel::IntelAction::Ban,
            source: crate::policy::bans::SOURCE.into(),
            reason: "test".into(),
            expires: None,
        },
    );
    reload(&st, cfg("[challenge]\ndifficulty = 10\n")).unwrap();
    let c = st.compiled();
    assert_eq!(c.challenger.difficulty, 10);
    assert!(
        c.challenger.has_clearance(ip, Some(&cookie)),
        "same (random) key"
    );
    assert!(
        st.learned
            .intel
            .lookup("192.0.2.1".parse().unwrap())
            .is_some()
    );
    // a new secret is a new key
    let secret = "ab".repeat(16);
    reload(&st, cfg(&format!("[challenge]\nsecret = \"{secret}\"\n"))).unwrap();
    assert!(!st.compiled().challenger.has_clearance(ip, Some(&cookie)));
}

#[test]
fn the_engine_model_and_thresholds_reload() {
    let dir = std::env::temp_dir().join(format!("pg_reload_guard_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let model = pattern_guard::Model::builtin().to_toml_string();
    std::fs::write(dir.join("m.toml"), model.replace("built-in", "retrained")).unwrap();
    let partial = model.replacen("name = \"actor_burst\"", "name = \"other\"", 1);
    std::fs::write(dir.join("partial.toml"), partial).unwrap();
    let guard = |body: &str| {
        std::fs::write(dir.join("guard.toml"), body).unwrap();
        format!("guard_config = {:?}\n", dir.join("guard.toml"))
    };
    let st = state("");
    reload(
        &st,
        cfg(&guard("[guard]\nwarn_below = 0.7\nmodel = \"m.toml\"\n")),
    )
    .unwrap();
    let g = &st.learned.guard;
    assert!(g.model().description.starts_with("retrained"));
    assert_eq!(g.config().guard.warn_below, 0.7);
    // a model for another feature layout is refused, with everything else
    let e = reload(
        &st,
        cfg(&format!(
            "{}[[rules]]\nname = \"r\"\npath = \"/r\"\naction = \"block\"\n",
            guard("[guard]\nmodel = \"partial.toml\"\n")
        )),
    )
    .unwrap_err();
    assert!(
        e.starts_with("guard_config:") && e.contains("feature layout"),
        "{e}"
    );
    assert!(g.model().description.starts_with("retrained"));
    assert!(st.compiled().cfg.rules.is_empty());
    // restart-only engine keys are reported with the gateway's
    let r = reload(&st, cfg(&guard("[guard]\nmax_actors = 10\n"))).unwrap();
    assert_eq!(r.kept, ["guard.max_actors"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A gateway that started with an older model (one feature missing, which startup
/// accepts) can still reload the rest of its config.
#[test]
fn an_older_model_does_not_block_later_reloads() {
    let dir = std::env::temp_dir().join(format!("pg_reload_old_model_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let model = pattern_guard::Model::builtin().to_toml_string();
    let older = model.replacen("name = \"actor_burst\"", "name = \"retired\"", 1);
    std::fs::write(dir.join("older.toml"), older.replace("built-in", "older")).unwrap();
    std::fs::write(dir.join("full.toml"), model).unwrap();
    let guard = |m: &str| {
        let path = dir.join(format!("guard-{m}"));
        std::fs::write(&path, format!("[guard]\nmodel = \"{m}\"\n")).unwrap();
        format!("guard_config = {path:?}\n")
    };
    let rule = "[[rules]]\nname = \"admin\"\npath = \"/admin\"\naction = \"block\"\n";
    let st = state(&guard("older.toml"));
    let r = reload(&st, cfg(&format!("{}{rule}", guard("older.toml")))).unwrap();
    assert!(r.warnings[0].contains("feature layout"), "{:?}", r.warnings);
    let ip: IpAddr = IP.parse().unwrap();
    let admin = st.compiled().rules.evaluate(ip, &get("/admin"), None);
    assert!(admin.terminal.is_some(), "the rule applies");
    assert!(st.learned.guard.model().description.starts_with("older"));
    // warned once
    let r = reload(&st, cfg(&format!("{}{rule}", guard("older.toml")))).unwrap();
    assert!(r.warnings.is_empty());
    // moving to a model that fits works; moving back is refused
    reload(&st, cfg(&guard("full.toml"))).unwrap();
    assert!(reload(&st, cfg(&guard("older.toml"))).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `reload` takes a `GatewayConfig` built or changed in code, which never went
/// through `GatewayConfig::load`: its values are validated all the same.
#[test]
fn values_set_in_code_are_validated() {
    let st = state("");
    let before = st.compiled();
    let mut threshold = cfg("");
    threshold.bans.threshold = 0;
    let mut difficulty = cfg("");
    difficulty.challenge.difficulty = 40;
    let mut https = cfg("");
    https.upstream = "ftp://127.0.0.1:1".into();
    for (bad, says) in [
        (threshold, "bans"),
        (difficulty, "challenge.difficulty"),
        (https, "upstream"),
    ] {
        let e = reload(&st, bad).unwrap_err();
        assert!(e.contains(says), "{e}");
        assert!(Arc::ptr_eq(&before, &st.compiled()));
    }
}
