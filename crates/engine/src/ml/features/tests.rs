use super::*;
use crate::config::AdaptiveConfig;
use crate::util::normalize::{hash_str, normalize_path};
use std::time::{Duration, SystemTime};

fn ev(actor: &str, method: &str, path: &str, t: f64) -> Prepared {
    let e = Event::new(
        actor,
        method,
        path,
        SystemTime::UNIX_EPOCH + Duration::from_secs_f64(t),
    )
    .with_user_agent("test-agent");
    let n = normalize_path(path);
    Prepared::new(&e, hash_str(&[method, &n.template]), n.id, false)
}

fn idx(name: &str) -> usize {
    FEATURE_NAMES.iter().position(|n| *n == name).unwrap()
}

#[test]
fn support_is_the_size_of_the_pool() {
    // the pools are these features, by name
    let names = |pool: &[usize]| pool.iter().map(|&i| FEATURE_NAMES[i]).collect::<Vec<_>>();
    assert_eq!(
        names(&CLIENT_POOL),
        [
            "client_fail_ratio",
            "client_new_actor_share",
            "client_route_share",
            "surge_x_client_route_share",
            "new_actor_surge_x_client_route_share",
            "new_actor_surge_x_client_new_share",
            "fail_surge_x_client_fail_ratio",
            "client_route_share_x_new_share",
        ]
    );
    assert_eq!(names(&SUBNET_POOL), ["subnet_fail_ratio"]);

    let mut fe = FeatureEngine::new(AdaptiveConfig::default(), None);
    // the only request of this client key: the whole pool rests on it
    let p = ev("ip:192.0.2.1", "POST", "/hook", 0.0);
    let (f, sup) = fe.observe(&p, 0.0);
    assert_eq!(f[idx("client_new_actor_share")], 1.0);
    assert!(CLIENT_POOL.iter().all(|&i| sup[i] == 1.0), "{sup:?}");
    // the network has no answer yet
    assert_eq!(sup[SUBNET_POOL[0]], 0.0);
    // the actor's own evidence and plain counts are not pooled
    let pooled = |i: usize| CLIENT_POOL.contains(&i) || SUBNET_POOL.contains(&i);
    assert!((0..N_FEATURES).all(|i| pooled(i) || sup[i] == f64::INFINITY));
    fe.observe_response(&p, 200, 0.0);
    // 49 more addresses with the same client key, within a second
    let mut sup = sup;
    for i in 1..50 {
        let p = ev(
            &format!("ip:198.51.{i}.7"),
            "POST",
            "/hook",
            0.01 * i as f64,
        );
        sup = fe.observe(&p, 0.01 * i as f64).1;
        fe.observe_response(&p, 200, 0.01 * i as f64);
    }
    assert!(CLIENT_POOL.iter().all(|&i| (sup[i] - 50.0).abs() < 0.2));
    // `observe_request` is the same vector
    let p = ev("ip:192.0.2.9", "GET", "/x", 1.0);
    let mut twin = FeatureEngine::new(AdaptiveConfig::default(), None);
    let mut other = FeatureEngine::new(AdaptiveConfig::default(), None);
    assert_eq!(twin.observe_request(&p, 1.0), other.observe(&p, 1.0).0);
}

#[test]
fn enumeration_and_failures() {
    let mut fe = FeatureEngine::new(AdaptiveConfig::default(), None);
    let mut f = [0.0; N_FEATURES];
    for i in 0..30 {
        let p = ev(
            "ip:192.0.2.1",
            "GET",
            &format!("/product/{}", 1000 + i),
            i as f64 * 5.0,
        );
        f = fe.observe_request(&p, i as f64 * 5.0);
        fe.observe_response(&p, 404, i as f64 * 5.0);
    }
    assert!(f[idx("actor_sequential")] > 0.8, "{:?}", f);
    assert!(f[idx("actor_fail_ratio")] > 0.8);
    assert!(f[idx("actor_regularity")] > 0.9);
    assert_eq!(f[idx("actor_route_share")], 1.0);
    assert_eq!(f[idx("actor_new")], (-29.0f64 / 5.0).exp());
}

#[test]
fn route_surge_after_warmup() {
    let mut fe = FeatureEngine::new(AdaptiveConfig::default(), None);
    let mut t = 0.0;
    // baseline: one request every 10s for an hour
    while t < 3600.0 {
        let p = ev(
            &format!("ip:198.51.100.{}", (t as u64 / 10) % 200),
            "GET",
            "/search?q=a",
            t,
        );
        let f = fe.observe_request(&p, t);
        let s = f[idx("surge_x_client_route_share")];
        assert!(s < 1.0, "no surge at baseline (t={t}): {s}");
        t += 10.0;
    }
    // flood: 50 rps from many IPs, same client fingerprint, one route
    let mut f = [0.0; N_FEATURES];
    for i in 0..3000 {
        let p = ev(
            &format!("ip:203.0.113.{}", i % 250),
            "GET",
            "/search?q=b",
            t,
        );
        f = fe.observe_request(&p, t);
        t += 0.02;
    }
    let s = f[idx("surge_x_client_route_share")];
    assert!(s > 2.0, "surge: {s}");
}

#[test]
fn baseline_resists_poisoning() {
    let mut fe = FeatureEngine::new(AdaptiveConfig::default(), None);
    let fail_x = idx("fail_surge_x_actor_fail_ratio");
    let mut t = 0.0;
    let mut n = 0u64;
    let mut login = |fe: &mut FeatureEngine, t: f64, status: u16| {
        n += 1;
        let p = ev(
            &format!("ip:198.51.{}.{}", n / 250 % 250, n % 250),
            "POST",
            "/login",
            t,
        );
        let f = fe.observe_request(&p, t);
        fe.observe_response(&p, status, t);
        f
    };
    // 30 min of normal logins, 10% failures
    while t < 1800.0 {
        login(&mut fe, t, if (t as u64 / 5) % 10 == 0 { 401 } else { 302 });
        t += 5.0;
    }
    // 15 min stuffing wave: 5 failures/s
    while t < 2700.0 {
        login(&mut fe, t, 401);
        t += 0.2;
    }
    // 2 min quiet, then a second wave must still register as a failure surge
    t += 120.0;
    let mut f = [0.0; N_FEATURES];
    for _ in 0..300 {
        f = login(&mut fe, t, 401);
        t += 0.2;
    }
    assert!(f[idx("actor_route_fail_ratio")] < 0.2, "fresh actor");
    let a = ev("ip:192.0.2.9", "POST", "/login", t);
    for _ in 0..3 {
        f = fe.observe_request(&a, t);
        fe.observe_response(&a, 401, t);
        t += 1.0;
    }
    assert!(f[fail_x] > 0.2, "second wave still a surge: {}", f[fail_x]);
    assert!(f[idx("actor_route_fail_ratio")] > 0.5);
}

#[test]
fn subnet_masking() {
    let fe = FeatureEngine::new(AdaptiveConfig::default(), None);
    let a = fe.subnet_key("203.0.113.7".parse().unwrap());
    let b = fe.subnet_key("203.0.113.200".parse().unwrap());
    let c = fe.subnet_key("203.0.114.7".parse().unwrap());
    assert_eq!(a, b);
    assert_ne!(a, c);
    let v6a = fe.subnet_key("2001:db8:1:2::1".parse().unwrap());
    let v6b = fe.subnet_key("2001:db8:1:2:ffff::9".parse().unwrap());
    assert_eq!(v6a, v6b);
}
