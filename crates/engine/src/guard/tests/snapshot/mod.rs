//! Snapshots: a round trip gives identical decisions, the clock resumes, the shape is
//! frozen, and what a full snapshot costs.

mod bounds;

use crate::guard::*;
use crate::snapshot::{FORMAT_VERSION, layout_fingerprint};
use serde_json::Value;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

/// Hybrid mode with rules and a small actor cap, so every table is used, LRU
/// eviction happens and cooldowns start.
const CONFIG: &str = "[guard]\nmax_actors = 50\nwindow_secs = 60\nburst_max_events = 25\nrepetition_max_count = 15\ncooldown_secs = 120\ncooldown_after_blocks = 2\n[guard.adaptive]\nwarmup_secs = 30\n";

fn at(t: f64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000) + Duration::from_secs_f64(t)
}

/// Request `i` of a deterministic mix: 80 browsing actors over 5 routes (object ids,
/// failed logins, two user agents) and a flooding scraper.
fn event(i: u64, t: f64) -> (Event, u16) {
    let flood = i % 4 == 0;
    let n = if flood { 250 } else { i * 7 % 80 };
    let ip: IpAddr = format!("198.51.100.{n}").parse().unwrap();
    let (method, path, status) = match (flood, i % 5) {
        (true, _) => ("GET", format!("/product/{}", 5000 + i), 404),
        (_, 0) => ("GET", format!("/product/{}", 1000 + i % 40), 200),
        (_, 1) => ("POST", "/login".to_string(), 401),
        (_, 2) => ("GET", "/search?q=shoes".to_string(), 200),
        (_, 3) => ("GET", format!("/api/items/{i}"), 200),
        _ => ("GET", "/".to_string(), 200),
    };
    let ua = if i % 3 == 0 {
        "curl/8.4"
    } else {
        "Mozilla/5.0"
    };
    let ev = Event::new(format!("ip:{ip}"), method, path, at(t))
        .with_ip(ip)
        .with_user_agent(ua);
    (ev, status)
}

/// Runs requests `range` at 4 per second starting at `t0`.
fn traffic(g: &Guard, range: std::ops::Range<u64>, t0: f64) -> Vec<Assessment> {
    range
        .map(|i| {
            let (ev, status) = event(i, t0 + i as f64 * 0.25);
            let a = g.assess(&ev);
            g.observe_response(&ev, status);
            a
        })
        .collect()
}

fn assert_same(a: &[Assessment], b: &[Assessment]) {
    assert_eq!(a.len(), b.len());
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        assert_eq!(x.decision, y.decision, "request {i}");
        assert_eq!(x.risk.to_bits(), y.risk.to_bits(), "request {i}");
        assert_eq!(
            x.model_risk.to_bits(),
            y.model_risk.to_bits(),
            "request {i}"
        );
        assert_eq!(
            x.rules_risk.to_bits(),
            y.rules_risk.to_bits(),
            "request {i}"
        );
        assert_eq!(x.features, y.features, "request {i}");
        assert_eq!(x.reasons, y.reasons, "request {i}");
    }
}

fn json(s: &Snapshot) -> Value {
    serde_json::from_slice(&s.to_json()).unwrap()
}

/// The learned state without the wall-clock time it was taken at.
fn learned(s: &Snapshot) -> Value {
    let mut v = json(s);
    v["state"]["taken_at"] = Value::Null;
    v
}

fn restored(v: &Value) -> Result<Guard, Error> {
    let g = Guard::from_toml_str(CONFIG).unwrap();
    g.restore(Snapshot::from_json(&serde_json::to_vec(v).unwrap())?)?;
    Ok(g)
}

#[test]
fn round_trip_gives_identical_decisions() {
    let original = Guard::from_toml_str(CONFIG).unwrap();
    let first = traffic(&original, 0..3000, 0.0);
    assert!(
        first.iter().any(|a| a.decision == Decision::Block),
        "the scraper is blocked"
    );
    let snap = original.snapshot();
    let s = snap.state.as_ref().unwrap();
    let end = 3000.0 * 0.25;
    assert!(
        s.cooldowns.iter().any(|(_, c)| c.until
            > at(end)
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs_f64()),
        "and is in a cooldown"
    );
    assert!(
        s.rules.len() > 0 && s.features.actors() == 50,
        "tables full"
    );
    let copy = Guard::from_toml_str(CONFIG).unwrap();
    copy.restore(Snapshot::from_json(&snap.to_json()).unwrap())
        .unwrap();
    assert_eq!(learned(&copy.snapshot()), learned(&snap), "lossless");

    // the same events right after, after a restart gap of an hour and of 400 days
    for gap in [0.0, 3600.0, 400.0 * 86400.0] {
        let a = traffic(&original, 3000..3600, end + gap);
        let b = traffic(&copy, 3000..3600, end + gap);
        assert_same(&a, &b);
        assert!(a.iter().all(|x| x.risk.is_finite()));
    }
}

#[test]
fn restart_gap_decays_as_if_time_passed() {
    let g = Guard::from_toml_str(CONFIG).unwrap();
    let ev = |t: f64| Event::new("ip:192.0.2.1", "GET", "/", at(t));
    for i in 0..60 {
        g.assess(&ev(i as f64 * 0.1));
    }
    let burst = |a: &Assessment| a.features[0];
    let hot = burst(&g.assess(&ev(6.0)));
    let copy = Guard::from_toml_str(CONFIG).unwrap();
    copy.restore(g.snapshot()).unwrap();
    // ten minutes later the burst has decayed as if the gateway had kept running
    let later = burst(&copy.assess(&ev(606.0)));
    assert_eq!(later.to_bits(), burst(&g.assess(&ev(606.0))).to_bits());
    assert!(hot > 3.0 && later < 0.8, "{hot} → {later}");
}

#[test]
fn system_clock_resumes_after_the_gap() {
    let cfg = "[guard]\ntime_source = \"system\"\n";
    let g = Guard::from_toml_str(cfg).unwrap();
    g.assess(&Event::new("a", "GET", "/", at(0.0)));
    let snap = g.snapshot();
    let s = snap.state.as_ref().unwrap();
    let (taken_at, saved) = (s.taken_at, s.clock.unwrap());
    let copy = Guard::from_toml_str(cfg).unwrap();
    let day = 86_400.0;
    copy.restore_at(
        snap,
        SystemTime::UNIX_EPOCH + Duration::from_secs_f64(taken_at + day),
    )
    .unwrap();
    let resumed = copy.snapshot().state.unwrap().clock.unwrap();
    assert!(
        resumed >= saved + day && resumed < saved + day + 5.0,
        "{saved} → {resumed}"
    );

    // a crafted clock and taken_at are bounded
    let mut v = json(&g.snapshot());
    v["state"]["clock"] = Value::from(1e300f64.to_bits());
    v["state"]["taken_at"] = Value::from(0u64);
    let crafted = Guard::from_toml_str(cfg).unwrap();
    crafted
        .restore(Snapshot::from_json(&serde_json::to_vec(&v).unwrap()).unwrap())
        .unwrap();
    let clock = crafted.snapshot().state.unwrap().clock.unwrap();
    assert!(
        clock <= MAX_SYSTEM_CLOCK_SECS + MAX_RESTART_GAP_SECS + 5.0,
        "{clock}"
    );
}

/// The serialised shape of format `FORMAT_VERSION`, frozen. If this fails, the
/// snapshot's shape changed (a field added, removed, reordered or re-encoded in
/// `ActorState`, `ClientState`, `SubnetState`, `RouteState`, `Strikes`, tracker
/// `Entry` or the containers): bump `FORMAT_VERSION`, so files of the old shape are
/// refused cleanly, and regenerate the file with
/// `PG_BLESS=1 cargo test -p pattern-guard --lib golden`.
#[test]
fn golden_snapshot_keeps_its_shape() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/snapshot-v1.json");
    if std::env::var_os("PG_BLESS").is_some() {
        let g = Guard::from_toml_str(
            "[guard]\nwindow_secs = 60\nburst_max_events = 5\ncooldown_secs = 120\ncooldown_after_blocks = 2\n",
        )
        .unwrap();
        for i in 0..90u64 {
            let (actor, ua, path, status) = match i % 3 {
                0 => (
                    "ip:198.51.100.7",
                    "Mozilla/5.0",
                    format!("/item/{}", i / 3),
                    200,
                ),
                1 => ("ip:198.51.100.8", "Mozilla/5.0", "/login".to_string(), 401),
                _ => (
                    "ip:203.0.113.9",
                    "curl/8",
                    format!("/item/{}", 1000 + i),
                    404,
                ),
            };
            let ev = Event::new(actor, "GET", path, at(i as f64))
                .with_ip(actor[3..].parse().unwrap())
                .with_user_agent(ua);
            g.assess(&ev);
            g.observe_response(&ev, status);
        }
        let mut v = json(&g.snapshot());
        v["state"]["taken_at"] = Value::from(1_700_000_100f64.to_bits());
        std::fs::write(path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let golden: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(
        golden["format"], FORMAT_VERSION,
        "FORMAT_VERSION changed: regenerate {path} (see this test's docs)"
    );
    let s = &golden["state"];
    let nonempty = |p: &[&str]| {
        p.iter()
            .fold(s, |v, k| &v[*k])
            .as_array()
            .is_some_and(|a| !a.is_empty())
    };
    assert!(
        ["actors", "clients", "subnets", "routes"]
            .iter()
            .all(|t| nonempty(&["features", t]))
            && nonempty(&["rules", "actors"])
            && nonempty(&["cooldowns"]),
        "the golden file uses every table"
    );
    // the layout fingerprint follows the toolchain's hash; the shape is what's tested
    let mut current = golden.clone();
    current["layout"] = Value::from(layout_fingerprint());
    let parsed = Snapshot::from_json(&serde_json::to_vec(&current).unwrap()).unwrap_or_else(|e| {
        panic!("the format-{FORMAT_VERSION} golden file no longer parses: {e}")
    });
    assert!(parsed.state.is_some());
    assert_eq!(
        serde_json::from_slice::<Value>(&parsed.to_json()).unwrap(),
        current,
        "a format-{FORMAT_VERSION} snapshot no longer serialises the same way: bump FORMAT_VERSION"
    );
}

/// Size and cost of a snapshot with every table at its default cap (100 000 actors,
/// 50 000 clients and subnets, 10 000 routes, cooldowns, and with `burst_max_events`
/// set the rules windows too), each actor sending `per_actor` requests over distinct
/// routes and object ids. While the snapshot is copied, another thread keeps calling
/// `assess` and records its slowest call (how long a request waits for the lock).
/// `cargo test --release -p pattern-guard --lib -- --ignored full_caps --nocapture`
#[test]
#[ignore]
fn measure_snapshot_at_full_caps() {
    let word = |mut n: u64| {
        let mut s = String::new();
        for _ in 0..3 {
            s.push((b'a' + (n % 26) as u8) as char);
            n /= 26;
        }
        s
    };
    for (cfg, per_actor) in [("", 4u64), ("", 40), ("burst_max_events = 100", 40)] {
        let cfg = format!("[guard]\n{cfg}\n");
        let g = Guard::from_toml_str(&cfg).unwrap();
        let fill = std::time::Instant::now();
        for i in 0..100_000u64 {
            let net = i % 60_000; // 60 000 /24 networks, one or two actors each
            let ip: IpAddr = format!("10.{}.{}.{}", net / 256, net % 256, i / 60_000 + 1)
                .parse()
                .unwrap();
            for j in 0..per_actor {
                let ev = Event::new(
                    format!("ip:{ip}"),
                    "GET",
                    format!("/{}/{}", word((i + j) % 12_000), i * 50 + j),
                    at(i as f64 * 0.01 + j as f64 * 0.001),
                )
                .with_ip(ip)
                .with_user_agent(format!("agent-{}", i % 60_000));
                g.assess(&ev);
                g.observe_response(&ev, if j % 3 == 0 { 404 } else { 200 });
            }
        }
        let fill = fill.elapsed();
        // the same probe without a snapshot: scheduling noise on this machine
        let idle = {
            let mut worst = Duration::ZERO;
            let ev = Event::new("ip:192.0.2.1", "GET", "/", at(2000.0));
            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_millis(300) {
                let t = std::time::Instant::now();
                g.assess(&ev);
                worst = worst.max(t.elapsed());
            }
            worst
        };
        println!("slowest assess without a snapshot: {idle:.2?}");
        let done = std::sync::atomic::AtomicBool::new(false);
        let (snap, copy_time, worst_wait) = std::thread::scope(|sc| {
            let probe = sc.spawn(|| {
                let mut worst = Duration::ZERO;
                let ev = Event::new("ip:192.0.2.1", "GET", "/", at(2000.0));
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let t = std::time::Instant::now();
                    g.assess(&ev);
                    worst = worst.max(t.elapsed());
                }
                worst
            });
            let t = std::time::Instant::now();
            let snap = g.snapshot();
            let copy_time = t.elapsed();
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            (snap, copy_time, probe.join().unwrap())
        });
        let t = std::time::Instant::now();
        let bytes = snap.to_json();
        let ser = t.elapsed();
        let t = std::time::Instant::now();
        let back = Snapshot::from_json(&bytes).unwrap();
        let de = t.elapsed();
        let fresh = Guard::from_toml_str(&cfg).unwrap();
        let t = std::time::Instant::now();
        fresh.restore(back).unwrap();
        let restore = t.elapsed();
        let s = snap.state.as_ref().unwrap();
        let [actors, clients, subnets, routes] = s.features.sizes();
        println!(
            "{} {per_actor} requests/actor (fill {fill:.1?}): actors {actors} clients {clients} subnets {subnets} \
             routes {routes} windows {} cooldowns {}: {:.1} MB JSON; copy {copy_time:.1?} (slowest assess \
             meanwhile {worst_wait:.2?}), serialise {ser:.1?}, parse {de:.1?}, restore {restore:.1?}",
            cfg.trim().replace('\n', " "),
            s.rules.len(),
            s.cooldowns.len(),
            bytes.len() as f64 / 1e6,
        );
    }
}
