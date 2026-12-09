//! A measurement of the state files at the default caps (ignored by default).

use super::*;

/// State file sizes and save time with the engine and the reputation store at their
/// default caps: 100 000 actors (4 requests each), 50 000 clients and subnets,
/// 10 000 routes, 100 000 gateway bans and 500 000 CrowdSec entries.
/// `cargo test --release -p pattern-guard-gateway --lib -- --ignored full_caps --nocapture`
#[test]
#[ignore]
fn measure_save_at_full_caps() {
    let on = "[crowdsec]\nenabled = true\napi_key = \"k\"\n";
    let s = state(on);
    let word = |mut n: u64| {
        let mut w = String::new();
        for _ in 0..3 {
            w.push((b'a' + (n % 26) as u8) as char);
            n /= 26;
        }
        w
    };
    for i in 0..100_000u64 {
        let net = i % 60_000;
        let ip: IpAddr = format!("10.{}.{}.{}", net / 256, net % 256, i / 60_000 + 1)
            .parse()
            .unwrap();
        for j in 0..4 {
            let ev = Event::new(
                format!("ip:{ip}"),
                "GET",
                format!("/{}/{}", word((i + j) % 12_000), i * 50 + j),
                SystemTime::now(),
            )
            .with_ip(ip)
            .with_user_agent(format!("agent-{}", i % 60_000));
            s.learned.guard.assess(&ev);
            s.learned.guard.observe_response(&ev, 200);
        }
        let (c, e) = ban(
            &format!("172.{}.{}.{}", 16 + i / 65536, i / 256 % 256, i % 256),
            Some(3600),
        );
        s.learned.intel.add(c, e);
    }
    for i in 0..500_000u32 {
        s.learned.intel.add(
            Cidr::parse(&std::net::Ipv4Addr::from(0x5000_0000 + i).to_string()).unwrap(),
            IntelEntry {
                reason: "crowdsecurity/http-probing".into(),
                ..entry("crowdsec:CAPI", Some(86_400))
            },
        );
    }
    let d = dir("measure");
    let path = d.join("state.json");
    let saved = save(&s, &path).unwrap();
    let t = Instant::now();
    let fresh = state(on);
    restore(&fresh, &path);
    println!(
        "state files {:.1} MB ({:.1} MB reputation + {:.1} MB engine), save {:.2?}, load {:.2?} ({} reputation entries)",
        saved.bytes as f64 / 1e6,
        fs::metadata(&path).unwrap().len() as f64 / 1e6,
        fs::metadata(engine_path(&path)).unwrap().len() as f64 / 1e6,
        saved.took,
        t.elapsed(),
        fresh.learned.intel.len()
    );
    let _ = fs::remove_dir_all(&d);
}
