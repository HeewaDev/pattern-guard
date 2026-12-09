use std::net::IpAddr;

use crate::ipnet::Cidr;

use super::*;
use std::time::Duration;

fn entry(action: IntelAction, source: &str, ttl: Option<u64>) -> IntelEntry {
    IntelEntry {
        action,
        source: source.into(),
        reason: "test".into(),
        expires: ttl.map(|s| Instant::now() + Duration::from_secs(s)),
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn lookup_strongest_and_remove() {
    let s = IntelStore::default();
    s.add(
        Cidr::parse("1.2.3.4").unwrap(),
        entry(IntelAction::Challenge, "crowdsec:CAPI", None),
    );
    s.add(
        Cidr::parse("1.2.3.0/24").unwrap(),
        entry(IntelAction::Ban, "suricata", Some(60)),
    );
    assert_eq!(s.lookup(ip("1.2.3.4")).unwrap().action, IntelAction::Ban);
    s.remove(Cidr::parse("1.2.3.0/24").unwrap(), "suricata");
    assert_eq!(
        s.lookup(ip("1.2.3.4")).unwrap().action,
        IntelAction::Challenge
    );
    s.clear_source("crowdsec");
    assert!(s.lookup(ip("1.2.3.4")).is_none());
    s.add(
        Cidr::parse("5.5.5.5").unwrap(),
        entry(IntelAction::Ban, "wazuh", Some(0)),
    );
    assert!(s.lookup(ip("5.5.5.5")).is_none(), "expired");
    s.sweep();
    assert_eq!(s.len(), 0);
}

#[test]
fn same_source_replaces_other_sources_add_up() {
    let s = IntelStore::default();
    let c = Cidr::parse("2001:db8::1").unwrap();
    s.add(c, entry(IntelAction::Challenge, "suricata", Some(60)));
    s.add(c, entry(IntelAction::Ban, "suricata", Some(60)));
    s.add(c, entry(IntelAction::Challenge, "wazuh", Some(60)));
    assert_eq!(s.len(), 2);
    assert_eq!(
        s.lookup(ip("2001:db8::1")).unwrap().action,
        IntelAction::Ban
    );
    // a /64 range from any source is found in O(1)
    s.add(
        Cidr::parse("2001:db8:5:6::/64").unwrap(),
        entry(IntelAction::Ban, "crowdsec:cscli", None),
    );
    assert!(s.lookup(ip("2001:db8:5:6::abcd")).is_some());
    assert!(s.lookup(ip("2001:db8:5:7::1")).is_none());
    assert_eq!(
        s.list("crowdsec")[0].0,
        "2001:db8:5:6::/64",
        "listed as its /64"
    );
    s.remove(Cidr::parse("2001:db8:5:6::/64").unwrap(), "crowdsec");
    assert!(s.lookup(ip("2001:db8:5:6::abcd")).is_none());
    assert_eq!(s.len(), 2);
}

#[test]
fn caps_evict_soonest_expiring_of_the_same_source_only() {
    let s = IntelStore::new(1_000).with_source_cap("gateway:ban", 3);
    s.add(
        Cidr::parse("192.0.2.1").unwrap(),
        entry(IntelAction::Ban, "crowdsec:CAPI", Some(10)),
    );
    for (i, ttl) in [(1, Some(600)), (2, Some(60)), (3, None), (4, Some(3600))] {
        s.add(
            Cidr::parse(&format!("203.0.113.{i}")).unwrap(),
            entry(IntelAction::Ban, "gateway:ban", ttl),
        );
    }
    // 203.0.113.2 expired soonest and was evicted; the CrowdSec entry stays
    assert_eq!(s.len(), 4);
    assert_eq!(s.evicted(), 1);
    assert!(s.lookup(ip("203.0.113.2")).is_none());
    for kept in ["203.0.113.1", "203.0.113.3", "203.0.113.4", "192.0.2.1"] {
        assert!(s.lookup(ip(kept)).is_some(), "{kept}");
    }
    // a never-expiring entry goes last
    s.add(
        Cidr::parse("203.0.113.5").unwrap(),
        entry(IntelAction::Ban, "gateway:ban", Some(7200)),
    );
    assert!(s.lookup(ip("203.0.113.1")).is_none());
    assert!(s.lookup(ip("203.0.113.3")).is_some());
    assert_eq!(s.list("gateway:ban").len(), 3);
}

#[test]
fn many_addresses_of_one_slash64_become_one_entry() {
    let s = IntelStore::default();
    let ban = |a: &str, ttl| {
        s.add_aggregated(ip(a), entry(IntelAction::Ban, "gateway:ban", Some(ttl)));
    };
    for i in 1..AGGREGATE_V6 {
        ban(&format!("2001:db8:1:2::{i:x}"), 60);
    }
    // another source's entry in the same /64 is left alone
    s.add(
        Cidr::parse("2001:db8:1:2::ffff").unwrap(),
        entry(IntelAction::Challenge, "suricata", Some(60)),
    );
    assert_eq!(s.len(), AGGREGATE_V6);
    ban("2001:db8:1:2::100", 600);
    assert_eq!(s.len(), 2, "one /64 ban plus the Suricata entry");
    let listed = s.list("gateway:ban");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, "2001:db8:1:2::/64");
    assert!(
        listed[0]
            .1
            .reason
            .starts_with("16 addresses of 2001:db8:1:2::/64")
    );
    // covers addresses never seen, keeps the latest expiry
    let e = s.lookup(ip("2001:db8:1:2:dead:beef::1")).unwrap();
    assert_eq!(e.action, IntelAction::Ban);
    assert!(e.expires.unwrap() > Instant::now() + Duration::from_secs(500));
    // later bans inside it extend it rather than add entries
    ban("2001:db8:1:2::200", 7200);
    assert_eq!(s.len(), 2);
    let e = s.lookup(ip("2001:db8:1:2::1")).unwrap();
    assert!(e.expires.unwrap() > Instant::now() + Duration::from_secs(7000));
    // the neighbouring /64 and IPv4 are untouched
    assert!(s.lookup(ip("2001:db8:1:3::1")).is_none());
    for i in 0..40 {
        s.add_aggregated(
            ip(&format!("198.51.100.{i}")),
            entry(IntelAction::Ban, "gateway:ban", Some(60)),
        );
    }
    assert_eq!(s.len(), 42, "IPv4 is never aggregated");
}

#[test]
fn sweep_removes_only_expired_and_len_is_counted() {
    let s = IntelStore::default();
    for i in 0..10_000u32 {
        let a = std::net::Ipv4Addr::from(0x0a00_0000 + i);
        s.add(
            Cidr::parse(&a.to_string()).unwrap(),
            entry(
                IntelAction::Ban,
                "gateway:ban",
                Some(if i % 2 == 0 { 0 } else { 3600 }),
            ),
        );
    }
    assert_eq!(s.len(), 10_000);
    s.sweep_at(Instant::now() + Duration::from_millis(1));
    assert_eq!(s.len(), 5_000);
    assert_eq!(s.list("gateway").len(), 5_000);
    assert!(s.lookup(ip("10.0.0.1")).is_some());
    assert!(s.lookup(ip("10.0.0.2")).is_none());
}

#[test]
fn export_covers_every_source_across_batches() {
    let s = IntelStore::default();
    // more than one batch for one source, a few for others, ranges and /64s
    for i in 0..(SWEEP_BATCH as u32 * 2 + 10) {
        s.add(
            Cidr::parse(&std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string()).unwrap(),
            entry(IntelAction::Ban, "gateway:ban", Some(600 + i as u64)),
        );
    }
    s.add(
        Cidr::parse("198.51.100.0/24").unwrap(),
        entry(IntelAction::Challenge, "crowdsec:CAPI", None),
    );
    s.add(
        Cidr::parse("2001:db8:1:2::/64").unwrap(),
        entry(IntelAction::Ban, "suricata", Some(60)),
    );
    s.add(
        Cidr::parse("192.0.2.1").unwrap(),
        entry(IntelAction::Ban, "wazuh", Some(0)), // already expired
    );
    let all = s.export();
    assert_eq!(all.len(), SWEEP_BATCH * 2 + 10 + 2);
    let targets: std::collections::HashSet<&str> = all.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(targets.len(), all.len(), "no entry twice");
    assert!(targets.contains("198.51.100.0/24") && targets.contains("2001:db8:1:2::/64"));
    assert!(
        !targets.contains("192.0.2.1"),
        "expired entries are left out"
    );
}
