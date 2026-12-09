//! The state files' tests, one file per subject: a save and its restore, the restored
//! entries, files that are damaged or in the way, and a measurement at full caps.

mod bad_files;
mod measure;
mod restored_entries;
mod round_trip;

use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant, SystemTime};

use pattern_guard::Event;
use serde_json::Value;

use super::entries::MAX_REASON_BYTES;
use super::files::{engine_path, inventory_path, sibling, write_atomic};
use super::{restore, save, start};
use crate::challenge::hex;
use crate::config::GatewayConfig;
use crate::intel::{IntelAction, IntelEntry};
use crate::ipnet::Cidr;
use crate::policy::bans;
use crate::policy::deception::MarkKind;
use crate::state::State;
use crate::util::now_secs;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pg-persist-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn cfg(extra: &str) -> GatewayConfig {
    GatewayConfig::from_toml_str(&format!("upstream = \"http://127.0.0.1:1\"\n{extra}\n")).unwrap()
}

fn state(extra: &str) -> Arc<State> {
    crate::build_state(cfg(extra)).unwrap()
}

fn entry(source: &str, secs: Option<u64>) -> IntelEntry {
    IntelEntry {
        action: IntelAction::Ban,
        source: source.into(),
        reason: format!("test {source}"),
        expires: secs.map(|s| Instant::now() + Duration::from_secs(s)),
    }
}

fn ban(ip: &str, secs: Option<u64>) -> (Cidr, IntelEntry) {
    (Cidr::parse(ip).unwrap(), entry(bans::SOURCE, secs))
}

fn learn(s: &State) {
    for i in 0..20 {
        s.learned.guard.assess(&Event::new(
            format!("ip:198.51.100.{i}"),
            "GET",
            format!("/item/{i}"),
            SystemTime::now(),
        ));
    }
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Seconds left of the entry for `ip`, rounded.
fn left(s: &State, a: &str) -> Option<u64> {
    let e = s.learned.intel.lookup(ip(a))?;
    Some(
        (e.expires?
            .saturating_duration_since(Instant::now())
            .as_secs_f64())
        .round() as u64,
    )
}
