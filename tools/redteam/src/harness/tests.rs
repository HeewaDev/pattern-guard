use std::net::IpAddr;

use pattern_guard_gateway::config::GatewayConfig;

use super::scenario::residential_pool;
use super::*;

#[test]
fn the_residential_pool_is_diverse_and_public() {
    let pool = residential_pool(7, 256);
    assert_eq!(pool.len(), 256);
    let nets: BTreeSet<_> = pool
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(v) => (v.octets()[0], v.octets()[1]),
            IpAddr::V6(_) => (0, 0),
        })
        .collect();
    assert_eq!(nets.len(), 256, "one address per /16");
    assert!(pool.iter().all(|ip| match ip {
        IpAddr::V4(v) =>
            !v.is_private() && !v.is_loopback() && ![192, 198, 203].contains(&v.octets()[0]),
        IpAddr::V6(_) => false,
    }));
    assert_eq!(pool, residential_pool(7, 256), "deterministic");
}

#[test]
fn the_default_config_parses() {
    let toml = DEFAULT_CONFIG.replace("{{UPSTREAM}}", "http://127.0.0.1:9");
    GatewayConfig::from_toml_str(&toml).unwrap();
    for mode in ["uniform", "tarpit", "fake_success", "shadow"] {
        let c = with_block_mode(&toml, mode).unwrap();
        let c = GatewayConfig::from_toml_str(&c).unwrap();
        assert_eq!(c.block_response.mode.as_str(), mode);
    }
    assert!(with_block_mode(&toml, "silent").is_err());
    assert!(with_block_mode(&with_block_mode(&toml, "uniform").unwrap(), "tarpit").is_err());
}
