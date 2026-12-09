//! The checks serde can't make (ranges, URLs, CIDRs, keys that only work together), one
//! file per group of sections. [`GatewayConfig::validate`] runs them in a fixed order:
//! a config with several mistakes is refused for the first one in that order.

use super::GatewayConfig;

mod api;
mod core;
mod hardening;
mod intel;
mod policy;
mod waf;

impl GatewayConfig {
    /// Checks the values serde can't (ranges, URLs, CIDRs). `load` and `from_toml_str`
    /// call it; so does `Compiled::compile`, for configs built or changed in code.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_upstream()?;
        self.validate_detect_layers()?;
        self.validate_addresses()?;
        self.validate_waf()?;
        self.validate_api_enforce()?;
        self.validate_verified_bots()?;
        self.validate_authz()?;
        self.validate_tls()?;
        self.validate_websocket()?;
        self.validate_sessions()?;
        self.validate_exploit_detection()?;
        self.validate_near_duplicate()?;
        self.validate_bans()?;
        self.validate_limits()?;
        self.validate_persistence()?;
        self.validate_api_discovery()?;
        self.validate_challenge()?;
        self.validate_origin_auth()?;
        self.validate_deception()?;
        self.validate_block_response()?;
        self.validate_identity()?;
        self.validate_bola()?;
        self.validate_crowdsec()?;
        Ok(())
    }
}
