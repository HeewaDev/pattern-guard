//! The address lists (`client_ip.trusted_proxies`, `[access]`) and `[bans]`.

use crate::config::GatewayConfig;
use crate::ipnet::Cidr;

impl GatewayConfig {
    pub(super) fn validate_addresses(&self) -> Result<(), String> {
        for list in [
            &self.client_ip.trusted_proxies,
            &self.access.allow,
            &self.access.deny,
            &self.access.challenge,
        ] {
            for c in list {
                Cidr::parse(c).ok_or_else(|| format!("bad IP/CIDR {c:?}"))?;
            }
        }
        Ok(())
    }

    pub(super) fn validate_bans(&self) -> Result<(), String> {
        if self.bans.threshold == 0
            || self.bans.escalation < 1.0
            || !self.bans.escalation.is_finite()
        {
            return Err("bans: need threshold ≥ 1 and escalation ≥ 1".into());
        }
        Ok(())
    }
}
