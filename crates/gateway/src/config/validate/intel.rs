//! `[verified_bots]` and `[crowdsec]`.

use crate::config::GatewayConfig;

impl GatewayConfig {
    pub(super) fn validate_verified_bots(&self) -> Result<(), String> {
        let vb = &self.verified_bots;
        if vb.enabled && !(3600..=604_800).contains(&vb.refresh_secs) {
            return Err("verified_bots.refresh_secs must be 3600 to 604800".into());
        }
        Ok(())
    }

    pub(super) fn validate_crowdsec(&self) -> Result<(), String> {
        if self.crowdsec.push && !self.crowdsec.enabled {
            return Err("crowdsec.push needs crowdsec.enabled".into());
        }
        if self.crowdsec.enabled {
            if !self.crowdsec.url.starts_with("http://") {
                return Err("crowdsec.url must be http:// (local API)".into());
            }
            if self.crowdsec.api_key.is_none() && self.crowdsec.api_key_env.is_none() {
                return Err("crowdsec: set api_key_env (or api_key)".into());
            }
            if self.crowdsec.push
                && self.crowdsec.password.is_none()
                && self.crowdsec.password_env.is_none()
            {
                return Err("crowdsec.push: set password_env (or password) of the machine".into());
            }
            if self.crowdsec.push && self.crowdsec.machine_id.trim().is_empty() {
                return Err("crowdsec.machine_id must not be empty".into());
            }
        }
        Ok(())
    }
}
