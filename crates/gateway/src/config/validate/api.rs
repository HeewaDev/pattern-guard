//! `[api]`, `[authz]`, `[identity]` and `[bola]`.

use crate::config::{GatewayConfig, SpecEnforce};

impl GatewayConfig {
    pub(super) fn validate_api_enforce(&self) -> Result<(), String> {
        if self.api.enforce != SpecEnforce::Off {
            if self.api.spec.is_none() {
                return Err("api.enforce needs api.spec".into());
            }
            if self.api.enforce_paths.is_empty()
                || self.api.enforce_paths.iter().any(|p| !p.starts_with('/'))
            {
                return Err("api.enforce needs api.enforce_paths: the path prefixes the spec covers (e.g. [\"/api/\"])".into());
            }
        }
        Ok(())
    }

    pub(super) fn validate_authz(&self) -> Result<(), String> {
        let a = &self.authz;
        let deny = |s: u16| (400..=599).contains(&s);
        if !deny(a.challenge_status) || !deny(a.block_status) {
            return Err("authz: challenge_status and block_status must be 4xx or 5xx".into());
        }
        if !a.path_prefix.is_empty() && !a.path_prefix.starts_with('/') {
            return Err("authz.path_prefix must start with /".into());
        }
        Ok(())
    }

    pub(super) fn validate_api_discovery(&self) -> Result<(), String> {
        if !(1..=3650).contains(&self.api.zombie_after_days) || self.api.learn_requests == 0 {
            return Err(
                "api: zombie_after_days must be 1 to 3650 and learn_requests at least 1".into(),
            );
        }
        if !(1..=crate::observability::inventory::MAX_CONFIRM_CLIENTS)
            .contains(&self.api.confirm_clients)
        {
            return Err(format!(
                "api.confirm_clients must be 1 to {}",
                crate::observability::inventory::MAX_CONFIRM_CLIENTS
            ));
        }
        if self.api.classify_one_in > 1_000_000 {
            return Err("api.classify_one_in must be 0 (off) to 1000000".into());
        }
        Ok(())
    }

    pub(super) fn validate_identity(&self) -> Result<(), String> {
        if let Some(id) = &self.identity {
            if id.leeway_secs > crate::identity::MAX_LEEWAY_SECS {
                return Err(format!(
                    "identity.leeway_secs must be at most {}",
                    crate::identity::MAX_LEEWAY_SECS
                ));
            }
            if id.user_claim.trim().is_empty() {
                return Err("identity.user_claim must name a claim".into());
            }
            if id.hs256_secret.is_none()
                && id.hs256_secret_env.is_none()
                && id.key_files.is_empty()
                && id.jwks_url.is_none()
            {
                return Err("identity: set hs256_secret_env (or hs256_secret), key_files or jwks_url: without a key no token can be verified".into());
            }
        }
        Ok(())
    }

    pub(super) fn validate_bola(&self) -> Result<(), String> {
        let b = &self.bola;
        if !(60..=86_400).contains(&b.window_secs) {
            return Err("bola.window_secs must be between 60 and 86400".into());
        }
        let max = crate::policy::bola::MAX_THRESHOLD;
        if [b.unowned, b.distinct, b.sequential, b.not_found]
            .iter()
            .any(|&v| v > max)
        {
            return Err(format!("bola: thresholds must be at most {max}"));
        }
        if b.sequential > crate::policy::bola::store::BLOCK_IDS {
            return Err(format!(
                "bola.sequential must be at most {} (the ids in a block)",
                crate::policy::bola::store::BLOCK_IDS
            ));
        }
        if !(1.0..=100.0).contains(&b.factor) {
            return Err("bola.factor must be between 1 and 100".into());
        }
        if b.shared_after > 4 {
            return Err("bola.shared_after must be at most 4 (0 = never shared)".into());
        }
        if !(1..=1_000_000).contains(&b.max_users) {
            return Err("bola.max_users must be between 1 and 1000000".into());
        }
        if !(16..=4_096).contains(&b.max_ids_per_user) {
            return Err("bola.max_ids_per_user must be between 16 and 4096".into());
        }
        if b.max_response_bytes > 16 * 1024 * 1024 {
            return Err("bola.max_response_bytes must be at most 16 MiB (16777216)".into());
        }
        if b.enabled && !b.endpoints.is_empty() && self.identity.is_none() {
            return Err("bola: needs [identity]: only a verified user can be judged".into());
        }
        Ok(())
    }
}
