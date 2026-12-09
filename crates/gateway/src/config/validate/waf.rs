//! `[waf]` and `[waf.near_duplicate]`.

use crate::config::GatewayConfig;

impl GatewayConfig {
    pub(super) fn validate_waf(&self) -> Result<(), String> {
        if !(0.0..=10.0).contains(&self.waf.block_score)
            || self.waf.log_score > self.waf.block_score
        {
            return Err("waf: need 0 ≤ log_score ≤ block_score ≤ 10".into());
        }
        if self.waf.enabled && self.waf.flag_oversize && self.waf.inspect_body_bytes < 1024 {
            return Err(
                "waf.inspect_body_bytes must be at least 1024 with waf.flag_oversize = true \
                 (every larger body would be flagged)"
                    .into(),
            );
        }
        if !(1..=4).contains(&self.waf.paranoia) {
            return Err("waf.paranoia must be 1–4".into());
        }
        if let Some(d) = self.waf.detection_paranoia {
            if !(self.waf.paranoia..=4).contains(&d) {
                return Err("waf.detection_paranoia must be from waf.paranoia to 4".into());
            }
        }
        Ok(())
    }

    pub(super) fn validate_near_duplicate(&self) -> Result<(), String> {
        let nd = &self.waf.near_duplicate;
        let similarity_ok = nd.similarity > 0.0 && nd.similarity <= 1.0;
        if !similarity_ok
            || !(0.0..=self.waf.block_score).contains(&nd.min_score)
            || nd.window_secs == 0
            || !(1..=64).contains(&nd.remember)
            || !(1..=10_000_000).contains(&nd.max_clients)
            || nd.ban_after > 1000
        {
            return Err("waf.near_duplicate: need 0 < similarity ≤ 1, 0 ≤ min_score ≤ waf.block_score, window_secs ≥ 1, remember 1–64, max_clients 1–10 000 000, ban_after ≤ 1000".into());
        }
        Ok(())
    }
}
