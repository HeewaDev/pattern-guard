//! The top-level keys, `[tls]`, `[websocket]`, `[limits]` and `[persistence]`.

use crate::config::{
    GatewayConfig, MAX_SHUTDOWN_GRACE_SECS, MAX_WRITE_TIMEOUT_SECS, MIN_LOG_QUEUE_BYTES,
    MIN_PERSIST_INTERVAL_SECS,
};

impl GatewayConfig {
    pub(super) fn validate_upstream(&self) -> Result<(), String> {
        let https = self.upstream.starts_with("https://");
        if !https && !self.upstream.starts_with("http://") {
            return Err("upstream must be an http:// or https:// URL".into());
        }
        if self.upstream_http2 && !https {
            return Err(
                "upstream_http2 needs an https:// upstream (HTTP/2 is negotiated in TLS)".into(),
            );
        }
        if self.upstream_http2 && self.websocket.enabled {
            return Err("upstream_http2 and [websocket] don't go together: WebSocket upgrades need HTTP/1.1 to the upstream".into());
        }
        self.upstream
            .parse::<hyper::Uri>()
            .map_err(|e| format!("bad upstream URL: {e}"))?;
        Ok(())
    }

    pub(super) fn validate_detect_layers(&self) -> Result<(), String> {
        for l in &self.detect_layers {
            let layer = crate::proxy::Layer::from_name(l)
                .ok_or_else(|| format!("detect_layers: unknown layer {l:?}"))?;
            if let Some(why) = layer.unwatchable() {
                return Err(format!("detect_layers: {l:?} can't only watch: {why}"));
            }
        }
        Ok(())
    }

    pub(super) fn validate_tls(&self) -> Result<(), String> {
        let t = &self.tls;
        if t.enabled && (t.cert.is_none() || t.key.is_none()) {
            return Err("tls: set cert and key (PEM files)".into());
        }
        if !matches!(t.min_version.as_str(), "1.2" | "1.3") {
            return Err("tls.min_version must be \"1.2\" or \"1.3\"".into());
        }
        Ok(())
    }

    pub(super) fn validate_websocket(&self) -> Result<(), String> {
        let ws = &self.websocket;
        if !(1..=1_000_000).contains(&ws.max_tunnels)
            || ws.paths.iter().any(|p| !p.starts_with('/'))
        {
            return Err(
                "websocket: need max_tunnels 1–1 000 000 and paths that start with /".into(),
            );
        }
        Ok(())
    }

    pub(super) fn validate_limits(&self) -> Result<(), String> {
        if self.limits.decision_log_queue_bytes < MIN_LOG_QUEUE_BYTES {
            return Err(format!(
                "limits.decision_log_queue_bytes must be at least {MIN_LOG_QUEUE_BYTES}"
            ));
        }
        if self.limits.body_read_timeout_secs == 0 {
            return Err("limits.body_read_timeout_secs must be at least 1".into());
        }
        if self.limits.write_timeout_secs > MAX_WRITE_TIMEOUT_SECS {
            return Err(format!(
                "limits.write_timeout_secs must be at most {MAX_WRITE_TIMEOUT_SECS} (0 = never)"
            ));
        }
        if self.limits.max_bans == 0 || self.limits.max_intel_entries_per_source == 0 {
            return Err(
                "limits.max_bans and limits.max_intel_entries_per_source must be at least 1".into(),
            );
        }
        if self.limits.shutdown_grace_secs > MAX_SHUTDOWN_GRACE_SECS {
            return Err(format!(
                "limits.shutdown_grace_secs must be at most {MAX_SHUTDOWN_GRACE_SECS}"
            ));
        }
        Ok(())
    }

    pub(super) fn validate_persistence(&self) -> Result<(), String> {
        let p = &self.persistence;
        if p.path
            .as_ref()
            .is_some_and(|f| f.file_name().is_none() || f.to_string_lossy().ends_with('/'))
        {
            return Err("persistence.path must name a file".into());
        }
        if p.interval_secs != 0 && p.interval_secs < MIN_PERSIST_INTERVAL_SECS {
            return Err(format!(
                "persistence.interval_secs must be 0 (save at shutdown only) or at least {MIN_PERSIST_INTERVAL_SECS}"
            ));
        }
        Ok(())
    }
}
