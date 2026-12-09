//! `[sessions]`, `[exploit_detection]`, `[challenge]`, `[origin_auth]`, `[deception]` and
//! `[block_response]`.

use crate::config::GatewayConfig;

impl GatewayConfig {
    pub(super) fn validate_sessions(&self) -> Result<(), String> {
        let ss = &self.sessions;
        if !(2..=4).contains(&ss.block_after)
            || ss.window_secs == 0
            || !(1..=10_000_000).contains(&ss.max_sessions)
        {
            return Err(
                "sessions: need block_after 2–4, window_secs ≥ 1, max_sessions 1–10 000 000".into(),
            );
        }
        Ok(())
    }

    pub(super) fn validate_exploit_detection(&self) -> Result<(), String> {
        let x = &self.exploit_detection;
        if x.enabled && !self.response_inspection.enabled {
            return Err("exploit_detection: needs [response_inspection] enabled = true (it reads the answers that buffers; response_inspection.action = \"log\" leaves leaks unblocked)".into());
        }
        if !(0.0..=self.waf.block_score).contains(&x.probe_score)
            || !(1..=1000).contains(&x.min_samples)
            || !(1..=100_000).contains(&x.extra_records)
            || !x.size_factor.is_finite()
            || x.size_factor < 1.5
            || !x.slow_secs.is_finite()
            || x.slow_secs < 0.1
            || !(1..=10_000_000).contains(&x.max_routes)
        {
            return Err("exploit_detection: need 0 ≤ probe_score ≤ waf.block_score, min_samples 1–1000, extra_records 1–100 000, size_factor ≥ 1.5, slow_secs ≥ 0.1, max_routes 1–10 000 000".into());
        }
        Ok(())
    }

    pub(super) fn validate_challenge(&self) -> Result<(), String> {
        if self.challenge.difficulty > 28 {
            return Err(
                "challenge.difficulty above 28 bits would take minutes in a browser".into(),
            );
        }
        if !self.challenge.secret.is_empty() && self.challenge.secret.len() < 32 {
            return Err("challenge.secret must be at least 32 hex characters".into());
        }
        Ok(())
    }

    pub(super) fn validate_origin_auth(&self) -> Result<(), String> {
        let oa = &self.origin_auth;
        if !oa.enabled {
            return Ok(());
        }
        let name = oa.header.to_ascii_lowercase();
        if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(format!(
                "origin_auth.header: {:?} is not a header name",
                oa.header
            ));
        }
        // headers the gateway, hyper, proxies, the upstream or its framework already give
        // a meaning to (and whole families of them, by prefix)
        let reserved = [
            "host",
            "connection",
            "keep-alive",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "expect",
            "authorization",
            "cookie",
            "accept",
            "accept-encoding",
            "accept-language",
            "cache-control",
            "pragma",
            "range",
            "origin",
            "referer",
            "user-agent",
            "via",
            "max-forwards",
            "forwarded",
            "x-real-ip",
            "true-client-ip",
            "x-client-ip",
            "cf-connecting-ip",
            "x-original-url",
            "x-rewrite-url",
            "x-http-method-override",
            "x-requested-with",
        ];
        let reserved_prefixes = [
            "content-",
            "if-",
            "proxy-",
            "sec-",
            "access-control-",
            "x-forwarded-",
            "x-pattern-guard-",
        ];
        if reserved.contains(&name.as_str())
            || reserved_prefixes.iter().any(|p| name.starts_with(p))
            || name.eq_ignore_ascii_case(&self.client_ip.header)
        {
            return Err(format!(
                "origin_auth.header: {name} is reserved; use a header of its own (e.g. x-origin-auth)"
            ));
        }
        match (&oa.secret, &oa.secret_env) {
            (Some(_), Some(_)) => Err("origin_auth: set secret_env or secret, not both".into()),
            (None, None) => Err("origin_auth: set secret_env (or secret)".into()),
            (Some(s), None) => {
                crate::hardening::origin_auth::check_secret(s.trim(), "origin_auth.secret")
            }
            _ => Ok(()),
        }
    }

    pub(super) fn validate_deception(&self) -> Result<(), String> {
        let d = &self.deception;
        // an odd length would not decode, and the decoys would quietly use the challenge key
        if !d.secret.is_empty()
            && (d.secret.len() < 32
                || d.secret.len() % 2 != 0
                || !d.secret.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(
                "deception.secret must be at least 32 hex characters (an even number)".into(),
            );
        }
        if d.max_body_bytes < 1024 {
            return Err("deception.max_body_bytes must be at least 1024".into());
        }
        Ok(())
    }

    pub(super) fn validate_block_response(&self) -> Result<(), String> {
        let b = &self.block_response;
        for l in &b.standard_layers {
            let ok = (crate::proxy::Layer::ALL.iter()).any(|x| {
                x.as_str() == l
                    && !matches!(
                        x,
                        crate::proxy::Layer::DataLeak | crate::proxy::Layer::Exploit
                    )
            });
            if !ok {
                return Err(format!(
                    "block_response.standard_layers: unknown layer {l:?}"
                ));
            }
        }
        let tarpit_ok = b.tarpit_secs > 0.0 && b.tarpit_secs <= 300.0; // NaN is not ok
        if !tarpit_ok {
            return Err("block_response.tarpit_secs must be above 0 and at most 300".into());
        }
        if b.tarpit_max == 0 {
            return Err("block_response.tarpit_max must be at least 1".into());
        }
        if b.shadow_max == 0 {
            return Err("block_response.shadow_max must be at least 1".into());
        }
        let shadow_ok = b.shadow_timeout_secs > 0.0 && b.shadow_timeout_secs <= 60.0; // not NaN
        if !shadow_ok {
            return Err("block_response.shadow_timeout_secs must be above 0 and at most 60".into());
        }
        if let Some(h) = (b.shadow_strip_headers.iter())
            .find(|h| hyper::header::HeaderName::from_bytes(h.as_bytes()).is_err())
        {
            return Err(format!(
                "block_response.shadow_strip_headers: {h:?} is not a header name"
            ));
        }
        if let Some(u) = &b.shadow_upstream {
            let uri = (u
                .starts_with("http://")
                .then(|| u.parse::<hyper::Uri>().ok()))
            .flatten()
            .filter(|u| u.authority().is_some());
            if uri.is_none() {
                return Err(
                    "block_response.shadow_upstream must be an http://host:port URL".into(),
                );
            }
        }
        Ok(())
    }
}
