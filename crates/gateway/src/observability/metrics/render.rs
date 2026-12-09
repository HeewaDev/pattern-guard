//! The metrics as Prometheus text.

use std::fmt::Write;
use std::sync::atomic::Ordering::Relaxed;

use super::Metrics;
use crate::hardening::classify::Class;
use crate::observability::inventory::AlertKind;

impl Metrics {
    /// `bola`: (users with owned objects remembered, owned ids learned so far, answers
    /// not read in full for want of room).
    pub fn render_with(&self, intel_entries: usize, bola: (usize, u64, u64)) -> String {
        let mut s = self.render(intel_entries);
        let _ = writeln!(
            s,
            "# HELP pattern_guard_bola_flagged_requests_total Requests that raised a [bola] signal.\n# TYPE pattern_guard_bola_flagged_requests_total counter\npattern_guard_bola_flagged_requests_total {}",
            self.bola_flagged.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_bola_signals_total [bola] signals raised, by signal.\n# TYPE pattern_guard_bola_signals_total counter"
        );
        for (k, v) in self.bola.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let _ = writeln!(s, "pattern_guard_bola_signals_total{{signal=\"{k}\"}} {v}");
        }
        let _ = writeln!(
            s,
            "# HELP pattern_guard_bola_learned_ids_total Object ids learned as owned from users' own responses.\n# TYPE pattern_guard_bola_learned_ids_total counter\npattern_guard_bola_learned_ids_total {}\n\
             # HELP pattern_guard_bola_users Users whose owned objects are remembered.\n# TYPE pattern_guard_bola_users gauge\npattern_guard_bola_users {}\n\
             # HELP pattern_guard_bola_unread_responses_total Answers read for ids only in part or not at all, because all readers together held their memory budget.\n# TYPE pattern_guard_bola_unread_responses_total counter\npattern_guard_bola_unread_responses_total {}",
            bola.1, bola.0, bola.2
        );
        s
    }

    pub fn render(&self, intel_entries: usize) -> String {
        let mut s = String::new();
        let c = |s: &mut String, name: &str, help: &str| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} counter");
        };
        c(
            &mut s,
            "pattern_guard_requests_total",
            "Requests by final action.",
        );
        for (a, v) in [
            ("allow", &self.allow),
            ("warn", &self.warn),
            ("delay", &self.delay),
            ("challenge", &self.challenge),
            ("block", &self.block),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_requests_total{{action=\"{a}\"}} {}",
                v.load(Relaxed)
            );
        }
        for (name, help, v) in [
            (
                "pattern_guard_would_mitigate_total",
                "Detect mode: requests that would have been mitigated.",
                &self.would_mitigate,
            ),
            (
                "pattern_guard_challenges_passed_total",
                "Proof-of-work challenges solved.",
                &self.challenges_passed,
            ),
            (
                "pattern_guard_challenges_failed_total",
                "Invalid challenge solutions.",
                &self.challenges_failed,
            ),
            (
                "pattern_guard_challenges_automation_total",
                "Challenge solutions refused because the browser reported automation (navigator.webdriver; also in challenges_failed).",
                &self.challenges_automation,
            ),
            (
                "pattern_guard_waf_detection_only_total",
                "Requests [waf] detection_paranoia would block that paranoia doesn't (logged, not blocked).",
                &self.waf_detection_only,
            ),
            (
                "pattern_guard_internal_errors_total",
                "Requests whose handling failed inside the gateway (a bug), answered 503.",
                &self.internal_errors,
            ),
            (
                "pattern_guard_upstream_errors_total",
                "Upstream connection errors / timeouts.",
                &self.upstream_errors,
            ),
            (
                "pattern_guard_body_too_large_total",
                "Requests rejected with 413.",
                &self.body_too_large,
            ),
            (
                "pattern_guard_connections_rejected_total",
                "Connections over the per-IP limit.",
                &self.connections_rejected,
            ),
            (
                "pattern_guard_decision_log_dropped_total",
                "Decision-log lines dropped because the writer fell behind (queue full by lines or bytes).",
                &self.decision_log_dropped,
            ),
            (
                "pattern_guard_intel_evicted_total",
                "Reputation entries dropped because their source was at its cap (soonest-expiring first).",
                &*self.intel_evicted,
            ),
        ] {
            c(&mut s, name, help);
            let _ = writeln!(s, "{name} {}", v.load(Relaxed));
        }
        c(
            &mut s,
            "pattern_guard_waf_findings_total",
            "WAF findings at or above log_score, by class.",
        );
        for (k, v) in self.waf.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let _ = writeln!(s, "pattern_guard_waf_findings_total{{class=\"{k}\"}} {v}");
        }
        c(
            &mut s,
            "pattern_guard_blocked_total",
            "Blocked requests by deciding layer.",
        );
        for (k, v) in self
            .blocked_by
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            let _ = writeln!(s, "pattern_guard_blocked_total{{layer=\"{k}\"}} {v}");
        }
        c(
            &mut s,
            "pattern_guard_feed_alerts_total",
            "Suricata/Wazuh alerts turned into blocks.",
        );
        for (k, v) in self.feeds.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let _ = writeln!(s, "pattern_guard_feed_alerts_total{{source=\"{k}\"}} {v}");
        }
        c(
            &mut s,
            "pattern_guard_decoys_injected_total",
            "Responses that got the [deception] decoys, by response.",
        );
        for (r, v) in [
            ("html", &self.decoys_injected_html),
            ("robots_txt", &self.decoys_injected_robots),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_decoys_injected_total{{response=\"{r}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_decoy_touches_total",
            "Requests that touched a [deception] decoy, by decoy and result (banned, or logged: a browser fetching for a page).",
        );
        for ((k, r), v) in (self.decoy_touches.lock())
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            let _ = writeln!(
                s,
                "pattern_guard_decoy_touches_total{{decoy=\"{k}\",result=\"{r}\"}} {v}"
            );
        }
        c(
            &mut s,
            "pattern_guard_block_responses_total",
            "Enforced blocks by how they were answered ([block_response] mode).",
        );
        for (k, v) in (self.block_responses.lock())
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            let _ = writeln!(s, "pattern_guard_block_responses_total{{mode=\"{k}\"}} {v}");
        }
        let _ = writeln!(
            s,
            "# HELP pattern_guard_tarpit_active Tarpitted block answers being dripped right now.\n# TYPE pattern_guard_tarpit_active gauge\npattern_guard_tarpit_active {}",
            self.tarpit_active.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_shadow_active Blocked requests at the shadow sandbox right now.\n# TYPE pattern_guard_shadow_active gauge\npattern_guard_shadow_active {}",
            self.shadow_active.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_requests_rejected_total",
            "Requests refused before inspection, by a connection-level limit or because the HTTP/1.1 parser (bad_request) or the body's framing (bad_body) refused them, and connections closed by a limit (write_timeout, header_timeout), by reason.",
        );
        for (reason, v) in [
            ("body_timeout", &self.rejected_body_timeout),
            ("body_budget", &self.rejected_body_budget),
            ("in_flight_per_ip", &self.rejected_in_flight),
            ("write_timeout", &self.rejected_write_timeout),
            ("header_timeout", &self.rejected_header_timeout),
            ("bad_request", &self.rejected_bad_request),
            ("bad_body", &self.rejected_bad_body),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_requests_rejected_total{{reason=\"{reason}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_unread_responses_total",
            "Answers passed on unread because the answers being read held limits.max_buffered_response_bytes, by reader (inspection: no leak or exploit check of the body; deception: no decoys).",
        );
        for (reader, v) in [
            ("inspection", &self.unread_inspection),
            ("deception", &self.unread_deception),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_unread_responses_total{{reader=\"{reader}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_near_duplicates_total",
            "Near-duplicates of a payload the WAF blocked for the same client, by result (block: suspicious, blocked; count: counted towards a ban; ban: the client reached waf.near_duplicate.ban_after).",
        );
        for (result, v) in [
            ("block", &self.near_duplicate_blocks),
            ("count", &self.near_duplicate_counted),
            ("ban", &self.near_duplicate_bans),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_near_duplicates_total{{result=\"{result}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_exploit_successes_total",
            "Answers that showed an exploit worked ([exploit_detection]), by kind (output: a file or command output to a request that asked for it; records, size, server_error, slow: a probe's answer far from the route's clean ones).",
        );
        for (kind, v) in [
            ("output", &self.exploit_output),
            ("records", &self.exploit_records),
            ("size", &self.exploit_size),
            ("server_error", &self.exploit_server_error),
            ("slow", &self.exploit_slow),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_exploit_successes_total{{kind=\"{kind}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_exploit_answers_replaced_total",
            "Answers [exploit_detection] replaced with an error page (prevent mode, action = \"block\").",
        );
        let _ = writeln!(
            s,
            "pattern_guard_exploit_answers_replaced_total {}",
            self.exploit_blocked.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_websocket_tunnels WebSocket tunnels open ([websocket]).\n# TYPE pattern_guard_websocket_tunnels gauge\npattern_guard_websocket_tunnels {}",
            self.websocket_open.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_websocket_upgrades_total",
            "WebSocket upgrades by result (tunnelled: the upstream switched protocols; refused: max_tunnels were open).",
        );
        for (result, v) in [
            ("tunnelled", &self.websocket_upgrades),
            ("refused", &self.websocket_refused),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_websocket_upgrades_total{{result=\"{result}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_tls_handshake_failures_total",
            "TLS handshakes ([tls]) that failed or did not finish within the header timeout.",
        );
        let _ = writeln!(
            s,
            "pattern_guard_tls_handshake_failures_total {}",
            self.tls_handshake_failures.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_sessions_decided_total",
            "Client or account sessions that went through block_after attack stages in order ([sessions]).",
        );
        let _ = writeln!(
            s,
            "pattern_guard_sessions_decided_total {}",
            self.session_decided.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_session_account_blocks_total",
            "Requests refused because their account was blocked by a [sessions] decision.",
        );
        let _ = writeln!(
            s,
            "pattern_guard_session_account_blocks_total {}",
            self.session_account_blocks.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_config_reloads_total",
            "Config reloads by result (error: refused, the running config was kept).",
        );
        for (result, v) in [("ok", &self.reloads_ok), ("error", &self.reloads_failed)] {
            let _ = writeln!(
                s,
                "pattern_guard_config_reloads_total{{result=\"{result}\"}} {}",
                v.load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_api_alerts_total",
            "API discovery alerts by kind (shadow: served but not in the spec, zombie: in the spec but unused, change: a new parameter).",
        );
        for kind in [AlertKind::Shadow, AlertKind::Zombie, AlertKind::Change] {
            let _ = writeln!(
                s,
                "pattern_guard_api_alerts_total{{kind=\"{}\"}} {}",
                kind.as_str(),
                self.api_alerts[kind as usize].load(Relaxed)
            );
        }
        let _ = writeln!(
            s,
            "# HELP pattern_guard_api_routes Confirmed routes in the API inventory.\n# TYPE pattern_guard_api_routes gauge\npattern_guard_api_routes {}",
            self.api_routes.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_responses_classified_total",
            "Sampled JSON responses classified for sensitive data ([api] classify_one_in).",
        );
        let _ = writeln!(
            s,
            "pattern_guard_responses_classified_total {}",
            self.responses_classified.load(Relaxed)
        );
        c(
            &mut s,
            "pattern_guard_sensitive_responses_total",
            "Classified responses that held sensitive data, by class.",
        );
        for class in Class::ALL {
            let _ = writeln!(
                s,
                "pattern_guard_sensitive_responses_total{{class=\"{}\"}} {}",
                class.as_str(),
                self.sensitive[class as usize].load(Relaxed)
            );
        }
        c(
            &mut s,
            "pattern_guard_state_saves_total",
            "Saves of the learned state to persistence.path, by result.",
        );
        for (result, v) in [
            ("ok", &self.state_saves_ok),
            ("error", &self.state_saves_failed),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_state_saves_total{{result=\"{result}\"}} {}",
                v.load(Relaxed)
            );
        }
        let _ = writeln!(
            s,
            "# HELP pattern_guard_state_save_seconds Duration of the last successful state save.\n# TYPE pattern_guard_state_save_seconds gauge\npattern_guard_state_save_seconds {}\n\
             # HELP pattern_guard_state_save_bytes Size of the state file at the last successful save.\n# TYPE pattern_guard_state_save_bytes gauge\npattern_guard_state_save_bytes {}\n\
             # HELP pattern_guard_state_last_save_timestamp_seconds Unix time of the last successful state save (0 = none yet).\n# TYPE pattern_guard_state_last_save_timestamp_seconds gauge\npattern_guard_state_last_save_timestamp_seconds {}",
            self.state_save_micros.load(Relaxed) as f64 / 1e6,
            self.state_save_bytes.load(Relaxed),
            self.state_saved_at.load(Relaxed),
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_buffered_body_bytes Request-body bytes buffered right now.\n# TYPE pattern_guard_buffered_body_bytes gauge\npattern_guard_buffered_body_bytes {}",
            self.buffered_body_bytes.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_intel_entries Active reputation entries.\n# TYPE pattern_guard_intel_entries gauge\npattern_guard_intel_entries {intel_entries}"
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_crowdsec_up Last CrowdSec poll succeeded.\n# TYPE pattern_guard_crowdsec_up gauge\npattern_guard_crowdsec_up {}",
            self.crowdsec_ok.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_api_violations_total Requests [api] enforce found the spec doesn't allow, by kind.\n# TYPE pattern_guard_api_violations_total counter\npattern_guard_api_violations_total{{kind=\"undocumented\"}} {}\npattern_guard_api_violations_total{{kind=\"undeclared\"}} {}\n# HELP pattern_guard_crawlers_total Requests naming a crawler in [verified_bots], by result.\n# TYPE pattern_guard_crawlers_total counter\npattern_guard_crawlers_total{{result=\"verified\"}} {}\npattern_guard_crawlers_total{{result=\"fake\"}} {}\n# HELP pattern_guard_crawler_lists_total Fetches of crawler range lists, by result.\n# TYPE pattern_guard_crawler_lists_total counter\npattern_guard_crawler_lists_total{{result=\"ok\"}} {}\npattern_guard_crawler_lists_total{{result=\"error\"}} {}",
            self.api_undocumented.load(Relaxed),
            self.api_undeclared.load(Relaxed),
            self.crawlers_verified.load(Relaxed),
            self.crawlers_fake.load(Relaxed),
            self.crawler_lists_ok.load(Relaxed),
            self.crawler_lists_failed.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_crowdsec_bans_pushed_total The gateway's bans pushed to CrowdSec.\n# TYPE pattern_guard_crowdsec_bans_pushed_total counter\npattern_guard_crowdsec_bans_pushed_total {}\n# HELP pattern_guard_crowdsec_push_failures_total Pushes to CrowdSec that failed (retried).\n# TYPE pattern_guard_crowdsec_push_failures_total counter\npattern_guard_crowdsec_push_failures_total {}",
            self.crowdsec_pushed.load(Relaxed),
            self.crowdsec_push_failures.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_decision_seconds Time spent deciding (excl. upstream).\n# TYPE pattern_guard_decision_seconds summary\npattern_guard_decision_seconds_sum {}\npattern_guard_decision_seconds_count {}",
            self.duration_us_sum.load(Relaxed) as f64 / 1e6,
            self.requests.load(Relaxed)
        );
        self.render_identity(&mut s);
        s
    }

    fn render_identity(&self, s: &mut String) {
        let t = &self.identity_tokens;
        let _ = writeln!(
            s,
            "# HELP pattern_guard_jwks_refreshes_total Fetches of [identity] jwks_url, by result.\n# TYPE pattern_guard_jwks_refreshes_total counter\npattern_guard_jwks_refreshes_total{{result=\"ok\"}} {}\npattern_guard_jwks_refreshes_total{{result=\"error\"}} {}\n# HELP pattern_guard_jwks_keys Keys the last jwks_url fetch gave.\n# TYPE pattern_guard_jwks_keys gauge\npattern_guard_jwks_keys {}",
            t.jwks_ok.load(Relaxed),
            t.jwks_failed.load(Relaxed),
            t.jwks_keys.load(Relaxed)
        );
        let _ = writeln!(
            s,
            "# HELP pattern_guard_identity_tokens_total Tokens seen by [identity], by result (invalid: malformed, unknown algorithm or key, bad signature; claims: no exp, wrong iss or aud, no user).\n# TYPE pattern_guard_identity_tokens_total counter"
        );
        for (result, v) in [
            ("verified", &t.verified),
            ("invalid", &t.invalid),
            ("expired", &t.expired),
            ("claims", &t.claims),
        ] {
            let _ = writeln!(
                s,
                "pattern_guard_identity_tokens_total{{result=\"{result}\"}} {}",
                v.load(Relaxed)
            );
        }
    }
}
