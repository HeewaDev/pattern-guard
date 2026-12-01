//! Prometheus text metrics.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use crate::hardening::classify::Class;
use crate::observability::inventory::AlertKind;

#[derive(Default)]
pub struct Metrics {
    pub allow: AtomicU64,
    pub warn: AtomicU64,
    pub delay: AtomicU64,
    pub challenge: AtomicU64,
    pub block: AtomicU64,
    /// Detect mode: requests that would have been delayed/challenged/blocked.
    pub would_mitigate: AtomicU64,
    pub challenges_passed: AtomicU64,
    pub challenges_failed: AtomicU64,
    /// Requests whose handling failed inside the gateway (a bug): answered 503.
    pub internal_errors: AtomicU64,
    /// Requests `[waf] detection_paranoia` would block that `paranoia` doesn't.
    pub waf_detection_only: AtomicU64,
    /// Solutions refused because the browser reported automation (`navigator.webdriver`).
    pub challenges_automation: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub body_too_large: AtomicU64,
    pub connections_rejected: AtomicU64,
    /// Decision-log lines dropped because the writer was too far behind.
    pub decision_log_dropped: AtomicU64,
    /// Reputation entries evicted because their source was at its cap (shared with
    /// the `IntelStore`).
    pub intel_evicted: Arc<AtomicU64>,
    /// Request-body bytes buffered right now. This is also the counter the
    /// `limits.max_buffered_body_bytes` budget is enforced on (`server::read_body`).
    pub buffered_body_bytes: AtomicU64,
    /// Requests refused with 408: the body arrived too slowly or stalled.
    pub rejected_body_timeout: AtomicU64,
    /// Requests refused with 503: buffering the body would exceed the budget.
    pub rejected_body_budget: AtomicU64,
    /// Answer bytes read ahead right now, before they are passed on (`[response_inspection]`,
    /// `[exploit_detection]`, `[deception]`): the counter `limits.max_buffered_response_bytes`
    /// is enforced on (`server::BodyReservation`). Not exported.
    pub buffered_response_bytes: AtomicU64,
    /// Answers passed on unread because reading them would have taken the answers being
    /// read over `limits.max_buffered_response_bytes`: not inspected (leaks, exploits), or
    /// not given the decoys.
    pub unread_inspection: AtomicU64,
    pub unread_deception: AtomicU64,
    /// Requests refused with 429: the client already had `limits.max_requests_in_flight_per_ip`
    /// requests in progress.
    pub rejected_in_flight: AtomicU64,
    /// Connections closed because the client took none of the bytes waiting for it for
    /// `limits.write_timeout_secs` (slow read; `server::ClientStream`).
    pub rejected_write_timeout: AtomicU64,
    /// Connections closed by `limits.header_read_timeout_secs` with part of a request
    /// head (slowloris); idle keep-alive connections closed by it are not counted.
    pub rejected_header_timeout: AtomicU64,
    /// Requests the HTTP/1.1 parser refused (400; 414 for a URI too long, 431 for a head
    /// too large): a raw `<` or `>` in the target, a broken header line. Answered by
    /// hyper before the gateway sees a request, so never in the decision log.
    pub rejected_bad_request: AtomicU64,
    /// Requests refused with 400 because the client broke the body's HTTP/1.1 framing (a
    /// chunk size that isn't hex). A client gone mid-body is not counted.
    pub rejected_bad_body: AtomicU64,
    /// Saves of the learned state (`[persistence]`) that succeeded / failed.
    pub state_saves_ok: AtomicU64,
    pub state_saves_failed: AtomicU64,
    /// The last successful save: its duration (µs), file size and Unix time.
    pub state_save_micros: AtomicU64,
    pub state_save_bytes: AtomicU64,
    pub state_saved_at: AtomicU64,
    pub crowdsec_ok: AtomicU64,
    /// `[crowdsec] push`: bans pushed, and pushes that failed (their bans are retried).
    pub crowdsec_pushed: AtomicU64,
    /// `[verified_bots]`: range lists fetched / failed; requests from verified and fake crawlers.
    pub crawler_lists_ok: AtomicU64,
    pub crawler_lists_failed: AtomicU64,
    pub crawlers_verified: AtomicU64,
    pub crawlers_fake: AtomicU64,
    /// `[api] enforce`: requests the spec doesn't allow, by kind.
    pub api_undocumented: AtomicU64,
    pub api_undeclared: AtomicU64,
    pub crowdsec_push_failures: AtomicU64,
    /// Config reloads that were applied.
    pub reloads_ok: AtomicU64,
    /// Config reloads that were refused (the running config was kept).
    pub reloads_failed: AtomicU64,
    /// `[waf.near_duplicate]`: near-duplicates of a blocked payload that were blocked,
    /// counted towards a ban, and the bans (or would-be bans in detect mode).
    pub near_duplicate_blocks: AtomicU64,
    pub near_duplicate_counted: AtomicU64,
    pub near_duplicate_bans: AtomicU64,
    /// `[exploit_detection]`: answers that showed an exploit worked, by kind, and the ones
    /// replaced (prevent mode, `action = "block"`).
    pub exploit_output: AtomicU64,
    pub exploit_records: AtomicU64,
    pub exploit_size: AtomicU64,
    pub exploit_server_error: AtomicU64,
    pub exploit_slow: AtomicU64,
    pub exploit_blocked: AtomicU64,
    /// `[sessions]`: sessions decided (logged or blocked), and requests refused because
    /// their account was blocked by a decision.
    pub session_decided: AtomicU64,
    pub session_account_blocks: AtomicU64,
    /// `[websocket]`: tunnels open now, upgrades passed through, upgrades refused at
    /// `max_tunnels`.
    pub websocket_open: AtomicU64,
    pub websocket_upgrades: AtomicU64,
    pub websocket_refused: AtomicU64,
    /// `[tls]`: handshakes that failed or timed out.
    pub tls_handshake_failures: AtomicU64,
    pub duration_us_sum: AtomicU64,
    pub requests: AtomicU64,
    /// HTML pages and robots.txt files that got the `[deception]` decoys.
    pub decoys_injected_html: AtomicU64,
    pub decoys_injected_robots: AtomicU64,
    /// By (decoy, result).
    decoy_touches: Mutex<HashMap<(&'static str, &'static str), u64>>,
    /// Tarpitted block answers being dripped right now (`[block_response]`); also what
    /// `tarpit_max` is enforced on.
    pub tarpit_active: AtomicU64,
    /// Blocked requests at the `[block_response]` shadow sandbox right now (`shadow_max`
    /// is enforced on it).
    pub shadow_active: AtomicU64,
    block_responses: Mutex<HashMap<&'static str, u64>>,
    /// Confirmed routes in the API inventory.
    pub api_routes: AtomicU64,
    /// API discovery alerts by kind (shadow, zombie, change).
    api_alerts: [AtomicU64; 3],
    /// Responses classified, and those holding each class of sensitive data.
    responses_classified: AtomicU64,
    sensitive: [AtomicU64; 6],
    /// `[identity]`: tokens by result.
    pub identity_tokens: crate::identity::TokenCounts,
    /// `[bola]`: requests that raised at least one signal.
    pub bola_flagged: AtomicU64,
    bola: Mutex<HashMap<&'static str, u64>>,
    waf: Mutex<HashMap<&'static str, u64>>,
    blocked_by: Mutex<HashMap<String, u64>>,
    feeds: Mutex<HashMap<&'static str, u64>>,
}

impl Metrics {
    /// One `[exploit_detection]` detection (`Detection::metric_kind`).
    pub fn inc_exploit(&self, kind: &str) {
        let c = match kind {
            "records" => &self.exploit_records,
            "size" => &self.exploit_size,
            "server_error" => &self.exploit_server_error,
            "slow" => &self.exploit_slow,
            _ => &self.exploit_output,
        };
        c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn inc_waf(&self, class: &'static str) {
        *self
            .waf
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(class)
            .or_default() += 1;
    }

    pub fn inc_blocked_by(&self, layer: &str) {
        *self
            .blocked_by
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(layer.to_string())
            .or_default() += 1;
    }

    /// A request touched a `[deception]` decoy (`link`, `endpoint`, `robots`, `key`,
    /// `field`); `result`: `banned` (a trap hit), or `logged` (a browser fetching for a
    /// page, which bans nothing).
    pub fn inc_decoy_touch(&self, decoy: &'static str, result: &'static str) {
        *self
            .decoy_touches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry((decoy, result))
            .or_default() += 1;
    }

    /// An enforced block was answered in this `[block_response]` mode.
    pub fn inc_block_response(&self, mode: &'static str) {
        *self
            .block_responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(mode)
            .or_default() += 1;
    }

    pub fn inc_api_alert(&self, kind: AlertKind) {
        self.api_alerts[kind as usize].fetch_add(1, Relaxed);
    }

    /// One classified response holding the classes in `bits`.
    pub fn inc_classified(&self, bits: u8) {
        self.responses_classified.fetch_add(1, Relaxed);
        for c in Class::in_bits(bits) {
            self.sensitive[c as usize].fetch_add(1, Relaxed);
        }
    }

    pub fn inc_bola(&self, signal: &'static str) {
        *self
            .bola
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(signal)
            .or_default() += 1;
    }

    pub fn inc_feed(&self, source: &'static str) {
        *self
            .feeds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(source)
            .or_default() += 1;
    }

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
