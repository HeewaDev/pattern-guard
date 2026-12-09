//! Prometheus text metrics.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use crate::hardening::classify::Class;
use crate::observability::inventory::AlertKind;

mod render;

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
}
