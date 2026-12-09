//! `[waf]`: the inspector's settings, `[[waf.exclusions]]` and `[waf.near_duplicate]`.

use pattern_guard::waf::InspectLimits;
use serde::Deserialize;

use super::core::d_true;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_block_score")]
    pub block_score: f64,
    #[serde(default = "d_log_score")]
    pub log_score: f64,
    /// Body bytes of parameters inspected (the full body is still forwarded): a form,
    /// JSON or XML body, or a multipart body's fields, part names and file names. 128 KiB,
    /// as ModSecurity's `SecRequestBodyNoFilesLimit` and the 128 KB inspection limit of
    /// Azure Application Gateway's WAF and Cloudflare Enterprise. File content doesn't
    /// count: see `inspect_file_bytes`.
    #[serde(default = "d_inspect_body")]
    pub inspect_body_bytes: usize,
    /// Text file content inspected per request, a budget of its own: a body that is a
    /// file (plain text, CSV, any content that doesn't read as parameters), or a multipart
    /// body's text files together, each as far as a value (64 KiB, or
    /// `inspect_body_bytes` if larger). The rest isn't inspected and isn't flagged; binary
    /// files are searched whole for server code whatever this is.
    #[serde(default = "d_inspect_file")]
    pub inspect_file_bytes: usize,
    /// A body of parameters or a value too long to inspect whole gets an
    /// `inspection_limit` finding (score 7, so blocked in prevent mode at the default
    /// `block_score`; such a block doesn't count towards a ban). Files (binary content,
    /// plain text, CSV) aren't flagged. `false` inspects only the first
    /// `inspect_body_bytes` and lets the rest through unseen.
    #[serde(default = "d_true")]
    pub flag_oversize: bool,
    /// 1 (default) to 4. From 2 the WAF's strict indicators count too: what OWASP CRS
    /// flags at its default level but real users also send (`$a(1)`, `${x}`, bare SQL
    /// function calls, a command line as a whole value, `onabc=`): code pasted into a
    /// text field gets blocked more often. See `Inspector` paranoia.
    #[serde(default = "d_paranoia")]
    pub paranoia: u8,
    /// Also inspect at this higher level, log only: what it would block that `paranoia`
    /// doesn't is noted in the decision log (`waf at paranoia N would block: …`), the
    /// decision unchanged. For trying a level on real traffic before enforcing it; a
    /// second inspection while set.
    #[serde(default)]
    pub detection_paranoia: Option<u8>,
    /// Path prefixes not inspected.
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    /// Parameter / field names whose values are not inspected (e.g. `password`, `html_body`).
    #[serde(default)]
    pub exclude_params: Vec<String>,
    /// Small edits of a payload the WAF blocked, from the same client.
    #[serde(default)]
    pub near_duplicate: NearDuplicateConfig,
    /// Built-in exclusion packages (`wordpress`), applied before `exclusions`.
    #[serde(default)]
    pub exclusion_packages: Vec<String>,
    /// Indicators left out at some locations of some paths (`policy/waf_exclusions.rs`).
    #[serde(default)]
    pub exclusions: Vec<WafExclusionConfig>,
}

/// `[[waf.exclusions]]`: what the WAF leaves out, where.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WafExclusionConfig {
    /// Shown in the decision log when it leaves something out.
    #[serde(default)]
    pub name: String,
    /// Path patterns (`/admin` a prefix, `*/wp-admin/post.php` with `*` the whole path);
    /// empty: every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// HTTP methods; empty: every method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Locations as logged (`body:content`, `json.post.body`, `args:pwd` for query or
    /// body, `*` wildcards); empty: every location.
    #[serde(default)]
    pub locations: Vec<String>,
    /// Indicator names as logged; with `classes` empty, every indicator.
    #[serde(default)]
    pub indicators: Vec<String>,
    /// Attack classes (`xss`, `sql_injection`, …).
    #[serde(default)]
    pub classes: Vec<String>,
}

impl Default for WafConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

impl WafConfig {
    /// The inspector's caps for one request. A body inspected up to `inspect_body_bytes`
    /// may be one value of that size, so values may be as long (64 KiB at least).
    pub fn inspect_limits(&self) -> InspectLimits {
        let default = InspectLimits::default();
        default
            .with_max_value_len(default.max_value_len.max(self.inspect_body_bytes))
            .with_max_body_len(self.inspect_body_bytes)
            .with_max_file_len(self.inspect_file_bytes)
            .with_flag_oversize(self.flag_oversize)
            .with_paranoia(self.paranoia)
    }
}

fn d_paranoia() -> u8 {
    1
}

/// `[waf.near_duplicate]`: the retry loop of an attacker who edits a blocked payload
/// until it gets through (see `policy/near_duplicate.rs`). It only acts on clients that
/// had a WAF block within `window_secs`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NearDuplicateConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Jaccard similarity (0–1] of two values' character 3-grams from which one is a
    /// near-duplicate of the other.
    #[serde(default = "d_nd_similarity")]
    pub similarity: f64,
    /// A near-duplicate of a blocked payload that the WAF scores at least this (below
    /// `block_score`), in the same attack class, is blocked.
    #[serde(default = "d_log_score")]
    pub min_score: f64,
    /// Distinct near-duplicates below that, within `window_secs`, that ban the client
    /// through `[bans]` (0: never).
    #[serde(default = "d_nd_ban_after")]
    pub ban_after: u32,
    /// How long a blocked payload is remembered, and the window of `ban_after`.
    #[serde(default = "d_nd_window")]
    pub window_secs: u64,
    /// Blocked payloads remembered per client (newest kept).
    #[serde(default = "d_nd_remember")]
    pub remember: usize,
    /// Clients remembered (least recently used evicted).
    #[serde(default = "d_nd_max_clients")]
    pub max_clients: usize,
}

impl Default for NearDuplicateConfig {
    fn default() -> Self {
        toml::from_str("").unwrap()
    }
}

fn d_nd_similarity() -> f64 {
    0.5
}
fn d_nd_ban_after() -> u32 {
    5
}
fn d_nd_window() -> u64 {
    600
}
fn d_nd_remember() -> usize {
    8
}
fn d_nd_max_clients() -> usize {
    10_000
}

fn d_block_score() -> f64 {
    7.0
}
pub(super) fn d_log_score() -> f64 {
    4.0
}
fn d_inspect_body() -> usize {
    128 * 1024
}
fn d_inspect_file() -> usize {
    64 * 1024
}
