# Extending Pattern-Guard: recipes

Each recipe lists every place a change touches, in order. Following them keeps the
public contracts (log fields, layer names, metric names, config keys) stable and keeps
detection measured. General rules for every change:

- One commit per feature, `area: summary`, with a `Tested:` paragraph. Every commit builds and passes CI.
- In the same commit: the `docs/FEATURES.md` row, `CHANGELOG.md` `[Unreleased]`, the relevant
  `docs/*.md`, and `config/*.example` for new keys.
- Detection changes report before and after numbers (`waf_eval`, `crs_eval`, `realworld_eval`;
  `quiet_api_eval` for behavioural changes).

---

## 1. Add a WAF indicator (a regex)

1. **`crates/waf/src/indicators/`**, in its family's file (`sql.rs`, `xss.rs`, …; `mod.rs` joins the families in order):
   `i(AttackClass::X, "unique_name", weight, r"pattern")`.
   - The pattern sees **decoded, lower-cased, whitespace-collapsed** values (and the other
     variants), so write it in lower case and don't decode in the regex. `(?s)` is added for you.
   - **Names must be unique across all indicators.** Scoring de-duplicates by name within a
     class, so a clash silently drops weight (commit `56a426e` fixed one).
   - Weight: **≥ 7** blocks alone, so use it only for patterns that never appear in
     benign text. **4–6** is strong but needs one more signal. **2–3** is context.
2. If the indicator must not fire in the URL path (JS names in page slugs), add its name to
   `PATH_EXEMPT` in `inspect/score/context.rs`. If it is safe in arbitrary headers, its class must be
   JNDI or Java (`jndi_only`).
3. Tests: an attack that now scores ≥ 7 **and** a benign look-alike that stays below 7, in the
   module's tests or in `tests/corpus.rs`.
4. `cargo bench -p pattern-guard-waf --bench inspect_bench`. A new alternation can add many DFA states.
5. Measure with `waf_eval` and `crs_eval`, and paste the numbers into the commit message.

## 2. Add an attack class

1. Add a variant to `AttackClass` and its name to `as_str()` (`indicators/mod.rs`). **The name is a public
   contract**: it appears in the decision log and as a metric label. Choose it once.
2. Indicators for it (recipe 1), or an analyser (recipe 3).
3. Is the class safe to inspect in every header (like JNDI)? Then extend the `jndi_only`
   mapping in `Inspector::new`.
4. Docs: the class list in `README.md`, `docs/gateway/README.md` and `docs/FEATURES.md`. CHANGELOG "Added".

## 3. Add a WAF analyser (structural detection)

Follow the shape of `sql/`, `shell/` and `ssrf/`:

```rust
pub(crate) struct Xyz { /* compiled tables, built once */ }
impl Xyz {
    pub(crate) fn new() -> Self { … }
    /// Indicator names and weights hit by `value` (already decoded).
    pub(crate) fn scan(&self, value: &str) -> Vec<(&'static str, f64)> { … }
}
```

1. New module in `crates/waf/src/`, `mod xyz;` in `lib.rs`.
2. A field on `Inspector`, built in `Inspector::new()`.
3. Call it in `Inspector::analyse` (`inspect/score/analysers.rs`), which `score_window` runs
   for every window of a value unless the value is in a header limited to JNDI (`jndi_only`).
   Choose the input (`decoded`, `kept_case` when case or newlines matter, or the base64
   decodings `variants[n_plain..]`) and the locations where it applies (see how SSRF skips
   the locations in `NO_URL_ANALYSIS`, `inspect/score/context.rs`). Feed the results to
   `add(class, name, weight)`. Path syntax is read in `found.path_readings` (the IIS 4/5
   reading among them), for the traversal indicators only.
4. Tests in the module: `*_score_high` and `*_stay_low` pairs. Run the benchmark and the evaluations.

## 4. Add a gateway policy layer

Take `policy/rate_limit.rs` or `policy/protocol.rs` as the template.

1. **Config** (`config/`): `XyzConfig` with `#[serde(deny_unknown_fields)]` and defaults
   (`fn d_*()`), plus a field in `GatewayConfig` with `#[serde(default)]`.
2. **Module** (`policy/xyz.rs`, `pub mod xyz;` in `policy/mod.rs`):
   - `compile(&cfg) -> Result<Self, String>` validates everything (regexes, CIDRs, ranges) at
     startup, with messages that name the section.
   - `check(...) -> Option<XyzHit>` plus `check_at(..., now)` for tests.
   - All state is bounded: `Mutex<LruCache<…>>` with a `MAX_*` constant.
3. **State** (`state.rs`): the definitions are a field of `Compiled`, built in
   **`Compiled::compile`** with `Xyz::compile(&cfg.xyz)?`. State the layer learns from traffic
   (buckets, counters) is a separate type in `Learned`, keyed by the definition's name
   (`policy::definition_ids`), so it survives a reload.
4. **Pipeline** (`proxy/pipeline/`, `decide`):
   - Compute the hit with the other gatekeeper checks in `decide`'s evidence part (after the allow list and rules), in the file of its group (`gatekeeper.rs` for most).
   - Add a `Layer::Xyz` variant in `proxy/verdict/` (and to `Layer::ALL` and `as_str`;
     the contract test lists every name).
   - A `raise_xyz` in that file doing `verdict.raise(Signal::new(action, Layer::Xyz, format!("xyz:{name}")))`,
     called from `decide`'s list of raises. **Its position in that list is the tie-break order** (see [gateway.md](gateway.md#fusion)). Put it where
     its attribution should win against equally severe layers.
   - If an enforced Block needs a status other than the 403 block page, attach it to the signal:
     `.respond(Respond::TooManyRequests { retry_after })` or `.respond(Respond::Status { status, reason })`.
   - If the layer needs the upstream's answer (like `[[operations]]`), return a ticket and
     settle it in `proxy/settle.rs` next to `tickets.op.complete(status)`.
5. **The new layer name `xyz` is a public value.** It shows up in `pattern_guard.layer`,
   `blocked_by{layer}` and the console. Document it in `docs/gateway/decisions.md` (decisions) and
   `docs/OPERATIONS.md` (log queries).
6. Tests: unit tests in the module and one end-to-end test in the feature's file under `tests/e2e/` (block, the status
   code, and detect mode). Add the example config.

This is the shape of [target.md](target.md)'s "pipeline as data" (its steps 4 and 5, both
done): a layer is a function and a `Layer` variant, and its status travels in its `Signal`.

## 5. Add a config key

| | Gateway (`crates/gateway/src/config/`, the section group's file) | Engine (`crates/engine/src/config/`) |
|---|---|---|
| Field | `#[serde(default = "d_name")]` on the section struct | `#[serde(default = "default_name")]` on `GuardConfig` / `AdaptiveConfig` |
| Per actor? | — | also add it to `ActorOverride` and `EffectiveConfig` / `for_actor` |
| Validate | `GatewayConfig::validate` (`config/validate/`, the group's file), or the module's `compile` | `EffectiveConfig::validate` / `Config::validate` |
| Reload | a key that can't change while running goes in `RESTART_ONLY` (`reload/mod.rs`) | a key that shapes learned state is kept at its running value in `Guard::reload` (`guard/mod.rs`) |
| Document | `docs/gateway/`, `config/gateway.toml.example` | `docs/CONFIG.md`, `config/guard.toml.example` |

Gateway sections use `deny_unknown_fields`. Older binaries therefore reject configs that use a new
key, so mention the minimum version in the CHANGELOG. A rename is a breaking change.

## 6. Add a behavioural feature

1. **`ml/features/`**: compute it in `observe_request` (or update it in
   `observe_response`) from bounded state. Use `Decay`, `TopCounts` with a cap, or `RecentIds`, never
   an unbounded collection.
2. **Append** its name to `FEATURE_NAMES` and raise `N_FEATURES`. Never reorder: the order
   is the vector layout.
3. Can an attacker fake it cheaply (user agent, network, timing)? Then add it to
   `MIMICABLE_FEATURES` in `ml/model.rs`.
4. It must not depend on the model's own decisions (training and serving parity).
5. Retrain the built-in model the way it was made, then replace
   `ml/default_model.toml`:
   ```bash
   cargo run --release -p pattern-guard-eval --bin gen_traffic -- --seed 101 --hours 3 > train.jsonl
   cargo run --release -p pattern-guard-cli -- train -o crates/engine/src/ml/default_model.toml train.jsonl
   ```
6. `realworld_eval` before and after, including the `[unseen]` rows, and `quiet_api_eval`.
   Update `docs/ML.md` (the features table and the results).

## 7. Add a threat-intelligence feed

1. Add a `FeedKind` variant (`config/`) and a branch in `intel/feeds.rs::parse_alert` that
   returns `(attacker IP, reason)`. Decide which field holds the attacker (see Suricata's
   `to_client` handling).
2. Pick the source name: it prefixes entries in `IntelStore` and appears in reasons and metrics
   (`inc_feed`).
3. Tests with real sample lines (positive, filtered by severity, malformed). Document it in
   `docs/gateway/api-and-intel.md#threat-intelligence`.

Pull-based sources (like CrowdSec) get their own module and task in `start_background`.

## 8. Add a metric

1. An `AtomicU64` field (or a small labelled `Mutex<HashMap>`) on `Metrics`.
2. A `# HELP` / `# TYPE` block and the value in `Metrics::render`. Names start with
   `pattern_guard_` and counters end in `_total`.
3. Metric names are a public contract (alert rules and dashboards). Add an alert example to
   `docs/OPERATIONS.md` if it matters during an incident.

## 9. Add an admin endpoint

Add a match arm in `admin/mod.rs::serve_admin`. Every route but `/healthz` passes
`admin::auth` first (the browser checks, and the `[admin]` token unless the route is in the
`open` list: add a route there only if it holds no data). The token is optional, so write
endpoints as if the port had **no authentication**:
- read-only endpoints only, unless state changes need `POST` (like `/bans/unban`; the
  browser checks keep other sites from posting through an operator's browser);
- never return secrets (challenge key, CrowdSec key) or raw identifiers;
- bound the size of what you return (the inventory stops at 10 000 routes).

Document it in `docs/gateway/lifecycle.md#admin-endpoints-admin_listen-keep-private`.
