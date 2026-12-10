# Structure: map, problems, target, migration

**Proposed 2026-12-10, waiting for the owner's review** (step 2.5 of
[standards.md](standards.md)); nothing on this page has been done yet. It is steps 2.1 to 2.4
of that plan. Numbers and line anchors are for `8fe8e26`. In the WAF crate, later commits
moved `sql/noise.rs` to `noise.rs` and `lexicon.rs` to `lexicon/mod.rs`; the gateway and the
engine are unchanged since. Nothing was built or benchmarked for it.

## 1. The current map

### 1.1 Top level

| Entry | What it is for |
|---|---|
| `crates/waf` | The WAF: synchronous, does no I/O, embeddable. 153 .rs files, 24 835 lines (src 16 700, tests 7 557, benches 578) |
| `crates/engine` (`pattern-guard`) | Behavioural ML, synchronous. 41 files, 6 424 lines (src 5 594) |
| `crates/gateway` | Reverse proxy and every layer. 301 files, 53 619 lines (src 44 109, of which 10 571 are in test files; tests/ 9 394) |
| `crates/cli` | `pattern-guard` CLI (train, replay, wrap). 6 files, 1 302 lines |
| `tools/eval` | Evaluation binaries (waf_eval, crs_eval, realworld_eval, quiet_api_eval, gen_traffic, check_gates), the traffic simulator, `gates.toml`; Python drivers and results for GoTestWAF, go-ftw, open-appsec and slow HTTP. 21 .rs files, 3 188 lines |
| `tools/redteam` | Adaptive attacker, a demo shop, the harness; also the `oa_replay` and `discovery` binaries. 60 files, 10 531 lines (`oa_replay` 10 files, 1 843) |
| `fuzz/` | cargo-fuzz, outside the workspace: 7 targets, 324 lines |
| `scripts/` | 8 files, 910 lines. Eval (`eval_gates.sh`, `eval_waf.sh`, `fetch_eval_data.sh`, `extract_crs_tests.py`), bench (`bench_openappsec.sh`, `bench_goftw.sh`), repo (`check_file_lines.sh` + an empty allowlist, `build_docs.sh`) |
| `config/` | `gateway.toml.example`, `guard.toml.example`, `demo/` |
| `deploy/` | docker compose, Helm chart, Grafana dashboard, Prometheus rules, systemd unit |
| `docs/` | mdBook source: 14 pages, `architecture/` (9 pages), `gateway/` (13 pages) |
| `ui/` | React console source; its build is committed in `crates/gateway/src/admin/ui/dist/` |
| `.github/workflows` | rust (line check, fmt, clippy, test on MSRV 1.85, bench build, stable test and doc, fuzz check, cargo-deny), eval (35 gates), fuzz (nightly) and fuzz-long, redteam (not gating), ui, deploy, docs |
| Root files | `Cargo.toml` (workspace 0.3.0, MSRV 1.85, edition 2024), `Dockerfile` (two stages, `--locked`, non-root), `book.toml` (mdBook, `src = "docs"`), `deny.toml` (licences, advisories, sources), `SECURITY.md`, `CHANGELOG.md` (1 580 lines, outside the 500-line rule), two licences |

### 1.2 Crate graph (`cargo tree --workspace --depth 1 -e normal`)

```
pattern-guard-waf  ◄── pattern-guard (engine; uses none of it, only re-exports it: lib.rs:41)
                         ▲    ▲     ▲            ▲
                   gateway   cli   tools/eval    │
                      ▲                 ▲        │
                      └── tools/redteam ┘────────┘
```

No cycles. No crate defines a cargo feature (no `[features]` table, no `cfg(feature`). The engine's only
link to the WAF is `pub use pattern_guard_waf as waf` (`crates/engine/src/lib.rs:41`). There are 26 import
sites of `pattern_guard::waf`: in the gateway, the cli (`replay.rs:17`), tools/eval and oa_replay.

### 1.3 Gateway modules: production lines (lines in test files)

| Module | Prod | Tests | Contents |
|---|---|---|---|
| `policy/` | 9 515 | 3 985 | 17 submodules: bola 2 829 (+2 205), deception 1 141, fields 816, near_duplicate 562, operations 529, sessions 331, rate_limit 395, verified_bots 390, bans 369, browser 347, rules 342, logins 288, clients 250, path 246, waf_exclusions 212, protocol 182, api_schema 127 |
| `observability/` | 5 609 | 1 534 | inventory 1 910, discovery 1 516, apispec 1 245 (together **4 671 of API discovery**), metrics 700, analytics 603, jsonwalk 444, template 440, eventlog 222, recent 51 |
| `proxy/` | 4 713 | 705 | pipeline/ 978, verdict/ 1 058, forward/, blocking/, decision_log, payload, enforce, settle, authz, tunnel |
| `hardening/` | 3 239 | 1 397 | classify/ 2 160 (sensitive-data classes), decoys/ 1 326 (deception injection), exploit/ 617, origin_auth, leaks, headers |
| `config/` | 2 695 | 571 | one file per section group, plus `validate/` |
| `intel/`, `identity/`, `server/`, `persistence/`, `tls/`, `admin/`, `challenge/`, `reload/` | 1 527, 1 373, 970, 858, 474, 561, 390, 301 | | |
| Root files | state 370, lib 254, shutdown 178, geo 164, fetch 119, ipnet 102, util 69, main 57 | | |

WAF (`src`, prod / tests): inspect 2 587 / 1 653, shell 1 640, indicators 1 316, sql 1 256, java_serial 956,
decode 813, multipart 580, ssrf 460, markup 451, plus eight single files. Engine: ml 1 294, guard 741 / 762, util
497, rules 436, logs 410, config 406.

### 1.4 Module graph inside the gateway (`crate::X` paths in non-test code)

Heaviest edges (count of `crate::X` path occurrences): proxy→policy 26, proxy→state 23, proxy→config 18, policy→config 27, state→policy 17,
proxy→hardening 15, policy→util 13, hardening→observability 10, proxy→observability 9. **Cycles** (both
directions present; `state` and `server↔proxy` are the expected hub and glue cycles and are left out):

| Cycle | Evidence |
|---|---|
| config ↔ proxy | `config/mod.rs:304-309` and `validate/core.rs:30` use `proxy::Layer` |
| config ↔ policy, identity, observability, hardening | validation reads feature constants: `validate/api.rs:38,54,79,86`, `validate/hardening.rs:118` |
| hardening ↔ observability | `classify/looks.rs:9`, `mask.rs:13-14`, `labels.rs:13-14` use `template`, `jsonwalk`, `discovery::is_email`; `metrics/mod.rs:7`, `inventory/labels.rs:4`, `discovery/document.rs:6` use `classify::Class` |
| hardening ↔ policy | `decoys/{response,html,robots}.rs` use `policy::deception`; `exploit/mod.rs:45` uses `policy::path`; `bola/check.rs:14` and `endpoint.rs:9` use `classify::Class` |
| policy ↔ proxy | `bola/ticket.rs:12`, `bola/learn/tee.rs:15` (`proxy::Body`); `near_duplicate/mod.rs:49` (`Verdict`, `Signal`, `Layer`) |
| policy ↔ identity | `identity/mod.rs:63,71,291` call `policy::hash`; `bola/{check,ticket,learn}` use `identity::{User, Claim}` |
| (one way, misplaced) | `persistence/save.rs:9`, `restore.rs:10` and `policy/deception/{mod,decoys}.rs` take `hex`/`unhex` from `challenge` |

Inside `policy/` the 17 submodules share only `path` (used by 7 siblings), `fields` (bola, deception, logins,
operations), `definition_ids`/`forget`/`removed_ids` (`policy/mod.rs:42-89`) and `hash`. Apart from that they
are independent of each other.

## 2. Problems, ranked by what they cost a maintainer

**P1. One feature is spread across many top-level modules, because code is filed by technical layer rather than by product area.**
- BOLA: 37 non-test source files name it, 25 of them outside `policy/bola/`, in 9 modules (admin, config,
  hardening, identity, observability, persistence, policy, proxy, state). Also 13 test files and 25 docs/config/UI files.
- Deception: 42 source files, 33 outside its two folders (`policy/deception/` holds the decoys and touches,
  `hardening/decoys/` injects them), in 10 modules. Its config lives in `config/hardening.rs`.
- Verified bots: 16 source files, 15 outside `policy/verified_bots.rs` (state ×2 fields, lib, fetch,
  pipeline/intel + behaviour, verdict/layer, config ×3, metrics ×2, admin).
- The documented recipe for a new layer (`docs/architecture/extending.md:66-100`) touches about 14 files:
  config section + `GatewayConfig` + validate, module + `policy/mod.rs`, `state.rs` (Compiled, Learned),
  `pipeline/<group>.rs` + `decide`, `verdict/layer.rs` in 3 places (variant, `ALL` :31, `as_str` :51), `settle.rs`,
  `metrics/mod.rs` + `render.rs`, docs.

**P2. `policy/` is a namespace, not a boundary.** It holds 9 515 production lines across 17 siblings that
share only the four helpers above. "Policy" covers access rules (rules, rate limits, protocol, bans), bots
(verified bots, clients, browser), accounts (operations, logins), API security (bola, api_schema),
deception, sessions and the WAF's glue (waf_exclusions, near_duplicate). A reader can't tell from the tree
where a product area starts or ends.

**P3. `observability/` is mostly API security.** 4 671 of its 5 609 production lines are API discovery,
inventory and the OpenAPI reader. They are used by `policy/api_schema.rs:9-10`, `state.rs`, `persistence/` and
`hardening/classify/`. Real observability (metrics, eventlog, recent, analytics) is 1 576 lines.
`template.rs` and `jsonwalk.rs` (884) are text and JSON utilities that `hardening/classify` also uses: that is
the hardening↔observability cycle.

**P4. Hub structs know every feature.** `Compiled` has 30 fields (`state.rs:96`), `Learned` 11 (`:231`),
`Runtime` 15 (`:277`), `GatewayConfig` 45 (`config/mod.rs:65`), `Metrics` 67 (`observability/metrics/mod.rs:13`),
and `Ruling` 22 (`proxy/pipeline/mod.rs:48`). Feature-specific arguments leak into shared signatures:
`Metrics::render_with(&self, intel_entries, bola: (usize, u64, u64))` (`metrics/render.rs:13`). A sixth field
is not the cost; the cost is that every feature edits the same six files, so parallel work conflicts there.

**P5. WAF special cases are grown in one loop.** At `8fe8e26`, `inspect/score/matches.rs:78-163` is a chain
of 11 `if name == "<indicator>" && <condition> { continue }` clearances (internal_url in a CSP report, shell_chain
in a table row, js_uri_call, dangerous_tag in an SVG, html_breakout, mongo_where in GraphQL, punctuation-only
SQL in random text, java_serialized_object, …). There are 7 more in `score/analysers.rs:36,72,77,99,104,126-131,140-144,178`.
Round 1 (`af677a5..b95fe9b`: 17 files, +1 100/−56) added `inspect/reports.rs`, `sql/noise.rs`, a
`scan.csp_report` flag (`scan.rs:86`) and two more branches. The helpers are scattered: `inspect/inert/`
(5 files), `reports.rs`, `session.rs`, `lexicon.rs`, and `noise.rs` (moved to the crate root by `82e431e`,
because shell, PHP and Perl now use it too: standing rule B working as intended). Each new false-positive fix lengthens
the loop that every indicator match passes through.

**P6. Findings' locations are strings that other code parses** (target.md step 6, still open). `Finding::location: String`
(`waf/src/inspect/mod.rs:49`) and `ValueView::location: &str` (:60). Parsing happens in:
- the gateway: `proxy/mod.rs:51` `param_name`, `payload.rs:49`, `near_duplicate/matcher.rs:50-54`
  (`starts_with("cookie")`), `exploit/mod.rs:112` (`ends_with("-name") || ends_with("-key")`);
- the WAF itself: `crlf.rs:202-204,277`, `score/analysers.rs:77,99,104,140-144`, `matches.rs:78,84,116,161`,
  `lexicon.rs:146`, `scan.rs:86`, `score/context.rs:12-18`.

A misspelled prefix compiles. Exclusions (`exclusion.rs:17`, `locations: Vec<String>`) also match strings.

**P7. Evaluation tooling lives in three places.**
- `oa_replay` (an evaluation tool) sits in `tools/redteam` (`src/bin/oa_replay/`), but its default config is
  `tools/eval/openappsec/gateway.toml` (`main.rs:110`).
- It reaches into gateway internals: `pattern_guard_gateway::proxy::payload` and `state::Compiled`. That keeps
  `proxy::payload` public for one tool.
- Eval scripts sit in `scripts/` and their drivers in `tools/eval/*/`.

**P8. Duplicated code.**
- Test harnesses: `start_upstream`/`start_gateway` written 3 times in the gateway (`tests/e2e/harness.rs:22,103`,
  `tests/limits/harness.rs:22,55`, `tests/identity.rs:23,70`) and twice in redteam (`harness/gateway.rs:22`,
  `bin/discovery/servers.rs:63`).
- Hex digits: `util.rs:45`, `policy/path.rs:163`.
- Two JSON walkers over response bodies: `observability/jsonwalk.rs:44` (bounded, tolerates truncation) and
  `policy/bola/learn/walk.rs` (a serde visitor). They have different contracts; merge only if a measurement shows the same results.
- Eight shipped gateway configs (`config/gateway.toml.example`, `deploy/docker/gateway.toml`, 5 under
  `tools/eval/*/`, `tools/redteam/gateway.toml`) that no CI test parses, though 41 structs refuse unknown keys.
  The Docker image's default config is one of them (`Dockerfile`, `COPY deploy/docker/gateway.toml`).
- Not duplicates (good): route templating is the engine's (`engine/src/util/normalize.rs:15`, used by
  `discovery/params.rs:41` and `rate_limit.rs:98`). The WAF's decoder differs on purpose (target.md F7).

**P9. The engine depends on the WAF unconditionally** (step 10). Embedders who only want behaviour compile
regex, aho-corasick and the CRS lists. Cost: compile time and coupling only.

**P10. The gateway's public surface is everything.** `lib.rs:10-28` declares 14 `pub mod`s. In-repo users
(tools, tests, fuzz, examples) use 24 distinct paths, so no module boundary is enforced by the compiler
beyond `pub(crate)` habits.

**P11. Test binaries.**
- The gateway has 7 integration-test binaries, each linking the whole gateway. Three must stay separate, because
  they act on the whole process (`sighup.rs`, `limits_memory.rs`, `body_fields_memory.rs`). `identity.rs` and
  `body_budget.rs` could join `e2e/`.
- No property tests (no proptest or quickcheck).
- Unit tests sit beside the code (`tests.rs` and `tests/`): right.

**What target.md and layout.md covered, and what they left out.** They planned the state split, the pipeline
as data, `config/`, the folders inside each crate and the 500-line rule: all done. Still open are step 6
(locations), step 10 (the engine's WAF dependency) and step 12 (IP ranges). Neither page asked whether
`policy/`, `observability/` and `hardening/` are the right **product** boundaries. layout.md:189-193 only split
oversized files inside them. They also didn't cover the hub structs (P4), the cycles (1.4), the WAF clearance
chain (P5), the shipped configs (P8) or the public surface (P10).

## 3. Target structure

### 3.1 Principles

1. **File by product area, not by technical layer.** A feature's logic, its config section's types and checks,
   its learned state and its metrics live in one folder. Its glue to the pipeline stays in
   `proxy/pipeline/<area>.rs`, because it needs proxy-private types (`RequestCtx`, `Verdict`).
2. **One shared kernel below the areas** (`common/`). Areas never import each other, except for the listed
   one-way edges in 3.3.
3. **Keep the gateway one crate** (target.md agrees). Module boundaries are enough for one maintainer and one
   binary. Revisit when Phase 1 measures the crate's own build time as the bottleneck.
4. **Experimental means off by default at runtime, not a cargo feature** (see 3.5).

### 3.2 Gateway tree (`crates/gateway/src/`)

```
lib.rs  main.rs  state.rs  shutdown.rs            unchanged (request path and config: "core")
server/  proxy/  config/  reload/  persistence/  tls/   unchanged; proxy/pipeline/ files renamed 1:1 to areas
common/      NEW kernel: path.rs (policy/path), fields/ (policy/fields), ipnet.rs, util.rs, fetch.rs,
             ids.rs (hash, definition_ids, removed_ids, forget), hex.rs (challenge hex/unhex),
             text.rs (template's entropy/generated, discovery's is_email), json_walk.rs (observability/jsonwalk),
             template.rs (observability/template), class.rs (the classify `Class` enum only)
access/      rules.rs  rate_limit.rs  protocol.rs  bans.rs  geo.rs                     (from policy/, root)
bots/        challenge/  verified_bots.rs  clients.rs  browser.rs  sessions/          (from challenge/, policy/)
accounts/    identity/  operations/  logins.rs                                         (from identity/, policy/)
api/         bola/  schema.rs  spec/  discovery/  inventory/  classify/               (from policy/, observability/, hardening/)
intel/       unchanged
deception/   decoys.rs marks.rs touch.rs words.rs + inject/ (hardening/decoys)         (from policy/deception, hardening/decoys)
waf/         payload.rs  exclusions.rs  near_duplicate/  (+ data/waf-exclusions)       (from proxy/, policy/)
hardening/   headers.rs  leaks.rs  exploit/  origin_auth.rs                            (what remains: response and upstream)
observability/ metrics/  analytics/  eventlog.rs  recent.rs                            (what remains)
admin/       unchanged
```

`policy/` disappears. Old public paths are kept as `pub use` shims during the migration, then removed in one
commit. The gateway is not published (standards 8.3), and every in-repo user is updated in the same commit
as its move.

### 3.3 Allowed dependencies

`common` ← every area. `config`, `state` → every area (hubs). `proxy/pipeline` → every area. Between areas,
only these: `api → accounts` (BOLA needs the verified user), `api → observability` (metrics),
`deception → bots` (decoys use the challenge's key), `access → intel` (bans push to CrowdSec),
`waf → (the crate pattern_guard_waf)`, `observability → common`. Nothing points back at `proxy` except
through `proxy::Body`, which moves to `common/` or `server/` (see M3).

### 3.4 Every feature in one area (IDs from docs/FEATURES.md)

| Area | Features |
|---|---|
| Request path and config (core) | 1.16, 1.17, 1.18, 1.19, 1.20, 1.23, 2c.15, 2c.16, 2c.17, 2c.21, 2c.22, 2c.24, 2c.31 |
| WAF (`crates/waf` + `gateway/waf/`) | 1.4, 1.5, 1.15, 2.1, 2.12 (library mode), 2b.1–2b.10, 2b.12, 2b.15–2b.22, 2c.4b |
| Access rules | 1.12, 1.14, 2.2, 2.3, 2.6, 2b.11, 2c.1, 2c.2, 2c.3, 2c.6, 2c.9, 2c.14 |
| Bots and behaviour (+ `crates/engine`) | 1.1, 1.2, 1.3, 1.8, 2.4, 2c.5, 2c.12, 2c.29, 2c.30 |
| Accounts and money paths | 2.5, 2c.19, 2c.20, 2c.25 |
| API security | 1.9, 2.8, 2.9, 2c.26 |
| Reputation and intel | 1.6, 1.7, 1.10, 1.11, 1.13, 2.13, 2.17, 2.18, 2c.10, 2c.11, 2c.13 |
| Deception | 2c.4, 2c.23 |
| Response hardening | 2.10, 2.11, 2b.14, 2c.7, 2c.8, 2c.27, 2c.28 |
| Observability | 1.22, 1.22b, 2.14, 2.15 |
| Admin | 1.21, 2c.18 |
| Evaluation (tools, not product) | 1.24, 2b.13, 3.1–3.7 |
| Not code | 1.25, 1.26, 2.7, 2.16 (❌ or project matters); 4.x are targets, not features |

Two calls the owner should confirm. Sessions (2c.29) goes under bots and behaviour: it scores one client's
sequence. Near-duplicates (2c.4b) goes under WAF: its config is `[waf.near_duplicate]`. The rule used for
both: **a feature lives where its config section points**.

### 3.5 The one way to add a layer

Keep what is right: static functions, the raise order in `decide` as the tie-break order
(`pipeline/mod.rs:136-156`), `Layer` as the table of public names (`verdict/layer.rs`), and status codes
carried in `Signal`. target.md already rejected a trait-object plugin system: order matters, and static calls
are faster. That rejection stands. The new rule: a layer is one folder plus three central lines:

1. In `<area>/`, the area owns:
   - `<Area>Config` types (moved out of `config/<group>.rs`; `GatewayConfig` keeps one field per section, as now);
   - `compile(&cfg) -> Result<Self, String>`;
   - its learned state;
   - `fn metrics(&self, out: &mut Exposition)`;
   - `evidence(...) -> Option<Hit>`.
2. In `proxy/pipeline/<area>.rs`: `raise_<layer>(&mut Verdict, &Hit)`.
3. Central: one `Layer` variant (+ `ALL`, `as_str`; the contract test already lists the names), one evidence
   line and one raise line in `decide`, and one field each in `Compiled`/`Learned`/`Metrics`.

The metrics change removes `render_with`'s feature arguments. Each area renders its own families, and
`metrics/render.rs` iterates over the areas.

### 3.6 Cargo features: what they would buy and cost

- **Buys little in build time.** The gateway's heavy dependencies (tokio, hyper, rustls/ring, regex) serve
  the core. Only two are tied to one area: `yaml-rust2` (`[api] spec` YAML) and `rustls-native-certs` (`fetch.rs`:
  JWKS URLs and verified-bot ranges).
- **Costs:**
  - every feature doubles the build matrix (CI needs at least `--no-default-features` and `--all-features`
    on MSRV and stable);
  - `#[cfg]` lines at each hub site;
  - a config section whose feature is compiled out must still fail clearly, not be silently ignored.
- **Recommendation:**
  - one cargo feature only: the engine's `waf` (step 10, default on). It cuts a real dependency for embedders.
  - Experimental areas (deception, sessions, near-duplicates, exploit detection, BOLA and others, as
    standards 7.2 decides) are **off by default in config** and labelled in docs. The `enabled` defaults
    already exist for most sections.
  - Revisit cargo features only if a deployment needs a smaller binary or attack surface.

### 3.7 Already right: do not move

- **WAF crate.** Its tree (folder per analyser, `inspect/` stages, `indicators/` per family) and its
  I/O-free API are right. Its eight single files at the root are cohesive (ldap, xml, crlf, …); moving them
  is churn.
- **Engine crate**, except the lock (5.1) and step 10.
- **`proxy/`.** `handle` as glue, `pipeline/` + `verdict/` (the fusion is unit-tested), `enforce`/`settle`
  split, `blocking/`, `forward/`.
- **`server/`, `tls/`, `reload/`, `persistence/`, `intel/`, `admin/`; the State split** (`compiled`, `learned`, `runtime`).
- **`config/` as the one place that shows the whole schema.** Only its per-group file split follows the areas (M11).
- **Root files.**
  - `Dockerfile`: the build context is the repo.
  - `book.toml`: mdBook wants it at the book root.
  - `deny.toml`: cargo-deny's default path.
  - `scripts/` as the CI entry points.
  - `docs/` layout.
- **Request-level panic containment** (`server/request.rs:91-115`: 503, `internal_errors` metric) and
  poisoned-lock recovery (54 `PoisonError::into_inner` sites).

## 4. Migration plan

**Proof for every step** (layout.md, "How a move is proven"):
- the same test names: diff the `cargo test --workspace -- --list` output before and after;
- fmt and clippy clean;
- `METRICS_DIR=… scripts/eval_gates.sh` metrics byte-identical;
- `oa_replay --diff` on the development halves (`datasets-dev/`): 0 newly blocked and 0 no longer blocked;
- `git show -M90% --stat` lists only renames plus `mod`/`use` edits, so a reviewer can see that the commit moves code and nothing else.

One crate at a time; one commit per row; never while other work changes that crate.

| # | Step | Files and size | Risk | Notes |
|---|---|---|---|---|
| M1 | `oa_replay` → `tools/eval/src/bin/oa_replay/`. `tools/eval` gets an optional `pattern-guard-gateway` dependency, and the bin gets `required-features = ["replay"]`, so the eval CI job (`eval.yml:48`) does not start building the gateway | 10 files, 1 843 lines; 2 Cargo.toml; `docs/benchmarks/openappsec.md`; tooling.md | Low | No product code. Proof: oa_replay output identical |
| M2 | Step 10: gateway, cli, eval and redteam depend on `pattern-guard-waf` directly; 26 `pattern_guard::waf` → `pattern_guard_waf`; the engine's re-export goes behind a default `waf` feature | engine Cargo.toml + `lib.rs:41`; about 20 import files | Low | **Does not touch crates/waf.** Extra proof: `cargo tree -p pattern-guard --no-default-features` shows no WAF |
| M3 | `common/` kernel. Move `policy/path.rs`, `policy/fields/`, `ipnet.rs`, `util.rs`, `fetch.rs`, `policy/mod.rs:31-89` helpers, `challenge::hex/unhex`, `observability/{template,jsonwalk}.rs`, `discovery::is_email`, the `Class` enum, and `proxy::Body` | about 2 500 lines incl. tests; 6 commits | Low | Breaks 3 cycles of 1.4 (hardening↔observability, hardening↔policy, policy↔identity) and the misplaced `hex`; policy↔proxy ends at M9, config↔* at M11 |
| M4 | `deception/` = `policy/deception/` + `hardening/decoys/` (→ `deception/inject/`); trap and decoy glue from `pipeline/gatekeeper.rs` → `pipeline/deception.rs` | about 3 400 lines; 3 commits | Low-medium | The order of raise calls in `decide` stays the same, which the diff shows |
| M5 | `api/` = `policy/bola/`, `policy/api_schema.rs`, `observability/{apispec,discovery,inventory}/`, `hardening/classify/` | about 12 000 lines incl. tests; 4 commits | Medium (size) | Shims for `observability::{apispec,inventory,discovery}` and `hardening::classify` (in-repo users, 1.4/P10) |
| M6 | `access/` = `policy/{rules,rate_limit,protocol,bans}.rs` + `geo.rs` | about 1 450 lines | Low | |
| M7 | `bots/` = `challenge/` + `policy/{verified_bots,clients,browser}.rs` + `policy/sessions/` | about 2 100 lines | Low | |
| M8 | `accounts/` = `identity/` + `policy/{operations/,logins.rs}` | about 3 060 lines | Low | Shim `identity::jwt` (5 users in tests) |
| M9 | `gateway/src/waf/` = `proxy/payload.rs` + `policy/{waf_exclusions.rs,near_duplicate/}` | about 1 330 lines | Low | near_duplicate's two `verdict.raise` calls (`near_duplicate/mod.rs:117-146`) move to `pipeline/waf.rs`, ending policy↔proxy. `policy/` is empty: delete it |
| M10 | Remove every shim; `lib.rs` keeps `pub` only for the 24 paths in-repo users need | lib.rs + users | Low | Compile-time proof only |
| M11 | `config/` files regrouped 1:1 by area (`hardening.rs` holds 10 sections for 5 areas) and `validate/` the same; validation constants (`validate/api.rs:38-89`) move into `config/` or into each area's `compile` | about 1 000 lines | Low | Ends the config↔feature cycles |
| M12 | Hubs: `Metrics` split into per-area families with `render` each (drops `render_with`'s arguments). `Compiled`/`Learned` grouped per area **only if** M4–M9 still leave conflicts | metrics 700 lines; state optional | Medium | Byte-identical `/metrics` output is part of the proof (render before and after, then diff) |
| M13 | Gateway tests: one shared harness module under `tests/common/`; `identity.rs` and `body_budget.rs` join `e2e/` | about 400 lines | Low | Test count may only grow |
| **W1** | **crates/waf, last.** The clearance chain becomes a table: `inspect/inert/clearances.rs`, `[(indicator, fn(&Ctx) -> bool)]`, built once per indicator index. Shared measures stay in `noise.rs`, `inert/` and `reports.rs`. The order of checks is kept | `score/matches.rs` (197), `analysers.rs` (224); `inert/` (403) is the home | Medium | Same proof, plus `inspect_bench` before and after (a lookup per match replaces up to 11 string compares) |
| **W2** | **crates/waf, last.** Step 6: `Location` enum with `Display` emitting today's strings; `param()` and `kind()` replace the parsers listed in P6; exclusions match `Location` | waf inspect/, crlf, lexicon, exclusion; gateway payload, near_duplicate, exploit, decision_log | Medium-high | API change (0.x minor bump). Log output byte-identical (Display). Also removes the per-value `format!` (5.4) |
| **W3** | **crates/waf, last.** `HttpRequest.headers` borrows (`&[(&str, &str)]`), so the gateway stops copying every header | `waf/inspect/mod.rs:92`; `proxy/payload.rs:56-61` | Low-medium | Speed step: measure separately (Phase 4) |

Order: M1–M3 first (small, safe, M3 unblocks the rest); M4 and M5 carry the most value (the two most
scattered features); M6–M10 finish `policy/`; M11–M13 are cleanup. W1–W3 run only once no detection branch is
open in `crates/waf`. Steps 12 and 5.x are speed work, not structure.

## 5. Structure items that matter for speed (measure in Phase 1; not benchmarked here)

Measured since, on 2026-12-10 ([standards.md](standards.md) step 1.4): the engine's lock (item 1)
is about 5 % of the gateway's work per request at 4 CPUs; the WAF (38 %), the decision-log
line (15 %) and allocations (about 20 % of busy time, items 4) come first.

1. **The engine's single lock.** `Mutex<State>` (`crates/engine/src/guard/mod.rs:43`) is taken in `assess`
   (:183, lock at :196) on every request (`gateway/src/proxy/pipeline/behaviour.rs:58`), and again in
   `observe_response` (:267/:273) from `proxy/settle.rs:189`. That is two acquisitions of one process-wide mutex
   per request. `engine/tests/lock_contention.rs` exists. Plan: standards 4.3 (shard by actor).
2. **IP ranges scanned one by one.**
   - Intel ranges: `intel/store/read.rs:24-28` filters every range under the `RwLock` read at :16, on every
     request (`pipeline/mod.rs`, `state.learned.intel.lookup`).
   - `ipnet.rs:77-78` `any_contains` is linear. Callers: the allow list at `server/request.rs:33` and again
     at `proxy/mod.rs:84`; deny and challenge lists (`pipeline/lists.rs:12,19`); `operations/check.rs:105`;
     `deception/mod.rs:153,213`.
   - Verified bots: `verified_bots.rs:191-194`, per provider.
   - Plan: target step 12, one prefix structure in `common/ipnet.rs` for all of them.
3. **Per-IP counters behind global mutexes.** `Mutex<HashMap<IpAddr, u32>>` for connections and in-flight
   requests (`state.rs:287,290`), locked in `server/slot.rs:29-30,43,73` for every connection and request.
4. **Allocations per value, not per finding.**
   - The WAF builds every location with `format!` before it knows whether the value scores:
     `inspect/request.rs:51,62,71,77,89`, `body/form.rs:21`, `body/json.rs:59,68,70` (every JSON node),
     `body/multipart.rs:76,89,106,108`, `body/xml.rs:20`. W2 can build them lazily.
   - The gateway copies every header name and value into owned `String`s for the WAF (`proxy/payload.rs:56-61`; W3).
   - The actor key `format!("ip:{}")`/`format!("user:{}")` and `path_q.clone()` for the engine event
     (`pipeline/behaviour.rs:26-28,33`).
5. **Config snapshot per request.** `State::compiled()` (`state.rs:75`) takes an `RwLock` read and clones an
   `Arc` (`state.rs:58`). It is cheap but contended under reload. Measure before changing it.

## 6. Engineering standards: where we stand against a mature security-product team

[standards.md](standards.md) holds the plan. This table adds the evidence and the smallest change that closes each gap.

| Practice | Now (evidence) | Gap | Smallest change |
|---|---|---|---|
| Module ownership, stable internal interfaces | Folder per feature, `mod.rs` as the face (layout.md rules 1-2), visibility used (`pub(in crate::proxy)` in `pipeline/mod.rs:48-91`). But 14 `pub mod`s (`lib.rs:10-28`) and 6 cycles (1.4) | Areas don't match product areas (P1–P3); everything is public | M3–M10; then `lib.rs` exports only what tools use (M10) |
| One way to add a layer | **Good:** a written recipe (`extending.md:66-100`), the `Layer` contract test (`verdict/tests/fusion.rs:7`), fusion unit tests | About 14 files per layer (P1, P4) | 3.5: area folder + 3 central lines; M12 for metrics |
| Error handling | Outside tests (code before `#[cfg(test)]`): gateway 44 `unwrap` + 32 `expect` (8 of them are a DER parser's own `expect(tag)` method, `identity/keys.rs:227-254`); waf 6 + 9; engine 3 + 4; **0** `panic!`/`unreachable!`/`todo!`. All on literals or invariants (`server/refusal.rs:13-20` header parses, `inventory/observe.rs:122-249` "just inserted"). A request panic gives a counted 503 (`server/request.rs:91-115`). Gateway errors are `Result<_, String>` (81 sites), engine uses `thiserror` (`engine/src/error.rs:3`) | Nothing stops a new `unwrap` on untrusted input; no failure is written down as fail-open or fail-closed (standards 5.2) | `HeaderValue::from_static` for the literal headers. `[workspace.lints.clippy] unwrap_used = "deny"` with `allow-unwrap-in-tests` in `clippy.toml`; invariants keep `expect("why")` |
| Config schema and validation | **Good:** 41 `deny_unknown_fields`, `--check`, nothing applied until all is valid (`reload/`), `RESTART_ONLY` list (`reload/mod.rs:45`), secrets redacted in `Debug` (`config/core.rs:218`) | No config version key; 0 `serde(alias)`, so renaming a key breaks old files; the 8 shipped configs are untested (P8) | A test that loads and validates all 8 shipped configs (and renders the Helm configmap). `version = 1` key + alias policy at 8.1 |
| Test pyramid | Unit: gateway 349, waf 127, engine 87. Integration: gateway 112, waf 83. e2e per feature (`tests/e2e/`). 7 fuzz targets, nightly 5 min each (`fuzz.yml:5`); the 24 h run is not yet clean. 35 eval gates. Red team not gating | No property tests; 3 duplicated harnesses (P8) | Property tests for 3 invariants: path canonicalisation idempotent (`common/path.rs`), `Location` Display↔parse round trip (W2), fusion monotone. M13 |
| Performance budgets in CI | Benches compile only (`rust.yml:41-42`); `gates.toml` has 0 time or space gates; throughput last measured before the November fixes | A slowdown merges silently | A deterministic budget first: allocation count per request through `Inspector::inspect`, using the counting allocator `waf/benches/body_size_bench.rs:29-45` already has. Shared runners are too noisy for time budgets (standards 4.1) |
| Observability conventions | 58 metric names, all `pattern_guard_*`; counters end in `_total`; layer names are a tested contract; decision-log fields documented (`docs/gateway/decisions.md`). All 30 names used by `deploy/prometheus` and Grafana exist in code (checked now) | Hand-written exposition (`metrics/render.rs`, 471 lines); no test ties alerts and dashboards to `/metrics` | A test that renders `/metrics` and asserts every name in `deploy/prometheus/*.yml` and the Grafana JSON |
| Security engineering | **Good:** 0 `unsafe` in product code (only the counting allocator in a bench); `deny.toml` allow-lists licences, denies unknown registries and git sources, fails on any advisory; HMAC checks constant-time (`verify_slice`, `challenge/mod.rs:198,239`; `jwt/mod.rs:106`); the admin token is kept as SHA-256; SECURITY.md | `unsafe` not forbidden by a lint; `multiple-versions = "warn"` only | `[workspace.lints.rust] unsafe_code = "forbid"` (MSRV 1.85 supports it), with an `allow` on the bench |
| Release engineering | Workspace 0.3.0 (`Cargo.toml:6`); MSRV 1.85 checked in CI; `--locked` Docker build; non-root image | Tags: only `v0.2.0`. CHANGELOG has `## [Unreleased]` (:7) **and** `## [0.3.0] - Unreleased` (:1452). No release workflow, no signing, no SBOM; the base image is not pinned by digest | Merge the two unreleased sections; a tag-triggered workflow (build, SBOM, checksums) at 8.3 |
| Recorded decisions (the why) | Partly: target.md findings and "what not to change", commit messages with dev numbers (e.g. `eab92d0`), ROADMAP's "not building" list | No `docs/decisions/` yet (standards rule A) | First records: "one gateway crate", "no plugin traits", "runtime off-by-default over cargo features" (3.6), "areas by config section" (3.4) |
| Code-review checklist | Recipes in extending.md; proof rules in layout.md | No PR template, no CONTRIBUTING (`.github/` holds only workflows) | `.github/pull_request_template.md` with layout.md's proof list, the eval numbers, and "panic, allocation or lock added on the request path?" |

**Already at the bar:**
- measured detection with hold-out data;
- the 500-line rule enforced in CI;
- cargo-deny, the MSRV job, fuzzing;
- the fused verdict with unit-tested tie-breaks;
- bounded state everywhere (LRU with `MAX_*` constants);
- panic containment;
- constant-time secret checks;
- a reproducible committed UI build (`ui.yml`).
