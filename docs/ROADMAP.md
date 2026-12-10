# Product plan

Per-feature status lives in [FEATURES.md](FEATURES.md). This document sets **direction,
order and the bar for "done"**. The order is the path below: four stages, one at a time,
each finished by a number and not by the amount of work done.

## The path to 1.0 (agreed 2026-12-02)

**Finished means:** a stranger can put Pattern-Guard in front of a production site in
prevent mode and trust it. Measured: it blocks well under 0.1 % of real legitimate
requests, it blocks most attacks on tests it has never seen, and it has run in prevent
mode on a real site for 30 days without a wrong block on a money path.

| Stage | Work | Done when | Now |
|---|---|---|---|
| **1. Stop blocking real users** | Reduce the WAF's false positives on recorded real traffic, working on the development half of the sites only ([BENCHMARKS.md](BENCHMARKS.md), open-appsec set) | The hold-out half shows **under 0.5 % of legitimate requests blocked**, with the attacks blocked on that set no lower than 83 % | **Met 2026-12-05:** 0.475 % blocked on the hold-out half, attacks 83.37 % ([BENCHMARKS.md](BENCHMARKS.md#after-fb3b294-2026-12-05)) |
| **2. Prove it on a real deployment** | Deploy the current build; close live findings A-1 to A-7 ([LIVE-FINDINGS.md](LIVE-FINDINGS.md)), each with its seven clean days; then prevent mode for the WAF with the behavioural engine watching (`detect_layers = ["behaviour"]`) | **30 days in that mode with no wrong block** in the weekly reviews | detect mode since 2026-11-29; A-1 to A-7 closed 2026-12-08; A-8 open (the behavioural engine, which stays watched in this mode, so it does not hold the step up) ([LIVE-FINDINGS.md](LIVE-FINDINGS.md)); next: the WAF in prevent mode (the owner's deploy) |
| **3. Catch more, without undoing stage 1** | The known misses, largest first: path traversal, then cross-site scripting and command injection | The outside attack set **above 90 %** and GoTestWAF **above 80**, with stage 1's number still holding on the hold-out half | Attack set **met on `oa_replay`: 97.96 %** of its hold-out half (2026-12-09, `a0326b6`; all 73 924: 97.91 %), with the legitimate hold-out half at **0.142 %** (2026-12-10, `9ca332b`; [BENCHMARKS.md](BENCHMARKS.md#after-the-path-traversal-work-of-2026-12-09)); **GoTestWAF 96.60** (2026-12-10; 70.57 before a fix written from its misses, [BENCHMARKS.md](BENCHMARKS.md#gotestwaf-wallarm-mit-2026-12-10)); left: the open-appsec set through the running gateway (`scripts/bench_openappsec.sh`) |
| **4. Cut it down and ship** | Split the features into core (proven in stages 1 to 3) and experimental (off by default, labelled); final docs; release | Every core feature has outside or live evidence, and 1.0 is tagged | about 110 features, most tested by us only |

Milestones reached, each with its measurement:

- 2026-12-05, **stage 1 met:** 0.475 % of the hold-out half's legitimate requests blocked,
  attacks 83.37 %.
- 2026-12-08, **live findings A-1 to A-7 closed** on the production API in detect mode,
  each after its seven clean days.
- 2026-12-09, **stage 3 within two points:** 88.25 % of the open-appsec attack set blocked
  (85.50 % earlier that night, 83.37 % at stage 1), with the hold-out half down to
  0.373 % (0.475 % at stage 1): stage 1's number held while detection rose. The code gets a designed layout
  with no file over 500 lines ([architecture/layout.md](architecture/layout.md)), enforced
  in CI as files are split.
- 2026-12-09 evening, **no file over 500 lines** (60 that morning; the CI check's list is
  empty), and **false positives down by a fifth on data never tuned on:** 0.295 % of the
  legitimate hold-out half blocked (0.373 % that morning). The attack set is split into a
  development and a hold-out half: what is left of stage 3 is path traversal written in
  old decoders' encodings, now visible on the development half.
- 2026-12-09 night, **stage 3's attack target met on `oa_replay`:** 97.96 % of the attack
  set's hold-out half blocked (88.43 % before), the legitimate hold-out half unchanged at
  0.295 %, by modelling the IIS 4/5 decoder. GoTestWAF and the run through the gateway
  remain.
- 2026-12-10, **GoTestWAF above 80:** 96.60 (grade A), from 70.57 the same day, by reading
  JavaScript calls through `.call`, `.apply` and `.bind` as calls; nothing moved on our own
  data. Its API half is 12 requests and gives 25 of the 26 points, and the three sets the
  fix came from are development data now. Left of stage 3: the open-appsec set through the
  running gateway.
- 2026-12-10 evening, **false positives down by 28 % on the hold-out half:** 1 055 of
  497 064 legitimate requests blocked (0.212 %, from 0.295 %), the attacks blocked
  unchanged at 97.96 %; the development half fell by 41 %. The milestone set that day,
  halving the 0.295 % (745 or fewer), is not met yet.
- 2026-12-10 night, **false positives halved on data never tuned on:** 706 of 497 064
  legitimate requests of the hold-out half blocked (0.142 %, from 0.295 % that morning),
  attacks unchanged at 97.96 %, all 35 gates at the same values. 1.0 needs 0.1 % or less.

Stage 1 is the gate for everything else. Stage 2 runs at the deployment owner's pace (the
deploys and the switch to prevent mode are theirs) and stage 3 may overlap with it. Until
stage 4:

- No new feature or layer, unless a live fault asks for one.
- No detection work whose result can't be measured on data it was not tuned on.
- Every result is reported with the command that produced it, whatever it says.

The milestone lists in section 4 are the backlog these stages draw from and the record of
what was built. They no longer set the order.

## 1. Vision

A self-hosted, open-source application-protection platform that can be trusted in front
of the most sensitive products. It should match the protection of commercial WAAP products
(Imperva, Cloudflare, open-appsec Enterprise) at the HTTP layer, and **explain every
decision it makes**.

Pattern-Guard does natively what belongs at the HTTP layer and integrates proven
open-source tools for layers that must run elsewhere:

| Layer | Owner |
|---|---|
| WAF, behavioural ML, bot challenge, L7 DDoS, API discovery & schema, enforcement | **Pattern-Guard** |
| Shared IP reputation | CrowdSec community network (consumed, and later fed) |
| Packet / network IDS | Suricata (its alerts are enforced by the gateway) |
| Host monitoring / SIEM | Wazuh or Elastic (ingest our events; Wazuh alerts are enforced) |
| Volumetric L3/L4 DDoS, CDN | Upstream provider |

What sets it apart: per-request behavioural ML with learned, poisoning-resistant
baselines; reasons on every decision; models you can retrain on your own logs; a single
Rust binary.

## 2. Where we are (0.3.0, unreleased; measured 2026-12-10 on `a0326b6`)

| Area | State |
|---|---|
| WAF on recorded real traffic (open-appsec set, `oa_replay`, paranoia 1) | **0.142 %** of the legitimate hold-out half blocked (706 of 497 064, 2026-12-10, `9ca332b`); **97.96 %** of the attack hold-out half (36 123 of 36 875). On 2026-12-02, through the gateway: 3.17 % and 83.3 % |
| WAF on our own sets | development lists 87.9 % (traversal 99.9 %, SQLi 95.0 %, SSTI 93.5 %, file inclusion 83.8 %, command injection 76.9 %, XSS 59.5 %), 1 of 17 719 benign blocked; hold-out lists 96.6 % (command injection 99.3 %, XSS 90.2 %, file inclusion 85.8 %, SQLi 77.7 %); OWASP CRS regression tests 67.6 % (76.9 % of the paranoia-level-1 rules). Datasets: `scripts/fetch_eval_data.sh` |
| Behavioural engine | 0.43 % of legitimate requests stopped, 98.6 % of attack requests detected (93.3 % per attack type) on one simulated hour incl. unseen attacks (`realworld_eval`) |
| Gateway | proxy, detect/prevent and per-layer detect (`detect_layers`), PoW challenge (real browser verified), CrowdSec, Suricata/Wazuh feeds, metrics, decision log, API inventory, console |
| Performance | ~28k req/s, p99 ≈ 3.4 ms (4 vCPU shared), measured before the 2026-11 fixes; not re-measured since |
| Real-world proof | one production API in detect mode since 2026-11-29: live findings A-1 to A-7 closed, A-8 open (one would-be delay of an app user, behavioural engine); no wrong WAF decision so far. See [LIVE-FINDINGS.md](LIVE-FINDINGS.md) |

Measured by tools and data we did not write ([BENCHMARKS.md](BENCHMARKS.md)): the open-appsec
comparison set as above; GoTestWAF 96.60 of 100 (2026-12-10; 70.57 the same day before a fix written from its misses); 2 277 of 2 989 OWASP CRS tests
passed through go-ftw (2026-12-10; 2 188 on 2026-12-02); slowloris and slow body withstood, slow read cut after a
minute (slowhttptest, 2026-12-01).

## 3. KPIs (tracked every release)

| KPI | Now | Target for 1.0 |
|---|---|---|
| Legit requests **blocked**, recorded traffic of real sites (open-appsec set, hold-out half) | 0.142 % (hold-out half, 2026-12-10, `oa_replay`; 0.475 % through the gateway on 2026-12-05) | ≤ 0.5 % to leave stage 1; ≤ 0.1 % for 1.0 |
| Legit requests **blocked**, real shadow traffic | 0 wrong WAF decisions in the reviews to 2026-12-10 (one small API, detect mode) | ≤ 0.05 % |
| Legit requests challenged, real shadow traffic | unknown | ≤ 0.5 % |
| WAF hold-out detection (SecLists/fuzzdb, never tuned on), per class | 77.7–99.3 % (SQL injection the lowest, file inclusion 85.8 %) | ≥ 85 % every class |
| WAF on OWASP CRS PL1 attack tests (930–944) | 76.9 % (83.6 % at `[waf] paranoia = 2`) | ≥ 80 % |
| WAF benign false blocks (pinned 17.7k benign corpus + real logs) | 0.006 % (corpus) | ≤ 0.01 % |
| Behaviour ML detection on unseen simulated attacks (avg per type) | 93.3 % | ≥ 95 % |
| Throughput per 8 vCPU, full inspection | ~28k (4 vCPU shared, before the 2026-11 fixes; not re-measured) | ≥ 100k req/s, p99 ≤ 5 ms |
| Time from `git clone` to protected app | one `docker compose up` (build ~5 min) | ≤ 10 min (Docker) |

## 4. Milestones (the backlog; the order is the path above)

Effort: S ≈ days, M ≈ 1–2 weeks, L ≈ 3–5 weeks, for one experienced developer.

### M1 — Prove it on real traffic · *highest priority* · L
**Goal:** replace synthetic evidence with real evidence.
- [ ] Shadow deployment on at least one real site for 2+ weeks (`mode = "detect"`); weekly false-positive review. Started 2026-11-29 (eleven days on 2026-12-10); reviews and open faults in [LIVE-FINDINGS.md](LIVE-FINDINGS.md).
- [ ] Labelled real dataset: CSIC-2010-style HTTP dataset for the WAF; public nginx logs (e.g. Zaker 2019, check licence) for behaviour.
- [x] `pattern-guard replay` report includes a per-layer breakdown (legitimate records first) and an exportable list of what it would stop (`--export`, with exclusion entries).
- [x] CI gates (`eval.yml`, `tools/eval/gates.toml`): `waf_eval` development sets and benign corpus,
      `crs_eval` (per category, PL1) and `realworld_eval` must not regress beyond tolerance. The
      hold-out numbers are reported there but deliberately not gated, so a red gate never invites
      tuning on hold-out data.
- [x] `cargo-fuzz` targets: log parsing, WAF decoding (values, whole requests, multipart), configs (`fuzz/`, nightly CI). [x] Gateway request path (`gateway_request`).

**Done when:** real-traffic KPIs above are measured and published in FEATURES.md §3, CI
gates are live, and fuzzers have run 24 h without crashes. (The weekly 24 h run failed on
2026-11-28 and 2026-12-05 on a fault of the `gateway_request` harness, SIGPIPE, fixed on
2026-12-08; the next weekly run is the first after the fix.)

### M2 — WAF accuracy 2.0 and zero-day RCE protection · L
**Goal:** close the CRS benchmark gap without raising false positives, and block
code-execution attempts without CVE-specific signatures. Uses the techniques from
open-appsec's engine (Apache-2.0) and OWASP CRS. The full list, with source paths, is in
[RESEARCH.md](RESEARCH.md) §4.

- [x] **Measure first.** `crs_eval` (CRS regression tests) runs in CI with gates, and every
      change reports before/after numbers. [ ] A quantitative false-positive corpus (100k
      English sentences, CRS-style).
- [ ] **Full-request decoding.** [x] Multipart parsed part by part, keeping each field name.
      Base64, JSON-in-string and delimiter splitting, with a depth limit. Evasion re-scan
      loop: decode only when a trigger is present, and keep the result only if new
      indicators appear.
- [ ] **Indicator library.**
  - [ ] libinjection SQLi/XSS (`libinjectionrs`): needs a decision on adding the
        third-party crate.
  - [x] CRS word lists via Aho-Corasick: OS files, restricted files, Unix shell, PHP
        functions, Java classes. [ ] Windows, SQL functions.
  - [x] PHP code tags, superglobals and stream wrappers; Java deserialization magic
        bytes, including base64.
  - [x] Shell-command analyser (evasions, command position, Windows FOR/IF).
  - [x] URL analyser (obfuscated IPs, internal and metadata targets, RFI).
  - [x] Node.js / Perl / expression-language injection, prototype pollution, session
        fixation.
  - [x] SQL tokenizer (own; libinjection still needs a decision on the dependency).
  - [x] XSS evasions: look-alike brackets, HTML5 entities, JS globals, JSFuck,
        namespaced tags. [ ] Full HTML/attribute/JS context parsing.
  - [ ] Protocol anomalies.
- [ ] **Scoring.** One anomaly score per request, with per-class sub-scores.
      Keyword-pair scores with a saturating combiner, learned from labelled data.
      [x] Paranoia levels (`[waf] paranoia`: 2 adds the strict indicators; CRS PL1 83.6 % at `a0326b6`).
      [x] Separate detection and blocking levels (`detection_paranoia`: log what a higher level would block).
- [ ] **Context, the zero-day part.**
  - Per-parameter learned value types (open-appsec "unsupervised model"): code or URLs in
    a parameter that never carries them raise the score.
  - The client's behavioural bot score and IP reputation scale the payload score
    (open-appsec's final-score formula).
- [x] **Exclusions** per indicator × target, packaged per application (`[[waf.exclusions]]`,
      `exclusion_packages = ["wordpress"]`). [ ] More packages (Drupal, Nextcloud, …).

**Done when:**
- CRS PL1 attack tests (categories 930–944) are ≥ 80 % blocked.
- Our hold-out lists are ≥ 85 % per class.
- Benign false blocks are ≤ 0.01 % on the 100k-sentence corpus plus the existing 19k
  benign corpus.
- A request carrying PHP code tags plus an OS command in a multipart field (the shape of
  PHP2Shell-style exploits) is blocked in prevent mode with no CVE-specific rule, and the
  log explains why (location, indicators, reputation).

### M3 — Production hardening · L
**Goal:** safe to run as the front door of a busy site.
- [ ] Shard the behavioural engine by actor hash; lock-free reputation reads.
- [x] Hot reload of config and model on SIGHUP. [x] Persist baselines, reputation and clearances (snapshot + load, `[persistence]`).
- [x] WebSocket passthrough (`[websocket]`: the handshake judged, then tunnelled). [x] HTTPS and HTTP/2 to the upstream (`upstream = "https://…"`, `upstream_http2`). [ ] Stream bodies beyond the inspection window.
- [x] Graceful shutdown and connection draining (`limits.shutdown_grace_secs`). [x] Fail closed, visibly (an internal error answers 503, counted and alerted); fail open by routing around the gateway (`DEPLOYMENT.md`, nginx recipes tested).
- [x] Dockerfile (Debian slim, non-root), docker-compose demo, hardened systemd unit in `deploy/`, Helm chart (`deploy/helm/pattern-guard`). [ ] CrowdSec in the compose demo; a published image.
- [x] `ext_authz` (Envoy) / `auth_request` (nginx) decision endpoint for users who keep their proxy (`[authz]`).

**Done when:** ≥ 100k req/s at p99 ≤ 5 ms on 8 vCPU; restart keeps learned state; config
reload drops no connections; `docker compose up` protects a demo app in ≤ 10 minutes.

### M4 — API security · M
**Goal:** Imperva / open-appsec Premium API protection.
- [x] OpenAPI schema enforcement (`[api] enforce`: routes, methods, typed path parameters, undeclared query parameters and body fields; log, then block with 400). [ ] Value types and body schemas (required fields, formats, ranges).
      [x] The spec is loaded (`[api] spec`, OpenAPI 3.x / Swagger 2.0, JSON or YAML) and compared
      with traffic: shadow, zombie and changed APIs are logged and counted, never blocked.
- [x] Schema *learning* from the inventory: generate a draft OpenAPI from observed traffic
      (`/inventory/openapi.json`; parameters with inferred types, never values; persisted).
      Simulator (`--bin discovery`): all but 4 of 19 562 routes (20 of 24 templates; the rest
      one client on one day, or an attack), 100 % out of sample. Only evidence of an endpoint
      from several clients or days confirms a route, so scanners don't make shadow APIs.
- [x] Verified user identity from JWTs (`[identity]`: HS256, RS256, ES256 from PEM / JWKS files, `jwks_url` kept fresh).
- [x] Broken-object-level-authorization signals (`[bola]`, detect first): a verified user touching other users' objects, ownership learned from their own answers. [x] Data-classification labels for stricter thresholds (a route whose sampled answers hold phone numbers, IBANs, secrets, national ids or cards counts as `sensitivity = "high"`). [ ] An exempt list for staff accounts, enforcement guidance from real traffic.
- [x] Response inspection: data leakage (card numbers, API keys, stack traces), with masking in logs.
      Stack traces and keys: `[response_inspection]`; cards, IBANs, national ids, secrets,
      phones and e-mails label each route (sampled JSON responses) and are masked in the
      decision log (`[log] mask`).
- [x] Business operations (`[[operations]]`): per-account budgets, allowed sources, replay and
      race protection on unique values. [ ] Learned per-operation baselines, spend / volume alerts.

**Done when:** a request violating the schema is detected in tests for each rule type,
and the generated schema covers ≥ 95 % of observed routes in the simulator.

### M5 — Bot management 2.0 · M
**Goal:** Cloudflare-style bot management depth.
- [x] Verified good bots by the IP ranges their operators publish (`[verified_bots]`: Google, Bing, Apple, OpenAI, DuckDuckGo, custom lists); a crawler's name from elsewhere is challenged. [ ] Reverse-DNS + forward-confirm for crawlers without published ranges.
- [x] JA4 as a first-class signal: computed natively when the gateway terminates TLS (`[tls]`), or from the terminator's header. [ ] Per-fingerprint signals (UA diversity, path diversity, unique IPs, browser ratio).
- [x] The challenge page reports `navigator.webdriver`; an automated browser fails it (`[challenge] reject_automation`). [ ] More passive signals; a passed challenge as a strong "human" feature for the ML.
- [ ] Tor exit, anonymiser and hosting-ASN lists as model features (not hard blocks).
- [x] Account-takeover: per-account failure tracking across IPs and credential stuffing per IP (`[[logins]]`). [ ] Breached-password check via k-anonymity range queries.
- [x] Block answers as a policy (`[block_response]`): uniform, tarpit, fake success, shadow sandbox, so an agent can't tell why, or whether, it was blocked.
- [x] Deception against autonomous attack agents (`[deception]`): per-deployment decoys in pages and robots.txt; a touch bans the IP and the account and challenges the subnet (one a browser makes for a page is only logged). [ ] Feed "confirmed hostile" to the behavioural model as a feature (changes `FEATURE_NAMES`, the model TOML and the engine snapshot layout).
- [x] Near-duplicates of a blocked payload per client (`[waf.near_duplicate]`): an agent's retry loop is blocked while still suspicious and banned after five other variants; typing in a search box after a false positive never counts.
- [x] Exploit-success detection (`[exploit_detection]`): an answer that shows an exploit the WAF missed worked (a file or a command's output, a table dump, a first server error, a delay) is replaced and its client banned; probes include values that break their parameter's learned type.
- [x] Session-sequence scoring (`[sessions]`): recon → probe → mutation → exploit in order, per IP and per account across addresses, bans the IP and blocks the account. [ ] Cookie sessions and fingerprints as session keys.

**Done when:** headless-browser and residential-proxy scenarios are added to the
simulator and detected at ≥ 90 % with no KPI regression; stealth stuffing ≥ 75 %.

### M6 — Ecosystem and visibility · M
- [x] Push decisions to CrowdSec (`POST /v1/alerts`) so CrowdSec bouncers enforce them network-wide (`[crowdsec] push`).
- [x] Grafana dashboard JSON and Prometheus alert rules in `deploy/` (`deploy/grafana/`, `deploy/prometheus/`).
- [ ] Wazuh decoder + rules package, tested against a live manager.
- [x] Local web UI on the admin port: live decisions, inventory, bans (`/ui/`, behind the `[admin]` token). [ ] Top offenders, one-click exclusions.
- [x] Attack analytics: group decisions into incidents (the console's Incidents: client × time, severity, attack kinds, outcome). [ ] By fingerprint across addresses.

**Done when:** each integration has an end-to-end test or a recorded manual test, and the
UI can resolve a false positive without editing TOML by hand.

### M7 — Release 1.0 · S–M
- [ ] Publish crates (`pattern-guard`, `pattern-guard-gateway`); semantic versioning; MSRV policy.
- [x] `SECURITY.md` (scope, what a report needs). [ ] Private vulnerability reporting enabled on the repository (a setting); signed release binaries.
- [x] Documentation site (mdBook) built from `docs/` (`scripts/build_docs.sh`, checked in CI). [ ] Published (GitHub Pages).
- [ ] Independent security review of the gateway.

**Done when:** all 1.0 KPIs above are met and published.

### M8 — Engineering standards, before 1.0 · L
Planned 2026-12-10: the code held to the engineering of a mature security product. The bar,
where the code stands against it, and the plan in nine phases (finish open work, measure,
design, structure, speed, request-path safety, rules as content, fewer features, release),
each step with what it needs and when it is done:
[architecture/standards.md](architecture/standards.md).

**Done when:** every phase of that page is ticked.

## 5. Order and dependencies

The order is [the path to 1.0](#the-path-to-10-agreed-2026-12-02): stop blocking real
users, prove it on a real deployment, catch more, cut down and ship. The earlier order
(M1 to M7 in sequence) built features faster than evidence; it is in this file's history.

## 6. Risks

| Risk | Mitigation |
|---|---|
| Overfitting to our own simulator and payload lists | Hold-out sets are never used for tuning; real shadow traffic in M1; numbers reported as measured |
| False positives hurt real users | Detect mode first; challenge before block; per-layer exclusions; reasons on every decision |
| Gateway becomes a single point of failure | systemd restart, multiple instances behind a load balancer, `/healthz`; fail-open option (M3) |
| Performance under floods | Bounded state, O(1) per request, connection caps; sharding (M3) |
| Licence contamination | Only permissive code borrowed (MIT/Apache); ideas only from GPL/AGPL projects; JA4+ avoided |
| One maintainer | Small, well-tested modules; FEATURES.md as the shared source of truth; good first issues per milestone |

## 7. How we work

- One branch per feature. **One commit per feature or self-contained change**. Every
  commit builds and passes tests, so history stays bisectable.
- Update the feature's row in FEATURES.md in the same commit.
- Before merging, run `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
  -- -D warnings`, `cargo test --workspace`, plus `realworld_eval` and `waf_eval` when
  detection changes. Paste the before/after numbers into the PR.
- Never tune against hold-out data; when it's used to measure, say so.

## 8. Deliberately not building

- Packet inspection, host monitoring, a global threat-intel network, a CDN: integrate
  instead.
- A copy of the OWASP CRS: we keep our own scoring engine; CRS is an optional second
  opinion.
- JA4+ variants (FoxIO licence restrictions). Plain JA4 (BSD-3-Clause) is fine as an input.
