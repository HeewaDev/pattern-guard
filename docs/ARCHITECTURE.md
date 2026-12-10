# Architecture

This page is the overview. For module-level detail (the exact pipeline order, fusion
tie-breaks, locks, analysers), how-to recipes and the proposed target structure, see
[architecture/](architecture/README.md).

## Components

| Component | Crate / path | What it is |
|---|---|---|
| Behavioural engine | `pattern-guard` (`crates/engine`) | Library: `ml/` (features, model), `rules/` (optional thresholds), `util/` (route templating, decayed counters), `guard/`, `config/`, `logs/`; re-exports the WAF as `pattern_guard::waf` |
| WAF | `pattern-guard-waf` (`crates/waf`) | Payload inspection: `decode` (normalisation, base64, UTF-7, look-alikes, the readings of a path, the IIS 4/5 reading), `indicators` (attack signatures), `lexicon` (OWASP CRS word lists), `lookup` (Log4j lookups), `sql` (SQL tokenizer), `shell` (shell-command analysis), `ssrf` (URL analysis), `markup` (HTML tokenizer), `java_serial` (Java serialization grammar), `crlf`, `ldap`, `xml`, `scanner`, `multipart` (part parsing, upload checks), `exclusion`, `inspect` (request walking, scoring) |
| CLI | `pattern-guard-cli` (`crates/cli`, binary `pattern-guard`) | `replay` logs, `train` models, wrap commands |
| Gateway | `pattern-guard-gateway` (`crates/gateway`) | Reverse proxy: `server/`, `proxy/` (with `pipeline/` and `verdict/`), `policy/`, `hardening/`, `identity/`, `challenge/`, `intel/`, `observability/`, `admin/` (admin port and console), `config/`, `reload/`, `persistence/`, `tls/`; runs the engines on live traffic and enforces decisions |
| Evaluation | `pattern-guard-eval` (`tools/eval`, unpublished) | Traffic simulator, `realworld_eval`, `quiet_api_eval`, `gen_traffic`, `waf_eval`, `crs_eval`, `check_gates` (CI gates in `tools/eval/gates.toml`); plus `crates/gateway/examples/loadtest.rs` |
| Red team | `pattern-guard-redteam` (`tools/redteam`, unpublished) | An adaptive attacker against a deliberately vulnerable demo shop, with and without the gateway in front; reports requests to the first bypass and ban, and vulnerabilities found with vs. without the gateway |

The engine and WAF have no network or async dependencies, so they can be embedded anywhere: an
axum middleware, a CLI, a log pipeline. The gateway is one consumer of them.

## Project layout

```
crates/
  engine/    pattern-guard          behavioural engine library
             src/ml/                  streaming features, explainable model, built-in model
             src/rules/               optional threshold rules
             src/util/                route templating, decayed counters
             src/guard/ src/config/ src/logs/   the guard, its config, access-log parsing
             src/{event,decision,snapshot,error}.rs
  waf/       pattern-guard-waf      payload inspection: decode · indicators · lexicon (CRS lists)
                                      · lookup · sql · shell · ssrf · markup · java_serial · crlf
                                      · ldap · xml · scanner · multipart · exclusion · inspect
  cli/       pattern-guard-cli      `pattern-guard` binary: replay · train · wrap
  gateway/   pattern-guard-gateway  reverse proxy
             src/server/              accept loop, connection caps, TLS handshake, body budget
             src/proxy/               handle (glue), pipeline/ (the layers in order), verdict/
                                      (fusion), enforce, settle, client IP, forwarding,
                                      responses, verify, authz, tunnel, decision log
             src/policy/              custom rules, rate limits, business operations + logins,
                                      bans + traps, deception, BOLA, sessions, protocol enforcement
             src/hardening/           security headers, data-leak blocking, decoys, exploit
                                      detection, sensitive-data classification
             src/identity/            verified identity (JWT, JWKS)
             src/geo.rs               IP → country lookup and country policy
             src/challenge/           proof-of-work challenge (+ page.html)
             src/intel/               reputation store, CrowdSec bouncer, Suricata/Wazuh feeds
             src/observability/       metrics, JSON decision log, API inventory and discovery
             src/admin/               admin port: endpoints, token and browser checks, the console
             src/config/ src/reload/ src/persistence/ src/tls/
tools/
  eval/      pattern-guard-eval     simulators + realworld_eval, quiet_api_eval, gen_traffic,
                                      waf_eval, crs_eval, check_gates
  redteam/   pattern-guard-redteam  adaptive attacker, demo shop, oa_replay
ui/          the admin console's source (React); its build is committed in the gateway crate
fuzz/        cargo-fuzz targets (a workspace of its own)
config/      example configs (guard.toml, gateway.toml) and demo/ configs
deploy/      Dockerfile companions (docker/gateway.toml, docker/compose.yml), systemd unit,
             Helm chart, Prometheus and Grafana files
scripts/     evaluation (fetch_eval_data.sh, eval_gates.sh, eval_waf.sh, benchmarks),
             extract_crs_tests.py, check_file_lines.sh, build_docs.sh
docs/        documentation
```

No source file is over 500 lines (`scripts/check_file_lines.sh` in CI, its allowlist empty
since 2026-12-09); [architecture/layout.md](architecture/layout.md) shows the folders.

One crate per product area, feature folders inside each crate. Dependencies point one way:
`waf` ← `engine` ← `cli`, `gateway`, `tools/eval`.

## Request lifecycle (gateway)

```
TCP accept ── per-IP connection cap ── header-read timeout (slowloris)
   │
   ▼
parse request ── /.pattern-guard/verify? ──► challenge verification ──► 302 + cookie
   │
   ▼
client IP  (peer, or right-most untrusted X-Forwarded-For entry if the peer is a trusted proxy)
   │
   ▼
buffer body (≤ max_body_bytes, else 413)
   │
   ├─ IP on allow list ─────────────────────────────────────────────► forward
   ├─ custom rule `allow` ──────────────────────────────────────────► forward
   │
   ▼
0. gatekeeper policy: custom rules · country policy · protocol enforcement ·
   honeypot traps and decoy touches (→ immediate ban) · rate limits (→ 429) ·
   business operations: account budget (→ 429), source (→ 403), replay (→ 409) ·
   logins: account locked / credential stuffing (→ 429)
1. behavioural ML    guard.assess(event)          → risk, bot score, Allow/Warn/Delay/Challenge/Block
2. WAF               waf.inspect(request)          → findings per location, score 0–10
3. reputation        intel.lookup(ip)              → CrowdSec / Suricata / Wazuh entry
4. IP lists          deny / challenge
   │
   ▼
fuse: most severe wins (Block > Challenge > Delay > Allow)
      the ML's Challenge (unsure) by the route's [clients] kind: browser → Challenge
      (Delay with the challenge disabled), app / server → forwarded and logged; never Block
      any other Challenge with the challenge disabled → Block
      valid clearance cookie lifts Challenge/Delay
   │
   ├─ detect mode ──► log "would-mitigate", forward
   ├─ Block ────────► 403, observe_response(403)
   ├─ Challenge ────► proof-of-work page / JSON (neutral for the ML)
   ├─ Delay ────────► sleep ≤ delay_max_secs, forward
   ▼
forward to upstream (hop-by-hop headers stripped, X-Forwarded-For / X-Real-IP set,
                     x-pattern-guard-bot-score / -risk / -request-id added)
   │
   ▼
observe_response(status) → ML learns failures (401/403/404/429…)
operations ticket.complete(status) → unique values kept after 2xx (else released),
                                     login failures / successes counted
inventory.record(route template, status) · metrics · decision log
```

The ML is assessed for **every** request, including those another layer blocks, so an
attacker's behavioural history builds up even while the WAF stops their payloads.

In the code: `proxy::handle` (`proxy/mod.rs`) is the glue; the layers run in
`proxy/pipeline/` (`decide`), fusion is `proxy/verdict/`, enforcement `proxy/enforce.rs`, and
the work after the answer `proxy/settle.rs` ([architecture/gateway.md](architecture/gateway.md#the-request-pipeline-proxyhandle-pipelinedecide)).

## Behavioural engine internals

```
Event ─► normalize path (/product/123 → /product/{n}, id=123)
      ─► FeatureEngine: update + read decayed state for
            actor   (LRU, max_actors)         burst, volume, failures, route mix, ids, pacing
            subnet  (LRU, max_subnets)        new-client churn, failures
            client  (LRU, max_fingerprints)   fingerprint/UA failures, new-IP share, route share
            route   (LRU, max_routes)         asymmetric baselines: rate, failure ratio, arrivals
      ─► 28 features ─► Model (logistic, TOML) ─► risk, contributions → reasons
      ─► optional rules (sliding window per actor, O(1) incremental counts)
      ─► cooldown after N blocks ─► Decision
```

* **Memory is bounded.** Every table is an LRU with a cap, and every counter is a
  16-byte exponentially decayed value. Nothing grows with traffic volume.
* **Time.** The library defaults to event time (monotonised), so logs replay exactly as
  they happened live. The gateway passes server time.
* **Explainability.** Each feature's contribution in log-odds is kept, and the top three
  are returned as reasons.
* **Training/serving parity.** Features never depend on the model's own decisions, so
  `pattern-guard train` sees exactly what production sees.

## WAF internals

```
value ─► decode ×≤4 (URL with overlong UTF-8 folded, %uXXXX, HTML entities, \uXXXX/\xHH)
         ─► lowercase, collapse whitespace
      ─► variants: SQL comments removed · comments → space · Log4j lookups resolved as
                   Log4j 2 resolves them (lookup/)
                   · base64 decodings (whole value and fragments, 4 alignments)
                   · UTF-7 decoding · look-alike brackets folded (＜ « ‹ ¼ → <)
                   · look-alike dots and slashes folded (．．∕ 0x2e → ../)
      ─► readings of a path, for the traversal indicators and OS-file lists only: the
         look-alike fold, the value as the IIS 4/5 decoder read it (any letter a hex digit,
         a C0/C1 lead before any byte; decode/iis.rs), each as a file API opens it and as a
         `../`-stripping filter leaves it
      ─► RegexSet over the weighted indicators (152 on 2026-12-10; one pass per variant)
      ─► HTML tokenizer: tags and attributes as a browser reads them (markup/)
      ─► Java serialized objects parsed by the protocol's grammar: gadget chains block,
         an application's own objects pass (java_serial/)
      ─► Aho-Corasick over OWASP CRS word lists (OS files, restricted files, shell,
         PHP functions, Java classes)
      ─► SQL tokenizer: strings, numbers, keywords, functions, operators, comments;
         string / numeric breakout, whole-value SQL expressions, database functions
      ─► shell analyser: undo quotes / ${IFS} / {a,b} / [x] / empty expansions, split into
         commands, score command words by position and arguments; Windows FOR / IF
      ─► URL analyser: normalise hosts (decimal / hex / octal IPv4, IPv4-mapped IPv6,
         Unicode look-alikes), classify internal / metadata / obfuscated targets, RFI
      ─► CRLF (response splitting, mail commands), LDAP filter grammar, scanner user agents
      ─► per attack class: sum of distinct indicator weights, capped at 10
      ─► strongest class ≥ min_score → Finding {class, score, location, indicators, sample}
request ─► session-id parameter names without a same-site Referer → session_fixation
multipart body ─► parts (RFC 7578): each field inspected as `body:<name>`, JSON parts
                  walked, file names checked (server scripts, double extensions, config
                  files, session files), binary files searched only for embedded code,
                  header evasions (parser-confusing quotes, charsets, invalid names)

The indicator RegexSet is built with a 16 MiB lazy-DFA cache per thread. With the regex
crate's default 2 MiB it thrashes and falls back to the PikeVM, about 60× slower;
`crates/waf/benches/inspect_bench.rs` guards against that.
```

Locations: path, query names and values, form fields, JSON keys and values (walked
recursively), XML/text/multipart bodies, cookies, `User-Agent`, `Referer`,
`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`, the client-address headers and
`Origin`, and every other header for JNDI and Java payloads only
([architecture/waf.md](architecture/waf.md#walking-a-request-inspectorinspect)).

## Concurrency and state (gateway)

| State | Type | Contention |
|---|---|---|
| Behavioural engine | `Guard` (one `Mutex` inside) | the main serialisation point, ~2 µs held per request; sharding is planned |
| WAF | `Inspector` (immutable, compiled once) | none |
| Reputation | `IntelStore` (`RwLock`) | reads on every request, writes from CrowdSec/feeds |
| Metrics | atomics + small mutex maps | negligible |
| Inventory | one `Mutex` over LRU tables (≤ 10 000 confirmed and 10 000 probation routes) | short critical section |
| Decision log | bounded mpsc channel → writer task | never blocks requests; drops lines if the disk falls behind |

Every lock a request takes is listed in
[architecture/gateway.md](architecture/gateway.md#shared-state-and-concurrency).

Runtime: tokio multi-threaded; hyper 1 server (HTTP/1.1, and HTTP/2 with `[tls]`) and pooled
client (HTTP/1.1, HTTP/2 offered to an `https://` upstream with `upstream_http2`).

## Security model of the gateway itself

* **Fail behaviour:**
  - If the upstream fails, the gateway returns 502/504.
  - If the gateway process dies, traffic stops (fail-closed). Run it under a supervisor
    (systemd `Restart=always`), with load-balancer health checks on `/healthz`.
* **Trust boundaries:**
  - Only `client_ip.trusted_proxies` may set the client-IP header.
  - Incoming `x-pattern-guard-*` headers are stripped, so clients can't forge scores
    towards your app.
  - Challenge return paths only accept same-site relative paths, so they can't be used
    as open redirects. They are JSON-escaped with `<`, `>` and `&` encoded, so they can't
    break out of the page's script.
* **Secrets:**
  - The challenge HMAC key comes from config, or is generated at random (and kept across
    restarts in the state file with `[persistence]`).
  - The CrowdSec key should come from an environment variable (`api_key_env`).
  - Clearance cookies are HttpOnly, SameSite=Lax, bound to the client IP and to an
    expiry.
* **Admin port:** `[admin] token_env` sets a bearer token for every route but `/healthz`
  and the console's static files (`/metrics` too unless `metrics_public`); without it the
  port is unauthenticated. With or without it, cross-site browser requests and unknown host
  names are refused (CSRF, DNS rebinding). Bind it to loopback or a private network either
  way.
* **Resource limits:**
  - Body size is limited.
  - WAF values longer than 8 KiB are inspected in overlapping windows up to 64 KiB, and
    parameters up to `inspect_body_bytes` (128 KiB, counted as received). A longer body of parameters
    (form, JSON, XML, multipart, or content that reads as JSON or a form) or value gets an
    `inspection_limit` finding instead of passing unseen (`waf.flag_oversize`); files
    (binary, plain text, CSV) are exempt, inspected up to `inspect_file_bytes`. Multipart: fields and names share
    `inspect_body_bytes`, text files `inspect_file_bytes` (64 KiB); at most 256 fields, 1 024
    parts and 8 KiB of headers per part.
  - JSON walking stops at depth 64 (deeper → `json_too_deep`), and a request inspects at
    most 8 192 values (more → `inspection_limit`).
  - Every engine table has an LRU cap.
