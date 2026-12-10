# Gateway internals (`crates/gateway`)

The gateway is the only component that does I/O. It accepts connections, runs every
layer on each request, fuses the results into one action, enforces it (or only logs it,
in detect mode), forwards the request to the upstream, and feeds the outcome back to the
learning layers.

## Module map

| Path | Responsibility |
|---|---|
| `main.rs` | Arguments (`--config`, `--check`), loads the config, calls `run` |
| `lib.rs` | `build_state` (compiles everything once), `start_background` (tasks), `run` / `run_until`; re-exports `serve` |
| `server/` | `serve`: accept loop, per-IP connection cap (`Slot`), header-read timeout, one task per connection |
| `shutdown.rs` | Graceful shutdown: SIGTERM / SIGINT, `Drain` and its `Token`s (stop accepting, finish requests in progress, close the rest at the grace deadline), decision-log flush, last state save |
| `persistence/` | `[persistence]`: load at startup; periodic and shutdown saves of the reputation store, the decoy marks and a generated challenge key (`path`), of the engine snapshot (`<path>.engine`), of the API inventory (`<path>.inventory`) and, with `[bola]` endpoints, of the owned objects and baselines (`<path>.bola`), each atomic with mode 0600 and versioned on its own |
| `admin/mod.rs` | Admin server: `/metrics`, `/healthz`, `/summary`, `/events`, `/inventory`, `/inventory/openapi.json`, `/bans`, `POST /bans/unban`, the UI's files (`admin/ui/`: `index.html`, `app.js`, `app.css`, `favicon.svg`, built in with `include_str!`) |
| `admin/auth.rs` | `[admin]`: the bearer token (SHA-256, constant-time compare) and the browser checks (cross-site, DNS rebinding) run before every admin route but `/healthz` |
| `observability/analytics/` | Traffic per minute (24 h) and hour (7 days) for the console's `/analytics`: counts, histograms, space-saving top lists; recorded for every request by `proxy/decision_log.rs::record_analytics` |
| `ui/` (repo root) | The console's source (React); `npm run build` writes `admin/ui/dist`, committed and embedded |
| `observability/recent.rs` | The latest 500 notable decision-log lines for `/events` (filled by `proxy/decision_log.rs`) |
| `util.rs` | `now_secs`, `header_str`, `form_decode` (exact one-pass form decoding) |
| `state.rs` | `State { compiled, learned, runtime }`: the config snapshot (`Compiled`, swapped as a whole), what is learned from traffic (`Learned`) and process plumbing (`Runtime`). See [Shared state](#shared-state-and-concurrency) |
| `config/` | `GatewayConfig` and every section (serde, `deny_unknown_fields`), defaults, `validate()` |
| `reload/` | Hot reload: `reload`, `reload_from_path`, `watch_sighup` (Unix), `RESTART_ONLY` |
| `proxy/mod.rs` | `handle`: glue only: read the request, the shortcuts (verify path, allow list, `allow` rules), decide, enforce or forward, settle |
| `proxy/ctx.rs` | `RequestCtx`: the request id, client address, parts and body, read once |
| `proxy/pipeline/` | `decide()`: every layer's evidence, then one `raise` per layer in tie-break order (the pipeline as data), into a `Ruling` and its `Tickets`; one file per group of layers (`gatekeeper`, `api`, `waf`, `behaviour`, `intel`, `lists`, `sessions`) |
| `proxy/enforce.rs` | What each action does to the answer, detect mode and `detect_layers` |
| `proxy/settle.rs` | After the answer: tickets, `observe_response`, sessions, the inventory and the decision log |
| `proxy/verdict/` | Fusion: `Action`, `Layer` (the logged layer names), `Signal`, `Respond`, `Verdict` |
| `proxy/blocking/` | `[block_response]`: how an enforced block is answered (`standard`, `uniform`, `tarpit` with its capped `Drip` body, `fake_success`, `shadow` via `forward_to` the sandbox: capped, its whole answer read within `shadow_timeout_secs` and made uncacheable, credentials stripped, login and operation routes answered `fake_success`) |
| `proxy/client_ip.rs` | Real client IP behind trusted proxies |
| `proxy/forward/` | Upstream request (header hygiene, timeout), response headers, response leak inspection, response sampling for classification |
| `proxy/verify.rs` | `/.pattern-guard/verify`: checks a proof-of-work solution, sets the clearance cookie |
| `proxy/responses.rs` | Block page, 429 with `Retry-After`, error responses, header helpers |
| `proxy/decision_log.rs` | Decision-log JSON line and the rate-limited console line, with sensitive values masked (`log.mask`) |
| `policy/path.rs` | `PathView`: raw and canonical path; protections match either, exemptions need both |
| `state.rs::upstream_client`, `tls::client_config` | The upstream's client: `hyper-rustls` over the system's CAs and `upstream_ca_file`, HTTP/1.1 (HTTP/2 offered with `upstream_http2`); plain `http://` through the same connector |
| `identity/jwks.rs` | `[identity] jwks_url`: the refresh task and the keys it holds (`RemoteKeys`, in the runtime so reloads keep them; `Identity::with_remote`); fetched with `fetch.rs` |
| `policy/api_schema.rs` | `[api] enforce`: a request against the spec's operation (`ApiSpec::find`, `Operation::declares`) and the request's parameters (`discovery::request_params`); raised in `proxy/pipeline/api.rs` as layer `api` (400) or noted |
| `policy/verified_bots.rs` | `[verified_bots]`: providers (built-in and custom), the published ranges (`Ranges`, in the runtime) and their refresh task, `check` (verified / fake / unknown) used in `proxy/pipeline/intel.rs` before the behavioural signal |
| `fetch.rs` | The small HTTP(S) GET (system CAs, no redirects, size cap, deadline) for `jwks_url` and the crawler lists |
| `policy/waf_exclusions.rs` | `[[waf.exclusions]]` and `exclusion_packages` (`data/waf-exclusions/*.toml`, built in): compiled rules, `applicable(method, path)` for the WAF call in `proxy/payload.rs` |
| `policy/rules.rs` | `[[rules]]`: ordered custom rules (allow / block / challenge / delay / log / skip_waf) |
| `policy/clients.rs` | `[clients]`: the client kind of each route (`browser`, `app`, `server`; `ClientKinds::kind`), asked only when the engine challenges; app and server entries are exemptions (both path views), browser entries protections |
| `policy/rate_limit.rs` | `[[rate_limits]]`: `Limits` (definitions) and `Buckets` (token buckets per IP, IP + route, or header value) |
| `policy/operations/` | `[[operations]]`: per-account budgets, allowed sources, replay protection. `Operations` (definitions of operations and logins, one check and one ticket for both) and `OperationCaches` |
| `policy/logins.rs` | `[[logins]]`: login failure tracking per account and per IP |
| `policy/fields/` | Where operations and logins apply (`Route`) and the identifiers they read (`Field`, `Body`), hashed with SHA-256 |
| `policy/bans.rs` | `[bans]` escalating bans for repeat offenders, `[traps]` honeypot paths (`Bans`), and the counts per IP (`Offenders`) |
| `policy/deception/` | `[deception]`: the per-deployment `Decoys` (HMAC-derived), recognising a touch, the bans it records, and the subnet / fingerprint / account `Marks` (learned) |
| `policy/browser.rs` | `made_for_a_page`: whether a browser made a request for a page, or a link previewer for a posted link (Fetch Metadata, `Origin`, `Accept`, a foreign `Referer`, old Safari, previewer user agents); such decoy touches are only logged |
| `policy/near_duplicate/` | `[waf.near_duplicate]`: MinHash fingerprints of the values the WAF blocked, per client (`NearDuplicates`); a `Matcher` fed every inspected value; `apply` blocks suspicious near-duplicates and bans after `ban_after` other ones |
| `policy/protocol.rs` | `[protocol]`: methods, sizes, NUL bytes, `Host`, restricted extensions |
| `policy/bola/` | `[bola]`: `Bola` (endpoints, thresholds, `check` → hit + **ticket**, `Ticket::refused` for a refused request, `Ticket::settle` with the upstream's answer, the `classification_label` hook), `names.rs` (resource namespaces: which resource an endpoint and an id in an answer name), `learn/` (ids and owner fields read from 2xx JSON answers as they stream out: `Tee`, under a global byte budget), `store/` (`BolaState`: per-user owned-object Bloom filters keyed by namespace, windows, sharers, endpoint baselines; one lock), `persist/` (the `.bola` state file, streamed both ways) |
| `identity/` | `[identity]`: `Identity` (token source, keys, verification cache, `User` = 64-bit hash of issuer and user claim, plus the issuer-bound `Claim` for `[bola]` when tokens come from one issuer), `jwt/` (strict compact-JWS verification: the key decides the algorithm, claims before signatures), `keys.rs` (PEM and JWKS loading, a minimal DER reader) |
| `geo.rs` | IP-to-country CSV (`GeoDb`, binary search over ranges) and `[geo]` country policy |
| `challenge/` | `Challenger`: issues and verifies proof-of-work, signs and checks clearance cookies, renders `page.html` |
| `intel/store/` | `IntelStore`: ban / challenge entries per IP or CIDR from any source |
| `intel/crowdsec/` | CrowdSec LAPI stream bouncer |
| `intel/feeds.rs` | Tails Suricata EVE and Wazuh alert files |
| `intel/tasks.rs` | `IntelTasks`: the running CrowdSec and feed tasks, restarted on reload when their config changes |
| `hardening/headers.rs` | Security headers added to responses, fingerprinting headers removed |
| `proxy/authz.rs` | `[authz]`: rewriting a check into the request it asks about (`X-Original-*`, `path_prefix`), the answer's status and headers; `server::serve_authz_until` is its listener |
| `tls/mod.rs`, `tls/ja4.rs` | `[tls]`: the rustls server config (certificates read on compile), reading the ClientHello before the handshake and replaying it (`Prefixed`), the JA4 fingerprint (`Fingerprint`, in each request's extensions) |
| `proxy/tunnel.rs` | `[websocket]`: recognising a handshake, the allowed paths, the upgrade headers towards the app, and the tunnel (`copy_bidirectional` between the two upgraded connections) |
| `policy/sessions/` | `[sessions]`: `Sessions` (stage times per IP and account session, learned), `Keys`, `Evidence`, `record` (the ordered chain decides), `blocked` (accounts a decision blocked), `recon_path` |
| `hardening/exploit/` | `[exploit_detection]`: exploit output signatures, `Seen` (what the WAF saw in every value: the probe, the mentions), `Watch` (per request), `Baselines` (clean answers per route, learned), `judge` / `learn` |
| `hardening/leaks.rs` | Response signatures: SQL / PHP / Java / Python / .NET / Node errors, directory listings, private keys, AWS keys |
| `hardening/decoys/` | Puts the decoys into HTML pages (a small tokenizer that never inserts into comments, tags or raw text) and robots.txt; buffers at most `max_body_bytes` for one second |
| `hardening/classify/` | Sensitive data: `Class` (email < phone < iban < secret < national_id < card), recognisers by look and field name (Luhn and scheme, IBAN mod 97 whatever the name, secret formats shared with `leaks.rs`, entropy under credential names), `classify_json` for sampled responses, `Classifier` / `Sample` / `Tee` (1 in `classify_one_in` responses copied as they stream, classified on a blocking thread, ≤ 64 at a time), and the decision-log masks (`mask_url`, `mask_evidence`, `mask_text`) |
| `observability/metrics/` | Prometheus text exposition (atomics plus small mutex maps) |
| `observability/eventlog.rs` | Async JSON-lines writer (bounded channel → file) |
| `observability/inventory/` | API inventory (`Inventory`): confirmed routes and routes on probation (both LRU), per route the request, block, served and status counts, parameters with counts per inferred type, credential kinds, labels, the use of the spec's operations; confirmation (documented, or evidence from `confirm_clients` clients or days), shadow / change alerts (`observe`), zombie alerts (`zombies`), trusted uses (`mark_used`), the alert-line budget, export of the confirmed routes and capped restore for persistence; `route_of` / `sensitivity_of` |
| `observability/template.rs` | When a path segment or a name is a value: generated tokens (`generated`), short ids (`short_id`), and the per-parent collapsing of literal segments into `{param}` (`Collapse`, learned from confirmed routes) |
| `observability/discovery/` | API discovery on the request path (`record`): the discovery template, what counts as evidence of an endpoint (clean, not a scanner probe, 2xx / 304) and as a use, the client key, parameter extraction and type inference (values are never kept), credential kinds; trusted requests (`record_trusted`); the zombie check (every minute); the `event_type: "api"` log lines (masked with `[log] mask`); the `/inventory` and draft OpenAPI documents |
| `observability/apispec/` | `[api] spec`: the subset of OpenAPI 3.x / Swagger 2.0 discovery needs (operations, base paths, typed path templates, declared query parameters and body fields, local `$ref`s), from JSON or YAML (`yaml-rust2` events, alias expansion and anchored copies bounded); matching a template to its operation (linear in the template's length, at most 512 bytes) |
| `observability/jsonwalk.rs` | A bounded JSON walker that never builds a tree and tolerates a body cut at an inspection cap: each value with its path (`user.email`, `items[].sku`) |
| `ipnet.rs` | `Cidr` parsing and matching, IPv4-mapped IPv6 normalisation |

## Process and tasks

```
main ─► GatewayConfig::load ─► validate
     └► run ─► bind listen + admin_listen ─► run_until(…, shutdown::signal())
            ├► build_state            Compiled::compile (rules / limits / operations, GeoDb, Challenger),
            │                         load guard.toml + model, build Inspector, HTTP client
            ├► persistence::start     [persistence]: restore the state files (spawn_blocking),
            │                         then save every interval_secs (spawn_blocking)
            ├► start_background
            │    ├─ crowdsec::run       every poll_secs: GET /v1/decisions/stream (startup=true first)
            │    ├─ feeds::run ×N       every 1 s: read new lines of each alert file (≤ 8 MiB per read)
            │    ├─ intel sweeper       every 30 s: drop expired entries
            │    └─ zombie check        every 60 s: documented operations unused for api.zombie_after_days
            ├► serve_admin            /metrics /healthz /summary /analytics /events /inventory(/openapi.json) /bans /bans/unban, the console (/ui)
            ├► EventLog writer        (spawned by build_state when log.decisions is set)
            ├► watch_sighup           (Unix) SIGHUP → spawn_blocking(reload_from_path)
            └► serve_until (accept loop) ──► one task per connection ──► hyper http1 ──► proxy::handle
     until SIGTERM / SIGINT ─► shutdown::finish
            ├► Drain: both accept loops return (listeners closed, new connections refused);
            │         every connection gets hyper's graceful_shutdown (idle keep-alive: closed
            │         at once; a request in progress: answered, then closed)
            ├► after limits.shutdown_grace_secs (default 7): connections still open are dropped
            ├► EventLog::flush        queued lines written (until the deadline, at least 1 s)
            └► Saver::finish          last state save, under the reload lock, after the
                                      CrowdSec and feed tasks are stopped
```

**State files** (`persistence/`). `path` is one JSON object: `format` (1),
`saved_at`, `challenge_secret` (hex, only a generated key and only when challenges
are enabled or `[deception]` derives its decoys from it), `intel` (every live entry:
`target`, `action`, `source`, `reason`, `expires` as Unix time) and, with `[deception]`,
`decoy_marks` (`kind`: `subnet` / `fingerprint` / `account`, `target`: the network or
the 64-bit hashes, `by`: the client whose touch left it, `expires`; absent when empty, so
older files load). `<path>.engine` is the `pattern_guard::Snapshot` (see
[engine.md](engine.md#snapshots)). They are separate files rather than one object, so
that a bad engine part (a corrupt float, a struct whose shape changed) can't make the
reputation fail to parse, and each is streamed with `serde_json::from_reader` (peak memory
about the parsed engine state, not a copy of the file). A save copies the engine in
chunks, exports the store `SWEEP_BATCH` entries per read lock (`IntelStore::export`),
streams each JSON into `<file>.tmp` (0600), fsyncs, renames and fsyncs the directory;
any failure removes the temporary file. On load an entry's time left is
`(expires − saved_at) − max(0, now − saved_at)`, capped by its source
(`source_limit`), and entries of sources the config doesn't produce are dropped; decoy
marks get at most what a gateway ban can last and only the kinds `[deception]` uses. The load
runs before `start_background`, so CrowdSec's startup pull (`clear_source("crowdsec")`)
replaces what was restored. The challenge key is a `OnceLock` in `Challenger`, generated
on first use unless the load supplied one first; `with_key_of` carries it into the next
`Compiled` on a reload. The periodic saver re-reads `interval_secs` every second; the last
save takes `reload_lock` and calls `IntelTasks::stop`.

`serve` (used by the tests) is `serve_until` with a token that never fires. A connection
task holds a `Token` (a `watch::Receiver`); the `Drain` waits for `Sender::closed()`, so
it knows when the last connection is gone without counting. The grace period is read from
the config current when the shutdown starts, so it follows reloads.

**Reload** (`reload/`): `reload` / `reload_from_path` run under one lock, so reloads never
interleave. They set the restart-only keys (`RESTART_ONLY`) back to their running values,
then read the CrowdSec key, load the engine config, and build a whole new `Compiled`
(carrying the `Challenger` key over when `challenge.secret` is unchanged). The last
fallible step is `Guard::reload`, which validates and swaps the engine's config and model
by itself. Only then is the snapshot swapped (`State::replace_compiled`). After the swap,
`Buckets::forget_removed` and `OperationCaches::forget_removed` drop the entries of
definitions that are gone (a scan only when one was removed), and `IntelTasks::update`
restarts the CrowdSec or feed tasks whose config changed. A stopped bouncer's decisions are
cleared once its aborted task has ended, and a new bouncer starts only after the one it
replaces has ended. An error at any step leaves everything as it was. `Compiled::compile`
runs `GatewayConfig::validate` itself, so a config built in code is checked like a loaded
one.

`--check` runs `build_state` with the decision log disabled, so validating a config never
creates files. Every config error (bad regex, bad CIDR, missing GeoDb for country rules,
CrowdSec without a key) is found at startup, never at request time.

## Connection layer (`server::serve`)

- **Per-IP connection cap** (`limits.max_connections_per_ip`, default 256) on the *peer*
  address. Trusted proxies are exempt, because every client arrives through them. The count is held by
  a `Slot` (RAII) in `Runtime.conns: Mutex<HashMap<IpAddr, u32>>`. Over the cap,
  the socket is dropped without a response.
- **Header read timeout** (`limits.header_read_timeout_secs`, default 10) against
  slowloris. Keep-alive is on.
- Accept errors are logged and retried after 50 ms. The loop never exits on its own.

## The request pipeline (`proxy::handle`, `pipeline::decide`)

The stages below are in code order.

| # | Stage | Detail |
|---|---|---|
| 1 | Request id | `hex(unix_secs)-hex(counter)`. Returned on block pages and forwarded as `x-pattern-guard-request-id` |
| 2 | Client IP | `client_ip`: the peer, or, when the peer is in `trusted_proxies`, the right-most entry in `client_ip.header` that is not itself trusted, reading every line of the header in order. An unparsable entry, or a chain of trusted entries only, falls back to the peer |
| 3 | Verify path | A request to `/.pattern-guard/verify?...` (any method) goes to `verify` **before anything else**: no body read, no layers, not even the deny list. A clearance never lifts a Block, so a banned client gains nothing here |
| 4 | Body | `server::read_body`, frame by frame, up to `max_body_bytes` (default 10 MiB): a `Content-Length` over it → **413** up front; less than `body_min_bytes_per_sec` × `body_read_timeout_secs` per period (30 KiB per 30 s by default) → **408**; over the global `max_buffered_body_bytes` budget (256 MiB, reserved as frames arrive, released when the request ends) → **503** + `Retry-After`; broken framing or a disconnect → **400**. Requests in flight per resolved client IP are capped first (`max_requests_in_flight_per_ip`, 256 → **429**, allow list exempt) |
| 5 | Allow list | `access.allow` → forward immediately: no ML, WAF, operations or logging |
| 6 | Rules | Country lookup (if a GeoDb is loaded), then `rules.evaluate`. The first terminal rule wins, `log` rules accumulate, `skip_waf` sets a flag. A terminal `allow` → forward immediately |
| 7 | Gatekeeper checks | `identity.user` (a verified JWT names the user; anything else, nobody), `rate_limits.check`, `operations.check` (returns a hit and a **ticket**), `bola.check` (a verified user on a `[bola]` endpoint: hit and ticket), `protocol.check`, `bans.trap`. A trap hit calls `bans.ban_now` straight away, unless `made_for_a_page` says a browser made it for a page or a previewer fetched it (then it is only logged). `deception::check` looks up the marks of earlier decoy touches (subnet, fingerprint, account) and whether this request touches a decoy (the key in headers always; in the target and body, and the honeypot field, only where payloads are inspected: not on `exclude_paths` or `skip_waf`). A touch a browser made for a page or a previewer fetched (`policy::browser::made_for_a_page`: Fetch Metadata, `Origin`, a subresource `Accept`, a foreign `Referer`, an old Safari, a previewer's user agent) is only logged; any other calls `bans.ban_now` and marks the subnet, fingerprint and accounts (header tokens; cookie and Basic sessions only when the key came in a request header) |
| 8 | Behavioural ML | `guard.assess(event)` with actor `ip:<addr>` (`user:<hash>` with `identity.engine_actor`), method, path + query, server time, IP, UA and fingerprint header. **This runs on every request from here on**, including ones blocked below |
| 9 | WAF | Unless `waf.enabled = false`, a `skip_waf` rule, or an `exclude_paths` prefix: `waf.inspect_excluding(.., cfg.waf.inspect_limits(), exclusions, ..)` (`proxy/payload.rs`) over path, query, headers, cookies and the whole body. The inspector keeps to `inspect_body_bytes` (128 KiB by default since 2026-12-09) of parameters (multipart fields and names count, file content doesn't; text files have their own budget, `inspect_file_bytes`, 64 KiB) and flags the rest as `inspection_limit` (7) unless `flag_oversize = false`; a file body (binary, plain text, CSV) past it is not flagged. The limits come from the current config, so they change on a reload. Findings below `log_score` (4) or on an `exclude_params` name are dropped. With `[waf.near_duplicate]` (default on) it passes an observer: every value (with its score, even below `min_score`) goes to a `Matcher` holding the client's remembered fingerprints; the usual client has none, so a clean value costs one branch |
| 10 | Reputation | `intel.lookup(ip)` (the strongest live entry) and `access.deny` |
| 11 | Fuse | See [Fusion](#fusion) |
| 12 | Adjust | Challenge with `challenge.enabled = false` → Block. The engine's own Challenge never gets here: `Verdict::raise_behaviour` already raised it as what the route's clients can answer (see [Fusion](#fusion)). A valid clearance cookie turns Challenge or Delay (never Block) into Allow |
| 13 | Account | Metrics (`requests`, per-action counters, `blocked_by{layer}`, `would_mitigate`; an unsure engine forwarded on an app or server route counts as `warn`). A Block or Challenge (in either mode) keeps the request's `[bola]` window out of the endpoint's baseline (`bola_ticket.refused`). An enforced Block not caused by `reputation`, `trap`, `bola`, `session`, `crawler` or `api` (`Layer::counts_towards_bans`), nor by the WAF for `inspection_limit` alone, counts towards an escalating ban (`bans.record_block`); one that isn't enforced (detect mode, a layer in `detect_layers`) counts apart towards the ban it would make (`bans.would_ban`, noted `would ban for <n>s`) |
| 14 | Enforce | Prevent mode only. See [Enforcement](#enforcement) |
| 15 | Forward | `forward` (see [Forwarding](#forwarding-proxyforward)) |
| 16 | Settle (`settle.rs`) | `tickets.op.complete(status)`, `tickets.bola.settle(status, response)` (counts 403 / 404, records sharers, learns ids from the `Location` of a 201 and wraps a 2xx JSON body to read its ids as it streams, unless the request was for someone else's object or flagged), `guard.observe_response(status)`, `discovery::record` (inventory; the spec match outside the lock; confirmation, parameters and shadow / change alert lines only from evidence: a clean request that isn't a probe, answered 2xx / 304), decision log. The allow list and `allow` rules forward at step 2 and only mark a documented operation as used (`record_trusted`) |

A request is logged when it was mitigated or would have been, had WAF findings, matched a
`log` rule, touched a decoy or a trap, raised a `[bola]` signal, leaked data, was forwarded
although the engine was unsure (an app or server route), or when `log.include_allowed` is on.

### Fusion

Fusion lives in `proxy/verdict/` (`Action`, `Layer`, `Signal`, `Respond`, `Verdict`, with
unit tests for every rule). Each layer that fires calls `verdict.raise(Signal::new(action, layer,
reason))`, optionally with `.respond(...)` to say how an enforced block answers. The highest action
wins. On a tie, the **first** layer raised keeps the attribution, because `raise` only replaces on a strictly
higher action. Every reason is kept in the log, whichever layer won. The raise order, which is
therefore the tie-break order, is:

| Order | Layer | Can raise | Reason format |
|---|---|---|---|
| 1 | `deny_list` | Block | `deny_list` |
| 2 | `protocol` | Block | `protocol:<reason>` |
| 3 | `trap` | Block, Allow (log) | `trap:<prefix>`, `trap:decoy:<kind>`; `trap-log:<prefix> (<why>)` and `trap-log:decoy:<kind> (<why>)` for a hit a browser made for a page |
| 4 | `rule` (terminal) | Block, Challenge, Delay | `rule:<name>` |
| 5 | `geo` | Block, Challenge | `geo:<CC>` |
| 6 | `rate_limit` | Block, Challenge, Delay | `rate_limit:<name>` |
| 7 | `operation` | Block, Challenge, Delay, Allow (log) | `operation:<name>:<kind> account=<hash>` |
| 8 | `rule` (log) | Allow | `rule-log:<name>` |
| 9 | `challenge_list` | Challenge | `challenge_list` |
| 10 | `reputation` | Block (ban), Challenge | `<source>: <reason>`; decoy marks after it: `gateway:decoy: account=<hash>` (Block), `gateway:decoy: subnet <net>` / `fingerprint` (Challenge) |
| 10b | `session` | Block | `session:account blocked after <chain>`: the request's account (`[sessions]`) a decision blocked |
| 11 | `waf` | Block when top score ≥ `block_score` (7); then, from `near_duplicate::apply`, Block for a near-duplicate of a payload this client had blocked (suspicious, same class) or for the `ban_after`-th other one | `waf:<class> at <location> (score N)`, `waf:near_duplicate at <location> (…)` |
| 11b | `crawler` | Challenge (`fake_action`, the default) or Block; with `fake_action = "log"` only a note | `crawler:<name> claimed from outside its published ranges` (`[verified_bots]`) |
| 12 | `behaviour` | Block, Challenge (a browser route with the challenge enabled), Delay, Allow (log) | `ml:<reason>,<reason>,…`; after an eased challenge `unsure:delayed (challenge disabled)` or `unsure:not-challenged (<kind> route)`; skipped for a verified crawler (a note instead) |
| 12b | `api` | Block (status 400) with `[api] enforce = "block"`; with `log` only a note | `api:undocumented <METHOD> <path> (not in the OpenAPI spec)`, `api:undeclared <param> on <METHOD> <path> (…)` (`[api] enforce`, under `enforce_paths`) |
| 13 | `bola` | Block, Challenge, Allow (log, the default) | `bola:<endpoint>:<signal>+<signal> user=<hash> object=<hash>` |
| 14 | `session` | Block (`action = "block"`, prevent mode), Allow (logged) | `session:<stage>><stage>><stage> (<why>, …)`: this request completed the session's chain (`[sessions]`); also recorded after the answer (404, exploit, another user's object), banning for the requests that follow |

The engine's `Warn` maps to Allow. The `data_leak` and `exploit` layers are raised later, on the response (`forward::ResponseFlag`).

The engine's `Challenge` means it is unsure (evidence it can't block on). It is raised by
`Verdict::raise_behaviour`, the only place it is changed, with the route's client kind
(`[clients]`, `policy/clients.rs`, asked only then): on a `browser` route it stays a
Challenge, or becomes a Delay with the challenge disabled; on an `app` or `server` route it
becomes an Allow that is logged (`Unsure::Forwarded`). So it never becomes a Block, and
detect mode, `[authz]`, WebSocket handshakes and the enforcement all read the same action.
Every other layer's Challenge is untouched and still becomes a Block with the challenge
disabled. An eased challenge still counts as the engine's suspicion for
`[exploit_detection]`, as a challenge lifted by a clearance does.

### Enforcement

| Action | Prevent mode | ML feedback |
|---|---|---|
| **Block** | `blocking::answer`. Standard: status from the winning layer: `rate_limit` → **429** + `Retry-After`; `protocol` → 405 / 414 / 431 / 400 / 403; `operation` → its status (429 + `Retry-After`, 409 replay, 403 source / account); anything else → **403** block page (HTML or JSON by `Accept`). Other `[block_response]` modes (unless the layer is in `standard_layers`): uniform 403, tarpit, fake 200, shadow sandbox | `observe_response(status)` with the decided status, whatever was sent |
| **Challenge** | **403** with the proof-of-work page for browsers (`Accept: text/html`). After a `GET` it redirects back; a same-origin URL-encoded form `POST` (≤ 16 KiB, ≤ 200 fields) is sent again once solved; any other browser `POST` returns to its form page (same-origin `Referer`) or `/`. Other clients get JSON `{"error":"challenge_required"}` | *none*: deliberately neutral |
| **Delay** | Sleep `min(engine delay, delay_max_secs)` for the engine's Delay and an unsure verdict delayed instead of challenged, `delay_max_secs` for another layer's, then forward | the upstream status |
| **Allow** | Forward | the upstream status |

**`detect_layers`** (prevent mode): the listed layers' signals are fused apart
(`Verdict::watching`); `Verdict::decide` enforces the other layers' decision and logs a
watched-only one as detect mode does. Every enforcement gate is `Compiled::enforces(layer)`.

**Detect mode** computes everything, logs `would-mitigate`, and forwards every request that
reaches the fuse. Not every request does: the answers of steps 3–4 (the verify path, 413,
408, 503, 400, the in-flight 429), a WebSocket upgrade over `max_tunnels` (503) and the
connection caps in `server/` don't look at the mode.
Side effects that remain in detect mode: trap hits and decoy touches (not the logged ones a
browser made) still create ban entries and marks through `bans.ban_now`, which also ignores
`[bans] enabled` (they appear in `/bans` and as `reputation` reasons, but are not enforced);
forwarding still rewrites headers (`[response_headers]`, `forward_scores`, the client-IP
headers) and `[deception]` still injects decoys. Repeat-offender bans are only counted and
noted (`would ban for <n>s`); leak and exploit blocking happen only in prevent mode. The
user-facing list is in [gateway/decisions.md](../gateway/decisions.md#what-detect-mode-still-does).

### Forwarding (`proxy/forward/`)

Request to the upstream:
1. URI rebuilt from `upstream` + the original path and query. A bad target → 400.
2. Hop-by-hop headers removed (`Connection`, plus every header that `Connection` lists, `TE`, `Upgrade`, …).
3. Every incoming `x-pattern-guard-*` header removed, so clients can't forge scores.
4. `X-Forwarded-For` rebuilt from the resolved client, never appended to what the client sent: `<client>` for a direct client, `<client>, <trusted hops…>, <peer>` behind trusted proxies. A non-XFF `client_ip.header` (e.g. `CF-Connecting-IP`) is set to the client. `X-Real-IP` set. `Host` rewritten
   to the upstream unless `preserve_host`.
5. With `forward_scores`: `x-pattern-guard-request-id`, `-bot-score`, `-risk`.
6. Pooled hyper client (idle timeout 60 s), `upstream_timeout_secs` (default 30). On timeout → **504**,
   on error → **502**, and `upstream_errors` is counted.

Response from the upstream:
1. Hop-by-hop headers removed. Security headers applied (`hardening/headers.rs`).
2. Leak inspection, if enabled and the response is uncompressed text of a configured content
   type. Up to `max_bytes` is buffered and scanned with a `RegexSet`. In prevent mode with
   `action = "block"`, the response is replaced by a neutral **500** page. Otherwise the buffered
   prefix is re-joined with the rest of the stream (`Rejoin`), so large responses still stream.
3. Classification (`[api] classify_one_in`, decided before the request is sent, only for
   requests the inventory records): an uncompressed JSON response's first `max_bytes` are
   copied as they stream past (`Tee`, or the prefix leak inspection buffered) and walked on
   a blocking thread (`classify_json`); the route's labels (`Inventory::label`) gain every
   class found. At most 64 responses are in progress; others are not sampled.
4. Decoys (`[deception]`), after leak inspection: a `200 text/html` page that is uncompressed,
   UTF-8 and complete within `max_body_bytes` and one second gets the hidden link, the comment
   and the honeypot fields (`hardening::decoys::inject`), with `Content-Length` fixed; `GET
   /robots.txt` (requested from the upstream without `Accept-Encoding`) gets the
   `Disallow:` lines, or a minimal file on a 404. Anything else streams on unchanged.

## Threat intelligence (`intel/`)

```
CrowdSec LAPI ──stream──┐
Suricata EVE  ──tail────┼──► IntelStore ◄── bans (source "gateway:ban")
Wazuh alerts  ──tail────┘     │
                              └── lookup(ip) per request: strongest live entry (Ban > Challenge)
```

- **Model.** Single IPs and IPv6 /64s are O(1) map lookups; other ranges live in a list that
  is **scanned linearly** on every lookup. Each entry has `source`, `reason`, `action` and an
  optional expiry. Adding an entry replaces the same source's entry for that IP or range, so
  sources never overwrite each other.
- **Bounded per source.** `gateway:ban` holds at most `limits.max_bans` (100 000) entries,
  every other source (each CrowdSec origin, Suricata, Wazuh) `max_intel_entries_per_source`
  (500 000). Over its cap a source evicts its own entry closest to expiry (never-expiring
  ones last), so a flood of bans can't push out CrowdSec decisions, or the reverse. Each
  source keeps an expiry index: eviction and `sweep()` (batches of 4 096, lock released in
  between) touch only what they remove; `len()` is an atomic counter.
- **CrowdSec.** The first poll uses `startup=true` and replaces all `crowdsec*` entries. Later
  polls apply `new` and `deleted` decisions. `ban` → Ban, `captcha` → Challenge. Durations
  use Go syntax (`4h0m0s`), capped at a year. `crowdsec_ok` in metrics reflects the last poll.
- **Feeds.** The tailer starts at the end of the file (no history replay), copes with rotation and truncation,
  and keeps partial lines between reads. Suricata: `event_type = alert`, `severity ≤
  min_severity` (default 2), attacker = `dest_ip` for `to_client` traffic. Every hit becomes an
  entry expiring after `block_secs`.
- **Bans** are intel entries with source `gateway:ban`. Once 16 addresses of one IPv6 /64
  are banned they become one /64 ban (IPv4 is never merged, because of CGNAT). `/bans` lists
  them soonest-expiring first, merged ones as `prefix/64`, and `POST /bans/unban?ip=` removes
  them. Escalation: `ban_secs × escalation^previous_bans`, capped at
  `max_ban_secs`. Offender history is kept in an LRU of 100 000 IPs.

## Proof-of-work challenge (`challenge/`)

```
gateway                                         browser
  │  403 page: nonce, expires(+300 s), difficulty, sig = HMAC(k, "c|ip|nonce|expires|difficulty")
  │ ─────────────────────────────────────────────►
  │                       find counter: SHA-256("nonce:counter") has ≥ difficulty leading zero bits
  │  GET /.pattern-guard/verify?n=&e=&d=&s=&c=&r=
  │ ◄─────────────────────────────────────────────
  │  check: not expired, d ≥ configured, sig valid for this IP, hash meets difficulty
  │  302 Location: safe_return(r)
  │  Set-Cookie: pg_clearance=<exp>.<HMAC(k, "k|ip|exp")>; HttpOnly; SameSite=Lax; Max-Age=ttl
  │ ─────────────────────────────────────────────►
```

- The key comes from `challenge.secret` (≥ 32 hex characters), or is random per process. With a random
  key, clearances aren't valid across instances, and survive a restart only with
  `[persistence]` (the generated key is saved; a configured one never is).
- `safe_return` accepts only same-site relative paths (no `//`, `/\` or CR/LF). On the
  page, the path is a JSON string with `<`, `>` and `&` escaped.
- **Form re-submission.** For a challenged browser form `POST`, the page holds the fields as
  hidden inputs (HTML-escaped; inserted after every other placeholder, so text such as
  `__RETURN__` in a field is never substituted). Once solved it fetches
  `/.pattern-guard/verify?…&j=1` (204 + `Set-Cookie`, no redirect) and submits the form.
  Only for requests the browser marks same-origin (`Sec-Fetch-Site: same-origin`, else
  `Origin`, else `Referer` matching `Host`): re-sending a cross-site POST from this origin
  would make it same-site and defeat `SameSite` cookies and `Origin` checks (CSRF).
- Stateless: nothing is stored per challenge. Replaying a solved challenge within its
  5-minute TTL just issues another cookie for the same IP.

## Business operations and logins (`policy/operations/`)

`operations.check` runs before the upstream is called and returns `(Option<OpHit>,
Ticket)`. The ticket carries what can only be settled once the upstream's status is known:

| Check | Kind | Status | Settled by the ticket |
|---|---|---|---|
| Source not in `allowed_ips` | `source_not_allowed` | 403 | — |
| `require_account` without the identifier | `account_missing` | 403 | — |
| Account token bucket empty | `account_limit` | 429 + Retry-After | the token is reserved now; given back if the request is never forwarded or the upstream answers 401 / 403 |
| `unique` value already used or in flight | `replay` | 409 | marked in flight now; **kept** after a 2xx, **released** otherwise; released on `Drop` if never forwarded |
| Account over `max_failures` | `account_locked` | 429 + Retry-After (rest of the window) | failure statuses count per account; a 2xx resets it |
| IP over `max_accounts_per_ip` failing accounts | `credential_stuffing` | 429 + Retry-After | failing accounts per IP within `window_secs`; an account already tried is still allowed |

Identifiers (`header:`, `cookie:`, `query:`, `form:`, `json:<dotted.path>`) are hashed
with SHA-256, keeping 64 bits. Caches hold at most 200 000 entries, and 256 accounts per IP.

## Shared state and concurrency

`State` is built once and shared as `Arc<State>`. It has three parts:

- `compiled: RwLock<Arc<Compiled>>`: everything built from the config (the `GatewayConfig`
  itself, rules, rate-limit and operation definitions, the ban and trap policy, protocol,
  access lists, geo database and policy, security headers, leak signatures, upstream, the
  `Challenger`). `server/` takes a snapshot when a request head arrives
  (`State::compiled()`: a read lock and an `Arc` clone) for the admission check and the
  body-read limits. Once the body is in, `proxy::handle` takes the current snapshot and keeps
  it for the decision, the forward and the log, so these never see two configs, and a slow
  upload can't hold on to a config that a reload replaced. Each accepted connection takes a
  snapshot too, for its connection-level limits.
- `learned`: what is learned from traffic. The behavioural `Guard`, the `IntelStore`,
  ban `Offenders`, rate-limit `Buckets`, `OperationCaches` (with the login counters), the
  `Inventory`, `BolaState` (`[bola]`), the `NearDuplicates` fingerprints, the exploit
  `Baselines` and the `Sessions`. Entries of rate limits, operations and logins are keyed by the definition's
  name (`policy::definition_ids`), not its position in the config.
- `runtime`: the WAF `Inspector` (config-independent and expensive to build), the upstream
  HTTP client, `Metrics`, the decision log, the connection and in-flight counts, the request
  counter and the console throttle.

A request that reaches the fuse takes these locks:

| State | Type | Taken per request | Notes |
|---|---|---|---|
| `compiled` | `RwLock<Arc<Compiled>>` | 1 read (clone the `Arc`) | written only by a reload |
| engine settings | `RwLock<Arc<Settings>>` inside `Guard` | 1 read each in `assess` and `observe_response` | the config and model; written only by `Guard::reload` |
| `learned.guard` (engine) | one `Mutex` inside `Guard` | 2× (`assess`, `observe_response`) | **the main serialisation point**; ~2 µs held |
| `learned.rate_buckets` | `Mutex<LruCache>` (200 000) | 1× if any limit is configured | all limits are checked under one lock |
| `learned.operations` | several `Mutex<LruCache>` | only on matching routes | settled again in `Ticket::complete` |
| `learned.offenders` | `Mutex<LruCache>` (100 000) | on a Block: enforced ones in `recent`, unenforced ones (detect mode, `detect_layers`) in `would_recent` | |
| `learned.decoy_marks` | one `Mutex` over three `LruCache`s (100 000 each) | 1× with `[deception]` (2× when an account is marked, 3× on a touch) | |
| `learned.bola` | one `Mutex` (owned sets, windows, sharers, baselines) | verified users only: 1× on a `[bola]` endpoint, 1× more when the answer is settled, 1× per 2xx JSON answer read for ids | a few lookups held; the JSON is parsed outside the lock |
| `learned.near_duplicates` | `Mutex<LruCache>` (`max_clients`, 10 000) | 1× (copy the client's fingerprints and last values), again when a value was blocked or counted, or a client with blocks sent a parameter (its last value, for typing) | matching runs outside the lock |
| `learned.exploit` | `Mutex<LruCache>` (`max_routes`, 10 000) | with `[exploit_detection]`: 1× per forwarded answer (learn a clean one, or read the route for a probe) | the answer is scanned outside the lock |
| `learned.sessions` | `Mutex<LruCache>` (`max_sessions`, 100 000) | with `[sessions]`: 1× for an account block, 1× for the request's evidence, 1× for the answer's | |
| `intel` | `RwLock` | 1 read | single IPs and /64s are map lookups; other ranges a linear scan |
| `in_flight` | `Mutex<HashMap>` | per request (enter and leave) | requests in flight per resolved client IP |
| `conns` | `Mutex<HashMap>` | per connection, not per request | |
| `inventory` | `Mutex<{LruCache, LruCache, Collapse, LruCache, LruCache}>` (≤ 10 000 confirmed and 10 000 probation routes, ≤ 100 000 parameters, 4 096 collapser parents, 4 096 cached spec matches, 1 024 pending labels) | 2–3× (cached match, template, then the record) | a path's spec match is cached per spec id and computed outside the lock; `/inventory`, the draft and saves copy 256 routes per hold |
| `metrics` | atomics + 3 small `Mutex<HashMap>` | WAF classes, `blocked_by`, feeds | |
| decision log | `mpsc` (10 000 lines) + a byte budget (`decision_log_queue_bytes`, 16 MiB) | `try_send`, never blocks | lines are dropped (and counted) if the writer falls behind; client values truncated, ≤ 16 findings per line |
| `waf` (`Inspector`) | immutable | none | the `RegexSet` lazy DFA cache is per thread |

Runtime: tokio multi-threaded, hyper 1 server (HTTP/1.1; HTTP/2 too with `[tls]`) and
pooled client (HTTP/1.1; HTTP/2 offered to an `https://` upstream with `upstream_http2`). WAF inspection
cost ~17–20 µs per typical request when measured in November 2026 (not re-measured as an absolute
figure since; the IIS 4/5 reading of 2026-12-09 added 0.9 % to a typical GET). The whole gateway was
measured at ~28 000 requests per second, p99 ≈ 3.4 ms, on 4 vCPUs shared with the client and the
upstream (`examples/loadtest.rs`), before the 2026-11 fixes; it has not been re-measured since.

## Observability

**Decision log** (`log.decisions`, JSON lines, EVE/ECS-like):

```json
{"timestamp":"…","event_type":"alert","src_ip":"…","srcip":"…","peer_ip":"…",
 "http":{"hostname":"…","url":"/login?…","http_method":"POST","http_user_agent":"…","status":403},
 "pattern_guard":{"request_id":"…","action":"block","layer":"waf","enforced":true,"mode":"prevent",
   "risk":0.12,"bot_score":87,"reasons":["waf:sqli at query:id (score 9.0)"],
   "waf":[{"class":"sqli","score":9.0,"location":"query:id","indicators":["…"],"sample":"…"}],
   "country":null,"reputation":null,"response_mode":"standard"}}
```

`event_type` is `alert` when the request was mitigated or had findings, and `http` otherwise.
With `log.mask` (default), card numbers, IBANs, e-mail addresses, secrets, national ids and
phone numbers in `http.url`, `http_user_agent`, WAF `location` / `sample` and `reasons` are
masked before they are truncated (`hardening/classify/`); a masked URL value is
percent-encoded again, so the URL keeps its structure, and the digits at the end of a WAF
sample the WAF cut (`waf::SAMPLE_BYTES`) are masked. `src_ip` and
`srcip` are both present for Suricata-style and Wazuh-style consumers. These fields are a
public contract. `pattern_guard.response_mode` (`standard`, `uniform`, `tarpit`,
`fake_success`, `shadow`) is present only for an enforced block, and `waf_omitted` only when
findings were left out; `http.status` is always the decided status, not what a
`[block_response]` mode sent.

**Metrics** (`/metrics`): per-action counters, `would_mitigate`, challenges passed and failed,
upstream errors, bodies too large, rejected connections, CrowdSec health, WAF hits per class, blocks per
layer, feed hits, intel entries, the summed decision time, requests rejected by reason
(`body_timeout`, `body_budget`, `in_flight_per_ip`), buffered body bytes, dropped decision-log
lines, evicted intel entries, and config reloads by result (`ok`, `error`).

**Inventory** (`/inventory`): one entry per `METHOD /template` (at most 10 000 confirmed and
10 000 on probation): confirmed or not, first and last seen, requests, blocked, served, up to
16 status codes, parameters with their type counts, credential kinds, and with `[api] spec`
the route's spec status. `/inventory/openapi.json` is a draft OpenAPI 3.0.3 document of the
confirmed routes the application served.

**API alerts**: shadow, zombie and change alerts are decision-log lines of their own,
`event_type: "api"` with a `pattern_guard.api` object (no URL, no values, no `action` or
`layer`), at most 60 a minute, and `pattern_guard_api_alerts_total{kind}`.

**Console**: at most one mitigation line per second, followed by a count of suppressed lines.

## Admin server

`admin_listen` (default `127.0.0.1:9901`) serves `/metrics`, `/healthz`, `/summary`,
`/analytics`, `/events`, `/inventory`, `/inventory/openapi.json`, `/bans`, `POST /bans/unban?ip=`
and the console at `/ui` (`/` redirects there). Authentication is optional: `[admin] token_env`
sets a bearer token for all of it but `/healthz` and the console's files (`admin/auth.rs`);
without one the port has **no authentication**. Cross-site browser requests and unknown host
names are refused either way. Bind it to loopback or a private network.

## Failure modes

| Failure | Behaviour |
|---|---|
| Upstream down or slow | 502 / 504, `upstream_errors`; the ML still sees the request |
| Gateway process dies | Traffic stops (fail-closed). Run it under a supervisor with `/healthz` checks |
| Stopped (SIGTERM / SIGINT) | New connections refused at once; requests in progress finish within `limits.shutdown_grace_secs`, the rest are cut; queued decision-log lines are written |
| CrowdSec unreachable | Last known decisions stay until they expire; `crowdsec_ok = 0` |
| Feed file missing or rotated | Retried every second; restarts at offset 0 after a rotation |
| Decision-log disk full or slow | Lines dropped; requests unaffected |
| A lock poisoned by a panic | Recovered (`PoisonError::into_inner`); the request path keeps working |
| Memory pressure from many clients | Every table is capped; the oldest entries are evicted first |
| Restart | Without `[persistence]`: all learned state is lost. With it: engine tables, reputation, decoy marks and a generated clearance key come back as of the last save (the shutdown save after a graceful stop); rate buckets, ban escalation and operation / login caches start empty; the inventory's confirmed routes come back from their own file. A reload (`SIGHUP`) keeps everything |
| Invalid config on reload | Refused as a whole; the running config stays; one stderr line, `pattern_guard_config_reloads_total{result="error"}` |
| State file corrupt or from an incompatible release | One warning per file, kept as `<file>.bad`; only that file's part starts empty, the gateway starts |
| State save fails (disk full, permissions) | One line on stderr, `pattern_guard_state_saves_total{result="error"}`; the previous file stays, no temporary file is left |
