# Layout: files, folders and the 500-line rule

The owner's rule (2026-12-09): **no file over 500 lines** — code, tests and documents. A file
that grows past it is a sign that it holds more than one idea. This page is the design the code
was moved to, by 2026-12-09 evening (no file is over the limit now); [target.md](target.md) records the earlier, larger plan (state split,
pipeline as data), which still holds.

## Rules

1. **One file, one idea.** A file owns one concept: a type and its behaviour, a parser, a
   table of data, a family of related checks. If its doc comment needs "and", it is two files.
2. **A folder is a feature.** When a concept needs more than one file it becomes a folder
   module. Its `mod.rs` is the folder's face: the public types, the public functions, the
   `mod` and `pub use` lines, and the doc comment that explains the feature. Implementation
   goes in the files beside it.
3. **Data apart from logic.** Long constant tables (signatures, word lists, payload lists,
   user agents, paths) live in their own files, next to the code that reads them.
4. **Tests beside the code, split by subject.** A module's unit tests go in
   `<module>/tests.rs`, or in `<module>/tests/<subject>.rs` when they pass 500 lines.
   Integration tests under `crates/*/tests/` become folders: `tests/<area>/main.rs` with one
   file per subject and a shared `harness.rs`.
5. **Dependencies point one way inside a crate:** data and types, then analysis, then
   orchestration. A lower file never imports an upper one.
6. **Moves change nothing else.** A restructure commit only moves code: public paths stay the
   same (re-exported), no behaviour changes, no renames of public items. Behaviour changes
   are separate commits.

## How a move is proven to change nothing

Each restructure is one crate at a time, one commit per file split, and never while another
change is open in that crate. Before the first commit and after the last:

- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`: the same tests, all passing (the count of tests may only grow).
- `scripts/eval_gates.sh` with `METRICS_DIR`: every metrics file byte-identical.
- `oa_replay` on the development half with `--diff`: 0 newly blocked, 0 no longer blocked.
- The public API: `cargo doc` builds, and the crate's dependants compile unchanged.

## The check

`scripts/check_file_lines.sh` fails CI when a tracked file (code, tests, configuration,
documents) is over 500 lines, unless it is listed in `scripts/file-lines-allowlist.txt` with
its size when the rule came in. A listed file may only shrink, and leaves the list once it is
under the limit. New files are never listed. The list held 60 files when the rule came in
and has been empty since the evening of 2026-12-09: any file over 500 lines now fails CI.

## Engine (`crates/engine`)

```
src/
  guard/                    the behavioural guard (was guard.rs, 1 432 lines)
    mod.rs                  Guard: the public API (new, assess, observe_response, reload, snapshot)
    assessment.rs           Reason, Assessment: what a decision says and why
    clock.rs                Clock, unix_secs
    state.rs                State, Settings, Learned, ReloadReport
    scoring.rs              Scored, Strikes, own_model_risk, SHARED_EVIDENCE: how risk is built
    tests/                  assess.rs, snapshot.rs, … (was the two test modules, 756 lines)
  ml/
    features/               streaming features (was features.rs, 945 lines)
      mod.rs                N_FEATURES, FEATURE_NAMES, Features, Prepared, is_failure
      decay.rs              the time constants (TAU_*) and caps
      state.rs              ActorState, ClientState, SubnetState, RouteState, Learned (+ serde)
      engine.rs             FeatureEngine: observe, observe_response, features
      math.rs               effective_span, log_ratio
      tests.rs
  logs/      mod.rs + tests.rs      (was logs.rs, 598)
  config/    mod.rs + tests.rs      (was config.rs, 502)
```

## Tools (`tools/eval`, `tools/redteam`)

```
tools/eval/src/sim/         the traffic simulator (was sim.rs, 1 083 lines)
  mod.rs                    Rec, Profile, Sim, generate, to_event, to_json, EPOCH
  rng.rs                    Rng
  clients.rs                user-agent and client profiles (BROWSERS, CHROME_WIN, …)
  paths.rs                  SCAN_PATHS, SCAN2_PATHS
  scenarios/                benign.rs (shoppers … login_rush), attacks.rs (cred_stuffing …
                            scanner2), apis.rs (direct_logins, app_logins, api_clients)
  quiet_api/                mod.rs + tests.rs (was quiet_api.rs, 671)
tools/redteam/src/
  app/sql/                  the demo shop's SQL engine (was sql.rs, 1 192 lines)
    mod.rs                  Value, SqlError, Rows, query
    lexer.rs                Tok, lex
    parser.rs               Expr, Select, Stmt, Parser
    eval.rs                 Table, Row, eval, func, like, cmp_values
    tests.rs
  app/shell/                the demo shop's shell (was shell.rs, 840): split the same way
  attack/adaptive/          the adaptive attacker (was adaptive.rs, 813 lines)
    mod.rs                  Adaptive, Campaign, Step, the Strategy impl
    payloads.rs             SQLI, XSS, TRAVERSAL, CMDI, PASSWORDS, RECON
    bandit.rs  injection.rs  bola.rs  brute.rs
    tests.rs
  attack/mutate/            mutation operators (was mutate.rs, 824): one file per family
  harness/, bin/discovery/, bin/oa_replay/{tally,client}/: tests out, then split by concern
```

## WAF (`crates/waf`)

The inspector is the WAF's centre and its largest file (`inspect.rs`, 3 096 lines; one
function, `score_window`, is about 340 lines on its own). It splits by the stages a request
goes through: where values are found, how one value is scored, and what clears a look-alike.

```
src/
  inspect/                  the Inspector (was inspect.rs)
    mod.rs                  Inspector, HttpRequest, Inspection, Finding, ValueView; the public
                            entry points (inspect, inspect_with, inspect_observed,
                            inspect_excluding, inspect_value, inspect_value_with)
    limits.rs               InspectLimits, BodyLimit and the budget constants (MAX_VALUES,
                            WINDOW, OVERLAP, SET_BUDGET, MAX_JSON_DEPTH, SAMPLE_BYTES)
    scan.rs                 Scan: one request's budget, exclusions and observer
    request.rs              the request's parts: path, query, headers, cookies
    body/                   mod.rs (inspect_body: what a body is), form.rs, json.rs (walk_json,
                            scan_json_string), xml.rs, multipart.rs, files.rs (file names,
                            text files, binary content)
    value.rs                one value: scan_value, the filtered path, windows
    text.rs                 truncate
    score/                  one window of a value (was score_window): variants.rs (the
                            decodings tried, the readings of a path), matches.rs (the
                            indicators run on them), analysers.rs (word lists and analysers),
                            context.rs (what a location or class changes)
    inert/                  look-alikes that are cleared: script_uris.rs, svg.rs, graphql.rs,
                            tables.rs (is_table_row), paths.rs (path_value, NUL rules)
    session.rs              session_fixation
    tests/                  one file per subject: locations, bodies, xss, graphql, sessions,
                            protocols (crlf, mail, ldap, nosql), scanners, windows
  indicators/               the signatures (was indicators.rs, data only): mod.rs (Indicator,
                            AttackClass, indicators() joining the families), one file per
                            family: sql.rs, nosql.rs, xss.rs, traversal.rs, shell.rs, ssrf.rs,
                            php.rs, java.rs, code.rs, templates.rs, xxe.rs, sessions.rs,
                            scanners.rs, strict.rs (paranoia 2)
  shell/                    (was shell.rs, 1 950): mod.rs (Shell, Found), words.rs (command and
                            file tables), normalize.rs (normalize, strip, substitute,
                            obfuscation), command.rs (Command, command words, fork bombs),
                            glob.rs (glob paths and matching), windows.rs (drive paths,
                            builtins, registry, environment), tests/
  sql/                      (was sql.rs, 1 201): mod.rs (Sql), words.rs (functions, statements,
                            keywords, cast types), tokenize.rs, breakout.rs (quotes, comments,
                            numeric breakouts, prose), tests.rs
  java_serial/              (was java_serial.rs, 1 760): mod.rs (Streams, Verdict, assess),
                            decode.rs, stream.rs (the grammar), gadgets.rs (class families),
                            names.rs (name search, over-long UTF-8), tests/
  multipart/                (was multipart.rs, 832): mod.rs (Part, Parts), parser.rs
                            (delimiters, the iterator), head.rs (part headers, charsets), tests.rs
  decode/                   (was decode.rs): mod.rs (decode, decode_iis), escapes.rs (URL, %u,
                            entities, JS escapes, overlong UTF-8), iis.rs (the IIS 4/5 reading,
                            added 2026-12-09), encodings.rs (base64, UTF-7), lookalikes.rs,
                            path.rs (a value as a file API opens it), tests.rs
  lookup/                   Log4j lookups (new on 2026-12-09): mod.rs + tests.rs
  markup/, ssrf/            mod.rs + tests.rs (each under 500 without its tests)
  body.rs, crlf.rs, exclusion.rs, ldap.rs, lexicon.rs, scanner.rs, xml.rs: one file each
tests/bypass_regressions/   main.rs + one file per attack class (was one file, 1 353)
```

## Gateway (`crates/gateway`)

About 35 files were over the limit. Two of them were the gateway's spine and needed real design,
not only moves: `proxy::handle` was **one 915-line function** (finding F1 of
[target.md](target.md), which measured 440 lines in November), and `config.rs` held every
section's schema, defaults and validation (2 441 lines without its tests). The rest were
feature modules that split by concern, and test files.

```
src/
  config/                   (was config.rs): mod.rs (GatewayConfig, Mode, load, the limits
                            constants), one file per section group with its defaults:
                            core.rs (listen, upstream, limits, client_ip, log, tls, websocket,
                            persistence, admin), waf.rs (waf, exclusions, near_duplicate),
                            policy.rs (rules, rate limits, operations, logins, bans, traps,
                            protocol, access, clients), api.rs (api, spec, bola, identity,
                            authz), intel.rs (crowdsec, feeds, verified bots, crawlers),
                            hardening.rs (headers, deception, block response, leaks, exploit,
                            response inspection, sessions, origin auth, challenge, geo);
                            validate/ (one file per section group, called by validate());
                            tests/
  proxy/
    mod.rs                  handle(): glue only, read the request, shortcuts, decide,
                            enforce or forward, settle (target.md, "the pipeline as data")
    ctx.rs                  RequestCtx: id, client address, parts, body, request target (the
                            country is looked up after the allow list, in handle)
    pipeline/               decide() in mod.rs calls the layers in order, one file per group:
                            gatekeeper.rs (rules, geo, protocol, traps, rate limits,
                            operations, logins), api.rs (schema, BOLA, identity),
                            behaviour.rs, waf.rs (through payload.rs, kept as it is: the
                            replay tool and the tests call it), intel.rs, lists.rs,
                            sessions.rs (also read after the answer)
    enforce.rs              what each action does to the answer (and detect mode)
    settle.rs               after the answer: tickets, observe_response, inventory, log
    (authz, blocking, client_ip, decision_log, forward, payload, responses, tunnel, verdict,
     verify: kept, each under 500 once its tests move out)
  server/                   (was server.rs): accept.rs (the loop, per-address cap), tls.rs
                            (handshake, the start of the first request), body.rs (read_body,
                            the shared budget), tests.rs
  persistence/              (was persistence.rs): mod.rs, snapshot.rs, files.rs, tests/
  policy/, observability/, hardening/, intel/, identity/, challenge/:
                            each file over 500 becomes a folder split by concern (for example
                            observability/metrics/ = registry, families, rendering;
                            hardening/classify/ = one file per content family;
                            policy/deception/ = decoys, pages, responses), tests beside
tests/
  e2e/                      (was e2e.rs, 7 410): main.rs, harness.rs (gateway and upstream
                            starters, clients), one file per feature (waf, behaviour, limits,
                            tls, bans, operations, api, sessions, …)
  limits/                   (was limits.rs, 888): the same, by limit
```

The `proxy::handle` split was done last and alone, with the end-to-end tests as its proof:
it is the one change here that moves control flow, not only code.
