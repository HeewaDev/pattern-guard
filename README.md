# Pattern-Guard

A self-hosted gateway that protects web applications and APIs at the HTTP layer: web
attacks, bots, account takeover and API abuse. It runs in front of your application as a
reverse proxy, or answers nginx `auth_request` and Envoy `ext_authz`. It turns every layer's
verdict into **one decision per request, with the reasons written down**, and it starts in
detect mode, so you can judge it on your own traffic before it blocks anything. One Rust
binary on your own servers; nothing is sent to a third party.

It is for teams that run their own web application or API and want protection they can
read, tune and host themselves. The aim is the standard of the best commercial products
(Imperva, Cloudflare), open source. It is not there yet. This page says how far it is, at
three levels of evidence, and what it got wrong.

```
client ─► [TLS / CDN] ─► pattern-guard-gateway ─► your application
                           │
   lists · rules · country policy · protocol checks · traps and decoys
   rate limits · business operations · login protection · verified users · BOLA
   IP reputation (bans · CrowdSec · Suricata · Wazuh)
   WAF (21 attack classes) · behavioural engine · session scoring
        ▼
   allow · delay · challenge · block       (or log only: detect mode)
```

## How far it is

Version 0.3.0, unreleased; the last tag is v0.2.0 and 1.0 is not tagged. The path to 1.0
([docs/ROADMAP.md](docs/ROADMAP.md)) has four stages, each finished by a number:

| Stage | Done when | Now (2026-12-10) |
|---|---|---|
| 1. Stop blocking real users | The open-appsec set's legitimate hold-out half: under 0.5 % blocked, attacks no lower than 83 % | **Met 2026-12-05:** 0.475 %, attacks 83.37 % |
| 2. Prove it on a real deployment | The WAF in prevent mode on a live site for 30 days, no wrong block | Live in detect mode since 2026-11-29; findings A-1 to A-7 closed, A-8 open. **Prevent mode not started:** the switch is the site owner's |
| 3. Catch more, without undoing stage 1 | That set's attacks above 90 %, GoTestWAF above 80 | Met on our own replay (97.96 %) and on GoTestWAF (96.60, with the caveats below). Left: the attack set through the running gateway |
| 4. Cut it down and ship | Every core feature has outside or live evidence; 1.0 tagged | Not started: about 110 features, most tested by us only |

Evidence is kept at three levels, on purpose, and every result below says which:

- **Live:** running in front of a production API in detect mode. It logs what each layer
  would do and enforces none of it.
- **Independently verified:** graded by a tool or a data set we did not write.
- **Tested by us:** unit tests, end-to-end tests over real TCP, our own evaluation lists,
  simulator and red-team harness, and our offline replay of outside data. Evidence that
  the mechanisms work, not accuracy guarantees.

### Live

One production API (a mobile app, supplier webhooks, staff portals), in detect mode since
2026-11-29, on gateway build `3c4b304` since 2026-12-02. Running there: the WAF with
near-duplicate detection, the behavioural engine, session scoring, client kinds per route
(`[clients]`), protocol checks, the request limits, the API inventory, and repeat-offender
bans, which detect mode only logs as `would ban`.

| | |
|---|---|
| First 22 hours | 14 357 requests; 112 would have been stopped, 107 of them correctly: one address requesting about 100 secret and credential files, a crawler probing agent files, the deployment's self-test |
| **Wrong in the first 22 hours** | **5: a supplier's webhook and a mobile-app user** |
| Eight days on the fixes (2026-11-30 22:09 to 2026-12-08 22:49 UTC) | 72 234 requests, no wrong decision |
| Days 9 and 10 (to 2026-12-10 15:59 UTC) | 16 309 requests, 19 would have been stopped; **1 wrong:** a mobile-app user who would have been delayed after an expired token (A-8, open, not reproduced) |
| Mean decision time | 0.40 ms (first 22 hours) |
| Upstream errors caused | 0 (first 22 hours, and 0 counted by the gateway from 2026-12-02 to 2026-12-10) |

The first day's five wrong decisions came from the behavioural engine, on clients that are
not browsers. They were reproduced in tests and fixed in the engine and with `[clients]`
(routes declared as called by apps or servers); A-1 to A-7 were closed between 2026-12-05
and 2026-12-08. Nothing has been enforced on this deployment yet. The WAF's live findings
so far are path probes such as `/.env`, and in days 9 and 10 it found nothing, so the live
results say little yet about the WAF in prevent mode. Every fault found on real traffic is
listed, with its cause and status, in [docs/LIVE-FINDINGS.md](docs/LIVE-FINDINGS.md).

### Independently verified

All of it on the WAF, and all of it in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) with the
command that reproduces it.

| Tool, date | Result | Read it with |
|---|---|---|
| GoTestWAF v0.5.8 (Wallarm), 2026-12-10 | **96.60 of 100 (grade A):** 565 of 654 application attacks blocked (86.4 %), 12 of 12 API attacks, 141 of 141 legitimate requests passed. Before: 70.57 (C-) the same day, 70.15 on 2026-12-01, 66.39 (D) on the first run, 2026-11-30 | 96.60 was reached after reading its misses: the fix (JavaScript calls through `.call`, `.apply` and `.bind`) was written from them. The API half is 12 requests and gives 25 of the 26 points gained, so the application half's 86.4 % is the fairer figure. The eight sets worked on no longer count as unseen |
| open-appsec WAF Comparison Project, the project's own client through the running gateway | 2026-12-02: **3.17 %** of 1 012 258 legitimate requests recorded on 185 real sites blocked, 83.3 % of 73 924 attacks. 2026-12-05: **0.475 %** of the legitimate hold-out half | Not re-run through the gateway since. Later figures on this data are our own replay (next section) |
| OWASP CRS regression tests through go-ftw, 2026-12-02 | 2 188 of 2 989 passed (73.2 %) | The CRS tests are development data for this WAF. Not re-run |
| slowhttptest 1.8.2, 2026-12-01 | Slowloris, slow body and slow read withstood: a request a second from another address got its 200 within 1 s throughout | With an open-file limit of 65 536 (the shipped systemd unit and compose file set it). At Docker's default 1 024, slow read still locks new clients out for about a minute a wave |

### Tested by us

Graded by us. The WAF and simulator figures are from commit `a0326b6` (2026-12-09), where
all 35 evaluation gates pass (`scripts/eval_gates.sh`); other rows carry their own date.

| Test | Result |
|---|---|
| open-appsec set (above), replayed offline through the gateway's WAF path (`oa_replay`), at `b95fe9b` (2026-12-10) | Legitimate: 1 055 of 497 064 of the hold-out half blocked (0.212 %), 991 of 515 194 of the development half (0.192 %). Attacks: 36 123 of 36 875 of the hold-out half (97.96 %), 72 376 of all 73 924 (97.91 %). The target for 1.0 is 0.1 % or less |
| WAF, PayloadsAllTheThings lists (4 437 payloads) vs 17 719 benign values | 87.9 % blocked (traversal 99.9 %, SQLi 95.0 %, SSTI 93.5 %, NoSQL 84.6 %, file inclusion 83.8 %, command injection 76.9 %, XSS 59.5 %); 1 benign value blocked |
| WAF, hold-out lists never tuned on (SecLists / fuzzdb, 10 173 payloads) | 96.6 % blocked (command injection 99.3 %, XSS 90.2 %, file inclusion 85.8 %, SQLi 77.7 %) |
| WAF, OWASP CRS regression tests (3 730 attack requests, `crs_eval`) | 67.6 % blocked; rules at CRS paranoia level 1: 76.9 %, and 83.6 % with `[waf] paranoia = 2`. Used for development, so not a hold-out |
| Behavioural engine, 1 h of simulated mixed traffic (seed 7) | 0.43 % of legitimate requests stopped (0.03 % blocked), 98.6 % of attack requests detected. **The live results above show the simulator is too kind:** its traffic is dense and its clients mostly browsers |
| Red team: an agent that reads pages and solves proof-of-work, against a deliberately vulnerable shop (11 seeds, 2026-11-29) | From one address: banned before any vulnerability in 11 of 11 runs. From 256 rotating addresses: 2.8 of 6 vulnerabilities still found on average |
| Proof-of-work challenge in real headless Chromium (2026-11-19) | Solved in 142 ms; curl without JavaScript stays blocked |
| Throughput, full inspection | About 28 000 requests/s, p99 ≈ 3.4 ms (4 vCPU shared with client and upstream), measured before the 2026-11 fixes and not re-measured since |
| Cost of inspection (`inspect_bench`, `body_size_bench`, 2026-12-09) | The IIS decoder adds at most 1.3 % in any case (a typical GET 0.9 %). The worst body (random text in one JSON string) costs about 31 ms per 64 KiB, so about 62 ms at the 128 KiB default |

The evaluation data is fetched at pinned commits by `scripts/fetch_eval_data.sh`, and
`scripts/eval_waf.sh` runs every WAF evaluation.

## Quick start

It starts in `mode = "detect"`: every layer logs what it would do and none of it is
enforced. Detect mode is not a pass-through: it still refuses a body over `max_body_bytes`
and a few other things ([what detect mode still does](docs/gateway/decisions.md#what-detect-mode-still-does)).

With Docker (the gateway in front of a demo application):

```bash
docker compose -f deploy/docker/compose.yml up --build
curl "http://localhost:8080/?id=1%27%20OR%201=1"    # forwarded, and logged as SQL injection
```

From source (Rust 1.85 or later):

```bash
cargo build --release -p pattern-guard-gateway -p pattern-guard-cli
cp config/gateway.toml.example gateway.toml   # point `upstream` at your app (it says http://127.0.0.1:3000)
./target/release/pattern-guard-gateway --config gateway.toml --check    # prints "config OK"
./target/release/pattern-guard-gateway --config gateway.toml
curl "http://localhost:8080/?id=1%27%20OR%201=1"    # forwarded, and logged in decisions.jsonl
```

Then earn enforcement: read `decisions.jsonl` and `http://127.0.0.1:9901/metrics`, treat
every would-be block of a real user as a fault to fix, and switch to `mode = "prevent"`
only when a full week shows none. `detect_layers` lets you enforce some layers while
others keep watching. The procedure, the rollback and the weekly review are in
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#8-shadow-deployment-on-a-live-site-detect-mode-first).

Test it on logs you already have (nginx or Apache combined format, or JSON lines):

```bash
./target/release/pattern-guard replay /var/log/nginx/access.log      # what each layer would stop
./target/release/pattern-guard train -o model.toml labelled.jsonl    # retrain on your traffic
```

`train` reads JSON lines with a `label` (1 abusive, 0 legitimate); with labels, `replay`
also reports false positives and detection per layer.

## What it protects against

Built and tested by us. The WAF, the behavioural engine and session scoring also run live.

| Threat | How |
|---|---|
| Web attacks: SQL injection, XSS, path traversal, file inclusion, command and code injection, SSRF, Log4Shell, Java deserialization, XXE, SSTI, NoSQL, CRLF, LDAP and mail injection, prototype pollution, malicious uploads | **WAF.** Every value is decoded the way servers and browsers decode it, then scored per attack class. One weak signal ("O'Brien") stays low; attack-only combinations score high |
| Bots, scraping, scanners, L7 floods | **Behavioural engine.** Streaming features per client, network, fingerprint and route; an explainable model you can retrain on your own logs; bot score 1–99 |
| Account takeover: brute force, credential stuffing | `[[logins]]`: failures per account from any address, failing accounts per address |
| Abuse of money paths: checkout, transfers, payment callbacks | `[[operations]]`: budgets per account across addresses, allowed sources, replay and race protection |
| API abuse | API discovery and inventory, OpenAPI enforcement, verified users from JWTs, detection of access to other users' objects (BOLA), personal-data classification and masking |
| Autonomous attack agents | Decoys only a page-reading agent touches, block answers that reveal nothing, near-duplicate payload detection, exploit-success detection on responses, session-sequence scoring |
| Known bad sources | Automatic escalating bans, honeypot traps, CrowdSec, Suricata and Wazuh alerts enforced at the gateway |
| Policy | Custom rules, rate limits, country access, protocol enforcement, security headers, data-leak blocking, origin authentication |

It runs as a reverse proxy with native TLS, HTTP/2 and JA4 fingerprints, or as a decision
endpoint. Operations: learned state kept across restarts, config reload without a restart,
graceful shutdown, Prometheus metrics, a JSON decision log for your SIEM, a web console on
the admin port. Every feature, its status and its evidence: [docs/FEATURES.md](docs/FEATURES.md).

### How it decides

Every layer gives its verdict on the request: policy (IP lists, rules, country, protocol,
traps and decoys, rate limits, operations, logins), API checks (verified users, BOLA, the
OpenAPI spec), the WAF, the behavioural engine, IP reputation and session scoring. The most
severe verdict wins (block, then challenge, then delay, then allow) and is logged with the
layer that raised it and its reasons. The behavioural engine judges every request, even one
another layer blocks, so an attacker's history builds up. The WAF scores each attack class
from 0 to 10 and blocks at 7 by default (`[waf] block_score`). When the behavioural engine
is only unsure, it challenges a browser and never blocks; on routes declared as called by
apps or servers (`[clients]`) it forwards and logs instead. The request path in detail:
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#request-lifecycle-gateway).

## Limits

What it does not do:

| | Why / what to use |
|---|---|
| Absorb volumetric network (L3/L4) floods | That needs bandwidth upstream: your provider, a CDN or a scrubbing service |
| See an attack that is identical to a legitimate request | A logic flaw in the application looks like normal use. Operations budgets and BOLA detection narrow it; they do not close it |
| Protect traffic that goes around it | Use `[origin_auth]` so the application refuses anything that did not pass the gateway |
| Prove a mobile app is genuine by itself | That needs the app's cooperation (attestation or mutual TLS). The gateway can only use what the app sends |
| Inspect packets or monitor hosts | Suricata and Wazuh do; the gateway enforces their alerts |
| Run a global threat-intelligence network | It uses CrowdSec's |
| CDN, caching, HTTP/3 | Put them in front of it |

What is not done yet:

- **No layer has been enforced on live traffic.** The WAF in prevent mode for 30 days is
  the next step, at the site owner's pace; A-8 is open.
- **False positives:** 0.212 % of the open-appsec legitimate hold-out half (our replay,
  2026-12-10). 1.0 needs 0.1 % or less; the current milestone, halving 0.295 % (745 or
  fewer), is not met yet.
- **Not re-run:** the open-appsec set through the running gateway since 2026-12-05
  (`scripts/bench_openappsec.sh`), go-ftw since 2026-12-02, throughput since before the
  2026-11 fixes.
- **Fuzzing:** the nightly runs pass, but the weekly 24-hour run has not yet finished
  without a crash (it failed on 2026-11-28 and 2026-12-05 from a fault in its harness,
  fixed 2026-12-08), so milestone M1's "24 h without crashes" is not met.
- **Most features are tested by us only.** Stage 4 splits them into a core with outside or
  live evidence and an experimental rest, off by default.

## As a library

The behavioural engine and the WAF are plain Rust libraries with no async or network
dependencies.

```rust
use pattern_guard::{Decision, Event, Guard};
use std::time::SystemTime;

let guard = Guard::from_config_path("guard.toml")?;      // an empty file works
let event = Event::new("ip:203.0.113.7", "POST", "/login", SystemTime::now())
    .with_user_agent(user_agent);
let a = guard.assess(&event);        // a.decision, a.bot_score (1–99), a.reasons
let status = handle(request);
guard.observe_response(&event, status);
```

Payload inspection on its own: the `pattern-guard-waf` crate
(`Inspector::new().inspect(&request)`), also re-exported as `pattern_guard::waf`. Patterns
for services, CLIs and cron jobs: [docs/USE-CASES.md](docs/USE-CASES.md).

## How we decide what to build

- **Evidence before features.** A change needs a line in a live decision log, an
  independent benchmark or a user's request behind it.
- **A wrong block counts as much as a missed attack.** On a money path it is severity 1.
- **"Verified" means checked outside this repository.** Our own tests are reported as
  "tested by us".
- **Detection changes are measured before and after**, and hold-out data is never tuned on.

## Where to read next

| If you want to… | Read |
|---|---|
| Put the gateway in front of an app | [docs/gateway/](docs/gateway/README.md), then [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) |
| Run it day to day: rollout, false positives, alerts | [docs/OPERATIONS.md](docs/OPERATIONS.md) |
| Check a claim on this page | [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [docs/LIVE-FINDINGS.md](docs/LIVE-FINDINGS.md), [docs/FEATURES.md](docs/FEATURES.md) |
| See the plan and the bar for 1.0 | [docs/ROADMAP.md](docs/ROADMAP.md) |
| Understand the code, or change it | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/architecture/](docs/architecture/README.md) |
| Find any other page | [docs/README.md](docs/README.md), the map of the docs |
| Report a vulnerability | [SECURITY.md](SECURITY.md) |
| See what changed | [CHANGELOG.md](CHANGELOG.md) |

The repository:

```
crates/
  waf/       pattern-guard-waf      payload inspection (library)
  engine/    pattern-guard          behavioural engine (library)
  gateway/   pattern-guard-gateway  the reverse proxy
  cli/       pattern-guard-cli      `pattern-guard` binary: replay · train · wrap
tools/
  eval/      simulator and WAF evaluations
  redteam/   adaptive attacker and agents against a vulnerable demo shop
config/      example configs          deploy/   Docker, systemd, Helm, Grafana, Prometheus
ui/          the admin console        docs/     documentation
fuzz/        fuzz targets             scripts/  evaluations, benchmarks, CI checks
```

## Licence

MIT OR Apache-2.0.
