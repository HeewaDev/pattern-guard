# Pattern-Guard

**Self-hosted protection for web applications and APIs that cannot afford to be wrong.**

Pattern-Guard is a gateway you put in front of an application you must protect. It stops
web attacks, bots, account takeover and API abuse at the HTTP layer, fuses every signal
into **one decision per request, with the reasons written down**, and proves itself on
your own traffic in shadow mode before it is allowed to block anything.

The aim is the standard of the best commercial products (Imperva, Cloudflare), open
source, in one Rust binary, on your own servers, with nothing sent to a third party. It is
not there yet. This page says exactly how far it is: what runs on live traffic, what is
built but unproven, and what it got wrong.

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

## Where it stands

Version 0.3, unreleased (the last tag is v0.2.0). Three levels of evidence, kept apart on purpose:

| Level | What it means | What is at this level |
|---|---|---|
| **Live** | Running in front of a production API, in detect mode (it logs what each layer would do and enforces none of it) | The gateway itself, the WAF, the behavioural engine, session scoring, client kinds per route (`[clients]`) |
| **Tested by us** | Unit tests, end-to-end tests over real TCP, our own simulator and red-team harness. No real traffic, no outside grader | Everything else in [docs/FEATURES.md](docs/FEATURES.md) |
| **Independently verified** | Graded by someone else's tool or review | The WAF. **GoTestWAF 96.60 of 100 (grade A)** on 2026-12-10: 86.4 % of its application attacks blocked, 12 of its 12 API attacks, none of its 141 legitimate requests. That is after a fix written from its misses (JavaScript calls through `.call` and `.apply`); the same day before it: 70.57 (C-), and 66.39 on 2026-12-01 before five of its test sets were worked on. The eight sets worked on no longer count as unseen, and its API half rests on 12 requests. open-appsec's comparison set (recorded legitimate requests from 185 sites, and 73 924 attacks), through the running gateway with the project's own client: **3.17 %** of the legitimate requests blocked and 83.3 % of the attacks on 2026-12-02, 0.475 % of the legitimate hold-out half on 2026-12-05. Since then the same data has been measured only by our own offline replay (`oa_replay`), so not independently: 0.295 % of the legitimate hold-out half and 97.96 % of the attacks' hold-out half blocked (2026-12-09); the target for 1.0 is 0.1 % or less. [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |

### Live results so far

One production API (a mobile app, supplier webhooks, staff portals), in detect mode since
2026-11-29:

| | |
|---|---|
| First 22 hours | 14 357 requests; 112 would have been stopped, 107 of them correctly: one address requesting about 100 secret and credential files, a crawler probing agent files, the deployment's self-test |
| **Wrong in the first 22 hours** | **5: a supplier's webhook and a mobile-app user** |
| Eight days on the fixes (2026-11-30 22:09 to 2026-12-08 22:49 UTC) | 72 234 requests, no wrong decision |
| Days 9 and 10 (to 2026-12-10 15:59 UTC) | 16 309 requests, 19 would have been stopped; **1 wrong:** a mobile-app user who would have been delayed after an expired token (A-8, open, not reproduced) |
| WAF findings in days 9 and 10 | none: no payload attack came, so these days say nothing yet about the WAF in prevent mode |
| Mean decision time | 0.40 ms (first 22 hours) |
| Upstream errors caused | 0 (first 22 hours) |

The first day's five wrong decisions came from the behavioural engine, on clients that are
not browsers. They were reproduced in tests and fixed in the engine and with `[clients]`
(routes declared as called by apps or servers); the findings of the first reviews, A-1 to
A-7, were closed between 2026-12-05 and 2026-12-08. Nothing has been enforced on this
deployment yet: the next step, the WAF in prevent mode for 30 days with the behavioural
engine still watching, is the owner's deploy. Every fault found on real traffic is listed,
with its cause and status, in [docs/LIVE-FINDINGS.md](docs/LIVE-FINDINGS.md).

### Our own measurements

Evidence that the mechanisms work, not accuracy guarantees. All of it is graded by us. The
WAF and simulator figures are from commit `a0326b6` (2026-12-09).

| Test | Result |
|---|---|
| WAF, PayloadsAllTheThings lists (4 437 payloads) vs 17 719 benign values | 87.9 % blocked (traversal 99.9 %, SQLi 95.0 %, SSTI 93.5 %, NoSQL 84.6 %, file inclusion 83.8 %, command injection 76.9 %, XSS 59.5 %); 1 benign value blocked |
| WAF, hold-out lists never tuned on (SecLists / fuzzdb, 10 173 payloads) | 96.6 % blocked (command injection 99.3 %, XSS 90.2 %, file inclusion 85.8 %, SQLi 77.7 %) |
| WAF, OWASP CRS regression tests (3 730 attack requests) | 67.6 % blocked; rules at paranoia level 1: 76.9 %, and 83.6 % with `[waf] paranoia = 2`. Used for development, so not a hold-out |
| Behavioural engine, 1 h of simulated mixed traffic (seed 7) | 0.43 % of legitimate requests stopped (0.03 % blocked), 98.6 % of attack requests detected. **The live results above show the simulator is too kind:** its traffic is dense and its clients mostly browsers |
| Red team: an agent that reads pages and solves proof-of-work, against a deliberately vulnerable shop (11 seeds, 2026-11-29) | From one address: banned before any vulnerability in 11 of 11 runs. From 256 rotating addresses: 2.8 of 6 vulnerabilities still found on average |
| Proof-of-work challenge in real Chromium | solved in 142 ms; curl without JavaScript stays blocked |
| Throughput, full inspection | about 28 000 requests/s, p99 ≈ 3.4 ms (4 vCPU shared with client and upstream), measured before the 2026-11 fixes and not re-measured since |

The WAF figures are reproducible: `scripts/fetch_eval_data.sh` downloads the datasets at
pinned commits and `scripts/eval_waf.sh` runs every evaluation.

## What it protects against

Built and tested by us; the first two rows are also running live.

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
endpoint for nginx `auth_request` and Envoy `ext_authz`. Operations: learned state kept
across restarts, config reload without a restart, graceful shutdown,
Prometheus metrics, a JSON decision log for your SIEM, a web console on the admin port.

## What it does not do

| | Why / what to use |
|---|---|
| Absorb volumetric network (L3/L4) floods | That needs bandwidth upstream: your provider, a CDN or a scrubbing service |
| See an attack that is identical to a legitimate request | A logic flaw in the application looks like normal use. Operations budgets and BOLA detection narrow it; they do not close it |
| Protect traffic that goes around it | Use `[origin_auth]` so the application refuses anything that did not pass the gateway |
| Prove a mobile app is genuine by itself | That needs the app's cooperation (attestation or mutual TLS). The gateway can only use what the app sends |
| Inspect packets or monitor hosts | Suricata and Wazuh do; the gateway enforces their alerts |
| Run a global threat-intelligence network | It uses CrowdSec's |
| CDN, caching, HTTP/3 | Put them in front of it |

## Quick start

It starts in `mode = "detect"`: it logs what each layer would do and enforces none of it
([what it still does](docs/gateway/decisions.md#what-detect-mode-still-does), such as refusing a body over `max_body_bytes`).

With Docker (the gateway in front of a demo application):

```bash
docker compose -f deploy/docker/compose.yml up --build
curl "http://localhost:8080/?id=1%27%20OR%201=1"    # logged as SQL injection
```

From source:

```bash
cargo build --release -p pattern-guard-gateway
cp config/gateway.toml.example gateway.toml        # set `upstream = "http://127.0.0.1:3000"`
./target/release/pattern-guard-gateway --config gateway.toml --check
./target/release/pattern-guard-gateway --config gateway.toml
```

Then earn enforcement: read `decisions.jsonl` and `http://127.0.0.1:9901/metrics`, treat
every would-be block of a real user as a fault to fix, and switch to `mode = "prevent"`
only when a full week shows none. The procedure, the rollback and the weekly review are
in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#8-shadow-deployment-on-a-live-site-detect-mode-first).

Test it on logs you already have:

```bash
./target/release/pattern-guard replay /var/log/nginx/access.log      # what each layer would stop
./target/release/pattern-guard train -o model.toml labelled.jsonl    # retrain on your traffic
```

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
(`Inspector::new().inspect(&request)`), also re-exported as `pattern_guard::waf`.

## How we decide what to build

- **Evidence before features.** A change needs a line in a live decision log, an
  independent benchmark or a user's request behind it.
- **A wrong block counts as much as a missed attack.** On a money path it is severity 1.
- **"Verified" means checked outside this repository.** Our own tests are reported as
  "tested by us".
- **Detection changes are measured before and after**, and hold-out data is never tuned on.

The plan and the bar for 1.0 are in [docs/ROADMAP.md](docs/ROADMAP.md).

## Layout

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
```

Documentation: [index](docs/README.md) · [gateway](docs/gateway/README.md) ·
[deployment](docs/DEPLOYMENT.md) · [operations](docs/OPERATIONS.md) ·
[architecture](docs/ARCHITECTURE.md) · [behavioural model](docs/ML.md) ·
[features and status](docs/FEATURES.md) · [live findings](docs/LIVE-FINDINGS.md) · [benchmarks](docs/BENCHMARKS.md) ·
[roadmap](docs/ROADMAP.md) · [research](docs/RESEARCH.md) · [security policy](SECURITY.md)

## Licence

MIT OR Apache-2.0.
