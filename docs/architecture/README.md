# Architecture in depth

[../ARCHITECTURE.md](../ARCHITECTURE.md) is the one-page overview. This folder goes a
level deeper, down to modules, data structures, locks and the exact order of operations.
It is written for contributors, and for anyone who has to decide whether Pattern-Guard can be trusted
in front of their application.

| Document | Read it to… |
|---|---|
| [gateway.md](gateway.md) | follow one request through the gateway, stage by stage, and see every lock and background task |
| [engine.md](engine.md) | understand how the behavioural engine turns events into a risk, a decision and reasons |
| [waf.md](waf.md) | understand how a request is decoded, walked and scored by the WAF |
| [tooling.md](tooling.md) | use the CLI, the evaluation tools, the tests, the benchmarks and CI |
| [extending.md](extending.md) | add an indicator, an attack class, a policy layer, a config key, an ML feature or a feed |
| [target.md](target.md) | see the structure planned in 2026-11, which steps of it are done and what is left |
| [layout.md](layout.md) | see the files and folders after the 2026-12-09 restructure, and the 500-line rule |

## System context

```
                 ┌──────────────── threat intelligence ────────────────┐
                 │ CrowdSec LAPI (stream)   Suricata EVE   Wazuh alerts │
                 └───────────────┬─────────────────────────────────────┘
                                 │ IntelStore (bans / challenges per IP or CIDR)
client ─► [TLS terminator / CDN] ─► pattern-guard-gateway ─► upstream app (http://)
                                 │        │
                  admin (private) ◄┘        └─► decisions.jsonl ─► SIEM (Wazuh / Elastic)
         /metrics /healthz /summary /events /inventory /bans, console at /ui
```

- TLS ends **in front of** the gateway (Caddy, nginx, a CDN), or at the gateway itself with
  `[tls]` (HTTP/1.1 and HTTP/2 to clients). The upstream is `http://` or `https://`, spoken
  to in HTTP/1.1, or in HTTP/2 when an `https://` upstream accepts it and `upstream_http2`
  is set.
- Learned state lives in memory. With `[persistence] path` set, the behavioural engine's
  tables, the reputation store (bans, CrowdSec, feeds), a generated clearance key and the
  API inventory are saved periodically and at a graceful shutdown (three files, a fourth
  for `[bola]`'s owned objects while it judges endpoints, each versioned on its own), and
  loaded at startup (`crates/gateway/src/persistence/`).
  Rate-limit buckets, the `[bans]` escalation history and operation and login caches still
  start empty.

## Crates

```
                 ┌──────────────────────┐
                 │ pattern-guard-waf    │  payload inspection, no async, no I/O
                 └──────────▲───────────┘
                            │ (re-export: pattern_guard::waf)
                 ┌──────────┴───────────┐
                 │ pattern-guard        │  behavioural engine, no async, no I/O
                 │ (crates/engine)      │  (config files and log parsing only)
                 └──▲────────▲───────▲──┘
                    │        │       │
   ┌────────────────┴┐ ┌─────┴─────┐ ┌┴──────────────────┐
   │ gateway (tokio, │ │ cli       │ │ tools/eval        │
   │ hyper 1)        │ │ replay,   │ │ simulator, WAF /  │
   │ lib + binary    │ │ train,    │ │ CRS / ML benches  │
   └─────────────────┘ │ wrap      │ └───────────────────┘
                       └───────────┘
```

Sizes as counted in November 2026, before the restructure of 2026-12-09; not re-counted since.
Most files named in the last column have since become folders (`ml/model.rs` and the CLI's
files have not), and no source file is over 500 lines now (`scripts/check_file_lines.sh`, its allowlist empty since
2026-12-09): [layout.md](layout.md) shows where each went.

| Crate | `src/` lines (with tests, benches), 2026-11 | Biggest modules, 2026-11 |
|---|---|---|
| `crates/waf` | 3 900 (4 222) | `sql.rs` 781 · `indicators.rs` 684 · `inspect.rs` 655 · `multipart.rs` 444 · `ssrf.rs` 441 |
| `crates/gateway` | 5 954 (7 041) | `config.rs` 860 · `policy/operations.rs` 763 · `proxy/mod.rs` 531 |
| `crates/engine` | 3 024 (3 248) | `ml/features.rs` 553 · `config.rs` 488 · `guard.rs` 400 · `ml/model.rs` 347 |
| `crates/cli` | 699 (891) | `replay.rs`, `train.rs`, `wrap.rs` |
| `tools/eval` | 1 411 | `sim.rs` 965 |
| `tools/redteam` | 6 610 with unit tests | `app/sql.rs` 1 187 · `app/shell.rs` 840 · `attack/mutate.rs` 822 · `attack/adaptive.rs` 775 |

## Design principles

Each principle explains a choice you will see in the code. A change that breaks one
needs an explicit decision.

1. **One decision per request, with reasons.** Every layer produces evidence. The gateway
   fuses it into one action and logs *which layer decided and why* (`layer`, `reasons`).
   An unexplained block is a support ticket nobody can resolve.
2. **Libraries recommend, the gateway enforces.** `Guard::assess` returns a `Decision`
   and `Inspector::inspect` returns `Finding`s. Neither blocks anything. That is what
   makes them embeddable in an axum middleware, a CLI or a log pipeline.
3. **No async or network in the core.** The engine and the WAF are synchronous, `Send +
   Sync` and allocation-light. All I/O (sockets, CrowdSec, feeds, log files) lives in the
   gateway.
4. **Bounded everything.** Memory caps on every table, truncation on every input, timeouts on
   every socket. An attacker controls the input size, so the cost per request must not depend on it.
5. **Learn from outcomes.** The upstream's status code is fed back into the behavioural
   engine (`observe_response`). Failure ratios are among the strongest abuse signals,
   and only the application knows whether a login failed.
6. **Detect before prevent.** Detect mode computes everything and enforces no layer's
   decision, so a deployment can be validated on real traffic before it can hurt anyone.
   It is not a pass-through: what the gateway can't take in (a body over `max_body_bytes`,
   a slow body, `[limits]`) is still refused, headers are still rewritten and trap bans
   still recorded ([gateway/decisions.md](../gateway/decisions.md#what-detect-mode-still-does)).
7. **Integrate, don't rebuild.** Packet inspection (Suricata), host monitoring (Wazuh) and
   a global reputation network (CrowdSec) are consumed, not reimplemented.
8. **Measured, not claimed.** Detection numbers come from runnable tools (`tools/eval`),
   with hold-out data kept separate from tuning data.

## Glossary

| Term | Meaning |
|---|---|
| **Actor** | Who the engine tracks behaviour for. The gateway uses `ip:<addr>`; embedders may use a user id or API key |
| **Client** | A client fingerprint (`fingerprint_header`, e.g. JA4) or, without one, the user agent: groups actors that share a tool |
| **Subnet** | The actor's network, /24 for IPv4 and /56 for IPv6 by default: catches IP rotation inside one network |
| **Route / template** | `METHOD + path` with ids collapsed: `/product/123` → `/product/{n}` (`util::normalize`) |
| **Event** | One request as the engine sees it: actor, action (method), target (path), time, optional UA / IP / fingerprint |
| **Assessment** | The engine's output: `Decision`, risk 0–1, bot score 1–99, reasons, feature vector |
| **Indicator** | One named WAF signal with a weight (a regex, a word-list hit, an analyser result) |
| **Attack class** | A WAF category (`sql_injection`, `xss`, …, as the decision log names it). A value's score is the sum of its distinct indicator weights in one class, capped at 10 |
| **Finding** | The strongest attack class for one inspected value: class, score, location, indicators, sample |
| **Location** | Where a value came from: `path`, `query:id`, `body:comment`, `json.user.name`, `cookie:sid`, `header:user-agent`, `filename:file` |
| **Layer** | A gateway component that can raise an action (`waf`, `behaviour`, `rate_limit`, …). It is logged as `pattern_guard.layer` |
| **Action** | The gateway's enforced outcome: Allow < Delay < Challenge < Block. (The engine's `Decision` also has `Warn`, which maps to Allow) |
| **Clearance** | The `pg_clearance` cookie set after a solved proof-of-work. It lifts Challenge and Delay for that IP until expiry |
| **Intel entry** | A reputation record (ban or challenge) for an IP or CIDR from a source: `crowdsec:*`, `suricata`, `wazuh`, `gateway:ban` |
| **Ticket** | State from `[[operations]]` / `[[logins]]` that is settled once the upstream's status is known |
| **Detect / prevent** | Gateway `mode`: log what would happen, or enforce it |
