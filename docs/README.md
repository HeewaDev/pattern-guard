# Pattern-Guard documentation

The map of the docs: every page once, with when to read it. Begin with the
[front page](../README.md): what Pattern-Guard is, how far it is, the quick start.

These pages are also a searchable site: `scripts/build_docs.sh` builds `docs/` into
`target/book` with mdBook (from your PATH, or in a podman or docker container), and fails
on a link that leads nowhere. `docs/SUMMARY.md` is the site's table of contents.

## Using it

| Page | Read it when |
|---|---|
| [DEPLOYMENT.md](DEPLOYMENT.md) | You put the gateway in front of an app: Docker, building from source, a TLS terminator, systemd, integrations, several instances, sizing, upgrading, and the detect-first rollout on a live site |
| [gateway/](gateway/README.md) | You configure the gateway: what it does to each request, and the reference pages below, one per group of config sections |
| [gateway/decisions.md](gateway/decisions.md) | You start: the quick start, what each decision does, what detect mode still does, watching some layers (`detect_layers`), client kinds (`[clients]`), block responses |
| [gateway/identity.md](gateway/identity.md) | The gateway sits behind a proxy or CDN (the client's IP), or your app issues JWTs (verified users) |
| [gateway/rules.md](gateway/rules.md) | You write custom rules or rate limits, or protect money paths (`[[operations]]`) and logins (`[[logins]]`) |
| [gateway/bola.md](gateway/bola.md) | Logged-in users could read other users' objects (BOLA) |
| [gateway/bans-and-deception.md](gateway/bans-and-deception.md) | You set up verified crawlers, automatic bans, honeypot traps or decoys |
| [gateway/hardening.md](gateway/hardening.md) | You tune protocol enforcement, security headers, origin authentication, data-leak blocking or exploit-success detection |
| [gateway/api-and-intel.md](gateway/api-and-intel.md) | You use session scoring, API discovery and OpenAPI enforcement, sensitive-data labels and log masking, country rules, or threat intel (CrowdSec, Suricata, Wazuh, feeds) |
| [gateway/waf.md](gateway/waf.md) | The WAF blocks something it should not, or misses something: scores, paranoia, exclusions, near-duplicates |
| [gateway/decision-endpoint.md](gateway/decision-endpoint.md) | You keep nginx or Envoy as the proxy and ask the gateway for decisions (`auth_request`, `ext_authz`) |
| [gateway/connections.md](gateway/connections.md) | The gateway terminates TLS itself (HTTP/2, JA4), proxies WebSockets, or you tune its connection limits |
| [gateway/lifecycle.md](gateway/lifecycle.md) | You reload the config, stop the gateway, keep its learned state across restarts, or use the admin port and console |
| [gateway/performance.md](gateway/performance.md) | You size it: throughput measured, memory bounds, the limits of this version |
| [OPERATIONS.md](OPERATIONS.md) | You run it day to day: the rollout from detect to prevent, decision-log queries, fixing a false positive, metrics and alerts, what to do during an attack |
| [USE-CASES.md](USE-CASES.md) | You embed the behavioural engine as a library in your own service, CLI or job |
| [CONFIG.md](CONFIG.md) | You set the engine's keys (`guard.toml`), for the library or the gateway's `guard_config` |
| `GATEWAY.md` | Never: the gateway reference's old address (not part of the site), kept as a pointer to `gateway/` for links from before 2026-12-09 |

## How it works

| Page | Read it when |
|---|---|
| [ML.md](ML.md) | You want to understand or retrain the behavioural engine: its features, its model, training on your logs, results on simulated traffic and their caveats |
| [ARCHITECTURE.md](ARCHITECTURE.md) | You want the one-page overview: components, project layout, a request's path through the layers, engine and WAF internals, concurrency, the gateway's own security model |
| [architecture/](architecture/README.md) | You go a level deeper: system context, the crates, design principles, a glossary, and the pages below |
| [architecture/gateway.md](architecture/gateway.md) | You change the gateway: its modules and tasks, the request pipeline, fusion and enforcement, intel, the challenge, shared state, failure modes |
| [architecture/engine.md](architecture/engine.md) | You change the behavioural engine: its API, `assess` step by step, the feature engine, the model, shared evidence, snapshots |
| [architecture/waf.md](architecture/waf.md) | You change the WAF: its API and modules, a request walked through, the per-value pipeline, analysers, multipart, cost, tests |
| [architecture/tooling.md](architecture/tooling.md) | You run or change the CLI, the evaluations, the red team, the tests, the benchmarks, CI or fuzzing |
| [architecture/extending.md](architecture/extending.md) | You add something: a WAF indicator, an attack class, a gateway layer, a config key, a feature, a feed, a metric, an admin endpoint |
| [architecture/target.md](architecture/target.md) | You restructure code: the target structure planned in 2026-11, its migration steps, which are done and which are left |
| [architecture/standards.md](architecture/standards.md) | You plan or review structural work: the engineering bar the code is held to, where it stands, and the plan in phases with their order |
| [architecture/structure.md](architecture/structure.md) | You plan a structural change: the map of the code, its problems ranked with evidence, the proposed product areas and the migration steps (proposed 2026-12-10, not yet approved) |
| [architecture/layout.md](architecture/layout.md) | You add or split a file: the 500-line rule, the folders, and how a move is shown to change nothing |

## Evidence and plans

| Page | Read it when |
|---|---|
| [LIVE-FINDINGS.md](LIVE-FINDINGS.md) | You want to know what it got right and wrong on real traffic: every review of a live deployment, every fault with its cause and status |
| [BENCHMARKS.md](BENCHMARKS.md) | You want results from tools and data we did not write (open-appsec, GoTestWAF, go-ftw, slowhttptest), with their caveats and the commands that reproduce them |
| [FEATURES.md](FEATURES.md) | You check whether a feature exists, how it is tested, and how it compares with open-appsec and Imperva; §3 holds our own measurements |
| [ROADMAP.md](ROADMAP.md) | You want the path to 1.0 and where each stage stands, the KPIs, the milestones, the risks and how the work is done |
| [RESEARCH.md](RESEARCH.md) | You want to know how OWASP CRS and open-appsec work, and what was taken from them |
| [../CHANGELOG.md](../CHANGELOG.md) | You upgrade: release notes and breaking changes, the unreleased work first |
| [../SECURITY.md](../SECURITY.md) | You found a vulnerability: how to report it privately |

## Outside docs/

| File | What it is |
|---|---|
| [`config/gateway.toml.example`](../config/gateway.toml.example) | The gateway's example config, every section commented; `--check` passes on it |
| [`config/guard.toml.example`](../config/guard.toml.example) | The behavioural engine's example config |
| [`deploy/helm/pattern-guard/README.md`](../deploy/helm/pattern-guard/README.md) | The Helm chart |
| [`deploy/grafana/README.md`](../deploy/grafana/README.md) | The Grafana dashboard |
| [`tools/redteam/README.md`](../tools/redteam/README.md) | The red-team harness and its scenarios |
| [`ui/README.md`](../ui/README.md) | The admin console's source |
