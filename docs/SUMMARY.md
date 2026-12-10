# Summary

[Pattern-Guard documentation](README.md)

# Using it

- [Use cases](USE-CASES.md)
- [Deployment](DEPLOYMENT.md)
- [Gateway reference](gateway/README.md)
  - [Quick start and decisions](gateway/decisions.md)
  - [Client IP and verified identity](gateway/identity.md)
  - [Rules, rate limits, operations and logins](gateway/rules.md)
  - [Object-level authorization (BOLA)](gateway/bola.md)
  - [Crawlers, bans, traps and deception](gateway/bans-and-deception.md)
  - [Protocol, headers, origin, leaks and exploits](gateway/hardening.md)
  - [Sessions, APIs, sensitive data, countries and intel](gateway/api-and-intel.md)
  - [Tuning the WAF](gateway/waf.md)
  - [The decision endpoint](gateway/decision-endpoint.md)
  - [TLS, WebSockets and connections](gateway/connections.md)
  - [Reload, shutdown, persistence and admin](gateway/lifecycle.md)
  - [Performance and limits](gateway/performance.md)
- [Engine configuration](CONFIG.md)
- [Operations](OPERATIONS.md)

# How it works

- [Behavioural ML](ML.md)
- [Architecture overview](ARCHITECTURE.md)
- [Architecture in depth](architecture/README.md)
  - [Gateway](architecture/gateway.md)
  - [Engine](architecture/engine.md)
  - [WAF](architecture/waf.md)
  - [Tooling](architecture/tooling.md)
  - [Extending](architecture/extending.md)
  - [Target structure](architecture/target.md)
  - [File layout, 500 lines a file](architecture/layout.md)
  - [Engineering standards and the plan](architecture/standards.md)
  - [Structure: map, problems, target (proposed)](architecture/structure.md)

# Project

- [Features and status](FEATURES.md)
- [Live findings](LIVE-FINDINGS.md)
- [Benchmarks](BENCHMARKS.md)
  - [open-appsec](benchmarks/openappsec.md)
  - [GoTestWAF](benchmarks/gotestwaf.md)
  - [go-ftw (OWASP CRS tests)](benchmarks/goftw.md)
  - [slowhttptest](benchmarks/slowhttp.md)
- [Roadmap](ROADMAP.md)
- [Research](RESEARCH.md)
