# Grafana dashboard

`pattern-guard-dashboard.json`: requests and blocks by action and layer, WAF findings
by class, challenges, the agent defence (near-duplicates, exploit successes, session
decisions, decoy touches), API security (BOLA, API alerts, sensitive answers), upstream
errors, rejected requests, TLS and WebSockets, reputation entries, CrowdSec, dropped
decision-log lines and the age of the last state save. A `job` variable selects
gateways.

Import it in Grafana (Dashboards → New → Import → upload the file) and pick your
Prometheus data source. Prometheus scrapes the gateway's admin port
(`../prometheus/prometheus.yml`); the alert rules are in
`../prometheus/pattern-guard-alerts.yml` (checked with `promtool check rules`).
