# Operations runbook

## Rollout: detect → challenge → prevent

| Week | Mode | What to do |
|---|---|---|
| 0 | — | Replay last week's access log: `pattern-guard replay --export stopped.jsonl access.log`. Look at the top flagged clients and their reasons; `stopped.jsonl` lists every request it would stop, with the reasons and, for a WAF finding, the `[[waf.exclusions]]` entry that leaves it out. |
| 1–2 | `mode = "detect"` | Gateway live and logging only. Review the decision log daily (queries below). Add exclusions and trusted actors. |
| 3 | `mode = "prevent"` with ML challenges | In `guard.toml` set `challenge_below = 0.95`, so most behavioural detections become challenges rather than blocks. WAF, deny-list and reputation blocks still block. |
| 4+ | `mode = "prevent"` | Watch `pattern_guard_requests_total` and support tickets. Tighten once false positives are rare. |

A challenge costs a real user a fraction of a second once per `challenge.ttl_secs`. A false
block costs a customer, so prefer challenges while you build confidence.

## Reading the decision log

Each line is JSON. The useful fields are `pattern_guard.action` / `layer` / `reasons` /
`waf` / `reputation`, plus `src_ip` and `http.url`. An enforced block also has
`pattern_guard.response_mode`: how it was answered (`[block_response]`); `http.status` is
the decided status even when the client got a uniform 403 or a fake 200.

```bash
L=/var/log/pattern-guard/decisions.jsonl
# what is being stopped, by layer
jq -r '.pattern_guard | "\(.action) \(.layer)"' $L | sort | uniq -c | sort -rn
# top clients mitigated
jq -r 'select(.pattern_guard.action != "allow") | .src_ip' $L | sort | uniq -c | sort -rn | head
# WAF hits by class and parameter
jq -r '.pattern_guard.waf[]? | "\(.class) \(.location)"' $L | sort | uniq -c | sort -rn | head -20
# everything about one request id (the id shown on the block page)
grep '"request_id":"6afea734-3"' $L | jq .
# how blocks were answered, and decoy touches (banned at once)
jq -r 'select(.pattern_guard.response_mode) | .pattern_guard.response_mode' $L | sort | uniq -c
jq -c 'select(.pattern_guard.reasons[]? | startswith("trap:decoy:"))' $L | head
# decoy touches and trap hits a browser made for a page (an embedded image, a prefetch,
# a clicked link) or a previewer fetched: logged, not banned; many from one page point at
# a prefetcher or an embed
jq -r '.pattern_guard.reasons[]? | select(startswith("trap-log:"))' $L | sort | uniq -c
# would-be mitigations while in detect mode
jq -c 'select(.pattern_guard.enforced == false and .pattern_guard.action != "allow")' $L | head
# API discovery alerts (shadow, zombie, change): lines of their own, without an action
jq -r 'select(.event_type == "api") | .pattern_guard.api | "\(.kind) \(.route) \(.param // "")"' $L | sort | uniq -c
```

Card numbers, IBANs, e-mail addresses, secrets, national ids and phone numbers in logged
values are masked (`4111********1111`, `j***@example.com`; `[log] mask`, on by default).
Which routes return such data: `curl -s localhost:9901/inventory | jq -r '.routes[] |
select(.data.sensitivity) | "\(.data.sensitivity) \(.route)"'`.

## Fixing a false positive

Find the request (by the block page reference, or by IP and time) and look at `layer`:

| `layer` | Typical cause | Fix |
|---|---|---|
| `waf` | A field legitimately contains code/HTML/SQL-like text (CMS editor, code paste) | A `[[waf.exclusions]]` for that path, field and class (the console's event drawer gives it ready to paste), or `waf.exclusion_packages = ["wordpress"]`. `exclude_params` / `exclude_paths` leave more uninspected. Raise `block_score` only as a last resort. |
| `waf`, reason `waf:near_duplicate …` | After a WAF block, the client sent a variant of the blocked value that is still suspicious, or `ban_after` different variants (typing edits of the previous value don't count, so a field rewritten several characters at a time after a false positive) | Fix the first block (above); then raise `waf.near_duplicate.ban_after`, set it to 0 (never ban), or `enabled = false`. |
| `exploit` | An answer that looked like an exploit's: a file or command output to a request that named the file or carried command-injection traces (an admin console that shows system files), or a probe answered very differently from the route's clean answers (a search whose suspicious-looking query returned far more results) | `exploit_detection.exclude_paths = ["/admin/"]`; raise `extra_records` / `size_factor` / `slow_secs`; or `action = "log"`. Fix the probe's cause too (the WAF finding, the challenge). |
| `api` | A request the OpenAPI spec doesn't allow under `[api] enforce_paths`: an undocumented route or method, or an undeclared parameter or field | The spec is out of date (update it with the deploy; the spec is read again on reload) or the client sends extra fields; run `enforce = "log"` first. |
| `crawler` | A client sent a search engine's or AI crawler's User-Agent from outside that crawler's published ranges (`[verified_bots]`) | Real crawlers come from their ranges; if a monitoring tool of yours borrows a crawler's name, give it its own `[[verified_bots.custom]]` entry or set `fake_action = "log"`. |
| `session` | A client or account went through recon, probes and mutation in order: a developer testing their own API (docs, then payloads), a security scanner you run yourself; `session:account blocked …` is a request whose token a decision blocked | Run security tests from an `access.allow` address; `POST /bans/unban` for the IP; raise `sessions.block_after` to 4, `block_accounts = false`, or `action = "log"`. |
| `behaviour` | Legit automation (monitor, partner, mobile app sync) or an unusual but valid usage pattern | In `guard.toml`: `[guard.actors."ip:x.x.x.x"] trusted = true`. For many such cases, label your logs and retrain (`pattern-guard train`). |
| `reputation` | Shared IP (carrier NAT, VPN) on a community blocklist | `access.allow`, or switch that source to challenge. |
| `deny_list` / `challenge_list` | Your own lists | Edit `[access]`. |

After the change: `pattern-guard-gateway --check`, then reload (`systemctl reload
pattern-guard-gateway`, or `SIGHUP`; see [gateway/lifecycle.md](gateway/lifecycle.md#reloading-the-config)).
A reload keeps what was learned; only the keys in `RESTART_ONLY` (listen addresses, the
decision-log file, the persistence path, a few caps, the upstream's CA file and HTTP/2) need a restart.

## Metrics and alerts

Scrape `admin_listen` `/metrics`. Example Prometheus rules:

```yaml
groups:
- name: pattern-guard
  rules:
  - alert: PatternGuardBlockSpike
    expr: sum(rate(pattern_guard_requests_total{action="block"}[5m])) > 5 * sum(rate(pattern_guard_requests_total{action="block"}[1h] offset 1d))
    for: 10m
    annotations: {summary: "Blocks 5× above yesterday: attack or false-positive wave — check decisions.jsonl"}
  - alert: PatternGuardUpstreamErrors
    expr: rate(pattern_guard_upstream_errors_total[5m]) > 1
    for: 5m
  - alert: PatternGuardCrowdSecDown
    expr: pattern_guard_crowdsec_up == 0
    for: 10m
  - alert: PatternGuardChallengeFailures
    expr: rate(pattern_guard_challenges_failed_total[10m]) > rate(pattern_guard_challenges_passed_total[10m])
    for: 15m
    annotations: {summary: "More failed than passed challenges — bots attacking the challenge, or a broken client"}
  - alert: PatternGuardStateNotSaved          # only with [persistence] path set
    expr: increase(pattern_guard_state_saves_total{result="error"}[30m]) > 0
    annotations: {summary: "Learned state can't be saved (disk full, permissions): a restart would lose it"}
```

Useful dashboard panels:
- requests by action (stacked);
- blocks by layer;
- WAF findings by class;
- challenge pass rate;
- reputation entries;
- decision time (`rate(pattern_guard_decision_seconds_sum[5m]) / rate(pattern_guard_decision_seconds_count[5m])`).

## During an attack

1. Check `/metrics` for which layer is firing (`pattern_guard_blocked_total{layer=...}`).
2. If it's a distributed flood that is still getting through, add the source ranges to
   `access.challenge` (or `deny`) and reload the config. CrowdSec will usually have the IPs within
   minutes if it's a known campaign.
3. If it's credential stuffing on `/login`, lower `challenge_below` in `guard.toml` so more
   behavioural detections are challenged.
4. Volumetric traffic that saturates your uplink can't be fixed on the server. Enable your
   CDN's or provider's DDoS protection.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Every request comes from the same IP (your proxy's) | `client_ip.trusted_proxies` is missing the proxy, or `client_ip.header` is wrong |
| Users solve the challenge but get it again | Their IP changed (mobile networks), several gateway instances with different `challenge.secret`, or cookies blocked |
| Rich-text or code fields are blocked | `[[waf.exclusions]]` for the path and field (or `exclusion_packages`) |
| 413 errors | Uploads larger than `max_body_bytes` |
| 502 / 504 | Upstream down or slower than `upstream_timeout_secs` |
| CrowdSec decisions not applied | `pattern_guard_crowdsec_up 0`: wrong `url`, wrong API key, or a port clash with the gateway |
| Feeds do nothing | The service user can't read the alert file, or `min_severity` filters everything out |

## Maintenance

- **Models:** retrain each quarter, or after big traffic changes. Evaluate on a different
  week (`pattern-guard replay --model new.toml next_week.jsonl`) before switching.
- **Logs:** `decisions.jsonl` is append-only, so rotate it with logrotate (`copytruncate`).
- **Upgrades:** read the CHANGELOG, run `--check`, roll instances one at a time.
