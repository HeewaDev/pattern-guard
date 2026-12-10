# Live findings

Faults and confirmations from real deployments. This is the list the product answers to:
every entry stays open until a fix is deployed and the same traffic no longer triggers it.

Rules:
- An entry is written from the decision log and metrics, never from memory. No addresses,
  identifiers or site names.
- A fault is closed only when (1) a regression test reproduces it and passes with the fix,
  and (2) the live log shows the same kind of traffic allowed for at least 7 days.
- A wrong block on a money path (payments, supplier callbacks, orders) is severity 1,
  equal to a missed attack.

## Deployment A: a production API (mobile app, supplier webhooks, staff portals)

Detect mode. Running: the WAF with `[waf.near_duplicate]`, the behavioural engine and
`[sessions]` (log). Also running, because they are on by default and act in detect mode too
([what detect mode still does](gateway/decisions.md#what-detect-mode-still-does)): `[protocol]` (judged,
not enforced), `max_body_bytes` and `[limits]` (refusals before any layer: 413, 408, 503,
400, 429) and the API inventory. `[bans]` is enabled in the config; in detect mode it logs
`would ban` and bans nothing (A-5). Gateway at commit `3c4b304` since 2026-12-02 00:06 UTC
(`b3c537c` from 2026-11-30 22:09 UTC, `395b45b` before).

### Review 1: first 22 hours (2026-11-29 22:02 to 2026-11-30 20:30 UTC)

| | |
|---|---|
| Requests | 14 357 |
| Would have been mitigated | 112 (0.78 %) |
| Correct | 107 |
| Wrong | 5 (3 blocks, 2 delays) |
| Mean decision time | 0.40 ms |
| Memory | 107 MiB |
| Upstream errors caused | 0 |

Correct: one address requesting about 100 secret and configuration files (`.env`, cloud
credentials, AI-tool settings), all answered 404 by the application; a crawler probing
`/.well-known` agent files; the deployment's own self-test.

Not measured: missed attacks. Allowed requests were not logged, so nothing can be said
about false negatives. The WAF saw no payload attack, only path probes.

### Faults

| Id | Severity | What happened | Layer and reasons | Cause | Status |
|---|---|---|---|---|---|
| A-1 | 1 | A supplier's webhook (`POST`, server to server, answered 200) would have been blocked twice and delayed once, from two supplier addresses | behaviour: `shared_evidence_only`, `client_new_actor_share`, `cold_write` | Reproduced (risk 0.937, the live value, same reasons). Needs nothing but the webhook itself: a first-contact write from a client whose user agent had no other traffic in the last minutes. `cold_write` adds +3.53 log-odds (the same request as a `GET` scores 0.25) and `client_new_actor_share` is 1.0 because its pool is this one request. A write-only client never reads, so `cold_write` never clears. The second address's 0.864 was not matched (0.937 here) | fixed in the engine: 0.821 with `adaptive.evidence_half`, 0.095 (allowed) once the route is declared as called by servers (`[clients]`, `kind = "server"`). Deployed 2026-11-30 22:09 UTC. **Closed 2026-12-08:** 37 webhook deliveries in eight days, all allowed, the highest risk 0.095 (see the closing review below) |
| A-2 | 1 | A mobile-app user's first two requests (answered 200) would have been blocked and delayed | behaviour: `shared_evidence_only`, `client_new_actor_share`, `actor_fail_ratio`, `client_fail_ratio` | Reproduced (0.958 and 0.773; live 0.956 and 0.77, same reasons and order). The first hypothesis (many installs share one user agent) was wrong. The condition: the address's only earlier request failed (one 401 or 404) and the app's user agent had almost no other traffic for about 10 minutes. One failure out of one answer makes `actor_fail_ratio` 0.40 (+2.93) and the sparse pool makes `client_new_actor_share` 0.5 (+4.72). With 30 other app sessions in the window the same user scores 0.30 and is allowed. Which request failed live is unknown | fixed in the engine (`adaptive.evidence_half`): the same history now scores 0.442 and 0.185, forwarded. Deployed 2026-11-30 22:09 UTC. **Closed 2026-12-08:** 4 164 app requests in eight days, all allowed, 158 of them answered 4xx (see the closing review below) |
| A-3 | 2 | The fallback for uncertain behaviour is a proof-of-work challenge, which neither a mobile app nor a server can solve. With the challenge enabled, A-1 and A-2 would still fail | design | The engine has one idea of a legitimate client: a browser | fixed: `[clients]` declares each route's clients (browser, app, server), and an engine that is only unsure never blocks. Deployed 2026-11-30 22:09 UTC with every route `app` and the webhook routes `server`. **Closed 2026-12-08:** in eight days no app or webhook request was delayed or blocked, and no challenge was issued |
| A-4 | 2 | False negatives can't be measured on this deployment | observability | `log.include_allowed` was off | turned on 2026-11-30 20:44 UTC. **Closed:** every review since 2026-12-01 reads the allowed lines (71 991 in the closing review below) |
| A-5 | 2 | The scanner made about 100 requests that would each have been blocked, and no ban was recorded: `/bans` is empty. In detect mode the repeat-offender ban is neither applied nor noted, so the ban logic can't be judged before enforcing, and a would-be ban of a real user would not be seen either | bans | `proxy/mod.rs`: `record_block` runs only when enforcing. The deployment's own config comment says detect mode records "would ban" entries; it does not | fixed in the gateway: the block that reaches `bans.threshold` is logged with `would ban for <n>s`, and nothing is banned. Deployed 2026-12-02 00:06 UTC. **Closed 2026-12-05:** a live scan (240 requests in 4 s) logged `would ban for 600s` and nothing was banned (see days 3 and 4 below) |
| A-6 | 1 | A supplier's webhook carries its secret as a path segment (that supplier does not sign its deliveries), and the decision log wrote it in clear: 3 lines in the first day. Turning on `log.include_allowed` would have written it on every delivery | log masking | `mask_url` masked a token only in the segment right after a credential word (`/webhooks/<token>`); here a provider name sits between (`/webhooks/<provider>/<token>`) | fixed (`b3c537c`): past `/webhooks/` or `/hooks/` a token is masked wherever it sits. Deployed 2026-11-30 22:09 UTC; a made-up secret sent afterwards was logged masked. The old lines were rewritten with the segment removed on 2026-12-01. **Closed 2026-12-08:** no webhook secret and no other credential in eight days of the log (see the closing review below). The secret itself was not rotated: the owner's decision, an accepted risk |
| A-7 | 2 | The gateway's container runs with an open-file limit of 1 024 (15 in use when read, 2026-12-01). A proxied request takes two descriptors, so about 500 requests or held connections at once exhaust it; in the slowhttptest runs a gateway at that limit refused new clients for about a minute a wave under slow read | deployment (container defaults) | Docker's default soft limit; the compose file we shipped did not set `ulimits: nofile`, and the gateway said nothing at start. On this deployment a reverse proxy sits in front and holds the client connections, so the gateway sees only its pooled ones: low exposure today | fixed: the shipped compose file sets 65 536 and the gateway warns at start below 4 096. Deployed 2026-12-02 00:06 UTC with the same line in the deployment's compose file: the running container reads 65 536 and starts without the warning. Closed by that reading (a setting, not a decision on traffic) |
| A-8 | 2 | A mobile-app user would have been delayed (risk 0.627) on reopening the app after 49 idle minutes (answered 304) | behaviour: `actor_fail_ratio`, `low actor_burst`, `actor_fail_count` | The access token had expired: the app's first parallel requests got two 401s, then it refreshed the token and every later request scored under 0.01. The same user's resume 49 minutes earlier, also with two 401s, scored 0.106 at most. **Not reproduced:** a fresh engine fed the same history, with or without eight hours of other app users on those routes, gives the same reasons at 0.02. The live score rests on what the engine has learned on this deployment in eight days, which a test does not rebuild | open. Watched since the closing review (the app's highest score was then 0.597). Not a block, and the behavioural engine stays in detect mode in stage 2. Next: replay these requests against a copy of the live engine state (the owner's data: ask first) |

### What the reproduction shows

Both faults are one defect: ratio features computed over one or two observations are read as
if they were measured on busy traffic. The built-in model was trained on three hours of dense
simulated traffic; on a deployment with a request every few seconds, a single failed answer or
a single new address moves a ratio from its trained mean (0.04 to 0.14) to 0.4 to 1.0. Any
rarely seen client is exposed, not only webhooks and the app.

Tested by us only: the reproduction runs on the engine with a hand-built history. The engine
code is the deployed one (`git diff 395b45b HEAD -- crates/engine/src` is empty).

### Upgrade to `b3c537c` (2026-11-30 22:09 UTC)

The fixes for A-1, A-2, A-3 and A-6 went live together, still in detect mode. The API's
health was requested twice a second through the swap: 85 of 85 answers were 200. The engine's
learned state was restored (31 actors, 23 routes). A made-up webhook secret sent afterwards was
logged masked. The seven clean days start here; the earliest close is 2026-12-07.

### What these change

- The behavioural engine must not be enforced on this deployment until A-1 to A-3 are closed.
  They closed on 2026-12-08; the next step is the roadmap's stage 2, the WAF in prevent mode
  with the behavioural engine still in detect mode (`detect_layers = ["behaviour"]`).
- Every later review adds a section here, with the same table.

### Log audit and day 1 after the upgrade (2026-12-01, to 18:19 UTC)

Asked for by the owner after A-6: no secret in any log. Every line of both logs was read by a
script that prints counts and shapes only, never a value.

| | Decision log since the upgrade | Decision log before it | Reverse proxy's access log |
|---|---|---|---|
| Lines | 6 161 | 1 200 | 21 962 |
| Webhook path secrets in clear | 0 | 4 (3 real, 1 made up), now removed | 0 |
| Signed tokens, e-mail addresses, SIM numbers in a path, query, user agent, reason or WAF sample | 0 | 0 | 0 |
| Token-like values left | 0 | order references (2 paths, 2 searches) | file names of static assets, framework cache keys, order references |

Where this application's secrets travel, from its code: one webhook path segment, the token of
a delivery link (a path segment on the API and on the website; whoever holds it can install the
product for 24 hours), query parameters named `token` and the like, and request bodies. A
made-up value of each was run through `mask_url`: all masked. No customer opened a
delivery link in the period.

Found on the way:

- The reverse proxy's own access log (not ours) masked the webhook segment and the query
  parameters but not the delivery token's path segment. Nothing was written, because no link
  was opened. The deployment's filter covers it since 2026-12-01 18:27 UTC: a made-up
  token sent to the API and to the website afterwards was written masked in both logs.
- Not masked, by design so far: a phone number or a SIM number typed into a staff search
  (`?q=`, `?search=`). None occurred. No change until one does.
- A-1 happened once more on the old build, five minutes before the upgrade: a payment
  provider's callback (answered 200) would have been blocked, risk 0.937, the same reasons.
  The same provider's next callback, on the new build, scored 0.021 and was allowed. This is
  the first live answer to A-1; the path-secret supplier has not delivered since the upgrade.

Decisions since the upgrade: 6 033 allowed, 9 would have been mitigated (7 WAF blocks: 6 on
paths answered 404 and 1 on the deployment's own self-test; 2 delays on probes for an admin
login that does not exist). None wrong. No 502, 503 or 504 in the decision log in either period.
The gateway's own refusals never reach the decision log; its counters since the upgrade
(read 2026-12-01): 0 bodies too large (413), 0 body timeouts, 0 over the body budget, 0 over
the in-flight limit, 0 upstream errors.

### Upgrade to `3c4b304` (2026-12-02 00:06 UTC)

Still detect mode, the same configuration file. The build brings the fixes for A-5 and A-7,
the header fix below, the write timeout, the counters for refusals before inspection and
four more WAF classes. The behavioural engine's code is the one deployed on 2026-11-30, so
the clean days of A-1 to A-3 and A-6 run on.

| | |
|---|---|
| API health through the swap, twice a second | 116 of 116 answers 200 (slowest 5.5 s) |
| Learned state | restored: 52 actors, 37 API routes |
| Open-file limit in the container | 65 536 (1 024 before) |
| A made-up webhook secret and a made-up delivery token, sent afterwards | both logged masked; neither value is in the decision log or the reverse proxy's log |
| Counters a minute later | 0 upstream errors, 0 refusals of any kind |
| Reverse proxy's last 400 access lines | no 5xx |

**A missed-attack class, found by an outside test suite and not by live traffic:** until
this build, a request header holding one byte outside visible ASCII was left out of WAF
inspection altogether (see [BENCHMARKS.md](BENCHMARKS.md), go-ftw). The deployment ran
with it from 2026-11-29 to this upgrade, in detect mode, so nothing depended on it; the
decision logs of that time can't say whether anyone used it, because such a header left no
finding. Checked on live after the upgrade: an XSS cookie followed by a non-ASCII byte is
logged as a would-be WAF block at `cookie:a`.

### Days 3 and 4 on `3c4b304` (2026-12-04 22:02 to 2026-12-05 19:58 UTC)

The decision log's current file; earlier days are rotated daily and kept compressed beside it.
Read by a script that prints counts and shapes only.

| | |
|---|---|
| Lines (every request: allowed ones are logged) | 5 778 |
| Allowed | 5 559, of them 5 515 answered 2xx or 3xx; the highest risk among those was 0.16 |
| Would have been mitigated | 219 (208 blocks, 11 delays), all on requests answered 4xx, from 2 addresses |
| Supplier webhooks | 1 delivery (`POST`, answered 200), allowed at risk 0.095: the value A-1's fix gives |
| 5xx answers | 0 |

The 219: one scanner sent 240 requests in 4 seconds (WordPress and framework probes, all 404),
218 of them judged by the behavioural engine; one other address asked for `/.env` and met the
WAF. **A-5 seen live:** the scanner's block that reached `bans.threshold` carries
`would ban for 600s`, and its later requests were judged as before (no `deny_list` decision),
so nothing was banned. A-5 is closed by this line. No wrong decision in the window.

### Closing review: eight days on the fixes (2026-11-30 22:09 to 2026-12-08 22:49 UTC)

Every daily file of the decision log since the upgrade to `b3c537c`, read by scripts that
print counts and shapes only (no address, path, token or user agent), and the gateway's
counters.

| | |
|---|---|
| Lines (every request) | 72 234, all in detect mode, none enforced |
| Allowed | 71 991. Of the 71 418 answered 2xx or 3xx, 6 scored in the warning band (0.3 to 0.6) and none higher |
| Would have been mitigated | 243 (226 blocks, 17 delays). 240 were on requests answered 4xx, from at most 16 addresses (scanners and probes). The 3 answered 200 were our own tests on the health route: the rollout self-test at each upgrade and the cookie check of 2026-12-02 |
| Supplier webhooks | 37 deliveries (`POST`, all answered 2xx), all allowed; the highest risk 0.095 |
| Mobile app | 4 164 requests, all allowed. Of the 3 991 answered 2xx or 3xx, 2 scored in the warning band; the highest was 0.597 (a delay starts at 0.6) |
| 5xx answers | 16, all on 2026-12-02 between 14:00 and 16:00 UTC (15 × 503, 1 × 502, `POST`, 15 of them from the app), all allowed. They came from the application: since its start (2026-12-02 00:06 UTC) the gateway counts 0 upstream errors, 0 internal errors and 0 refusals |
| Secrets in the log | Webhook paths: no token left unmasked. Other long path segments: 1 282 UUIDs, each after an ordinary resource word (orders, customers, notifications and the like; none after a credential-like word), and lowercase slugs. These are identifiers, not credentials |
| Probe-shaped paths (`/.env`, `.php`, `../` and the like) | 181: 164 would have been blocked or delayed, and 17 were allowed by the behavioural engine. All 181 were answered 4xx |

No wrong decision in the eight days. A-1, A-2, A-3 and A-6 meet the closing rule (a
regression test that reproduces them, and seven clean days of the same traffic) and are
closed, and so is A-4. One thing to watch: the app's highest score, 0.597, sits just under
the delay threshold. The behavioural engine stays in detect mode on this deployment.

### Days 9 and 10 (2026-12-08 22:49 to 2026-12-10 15:59 UTC)

Same method: the decision log's lines, by scripts that print counts and shapes only, and the
gateway's counters.

| | |
|---|---|
| Lines (every request) | 16 309 from 65 addresses, all in detect mode, none enforced |
| Would have been mitigated | 19 (17 blocks, 2 delays), all by the behavioural engine. 18 were one scanner's probes (`wp-login.php` under seven folders, and the root), all answered 404, with one `would ban for 600s`. The other is A-8 |
| Mobile app | 1 355 requests; 1 delayed (A-8), 2 in the warning band (0.3 to 0.6), the rest under 0.3 |
| Supplier webhooks | all allowed, the highest risk 0.056. Two deliveries were answered 502 on 2026-12-10 at 13:14 UTC, 10 s apart, between deliveries answered 200, and the next, 11 s later, got 200. They came from the application: the gateway counts 0 upstream errors, 0 internal errors and 0 refusals since its start |
| WAF | no finding on any request: no payload attack in these two days |

One wrong decision, a delay (A-8). The WAF had nothing to judge, so these days say nothing
yet about prevent mode for it.
