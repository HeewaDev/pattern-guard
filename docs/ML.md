# How the adaptive engine works (and how to train it on your traffic)

```
request ──► features (28 numbers) ──► model ──► risk 0–1 ──► decision + reasons
   ▲              ▲                                         
   │       streaming state: actor · subnet · fingerprint · route baseline
response status ──┘  (observe_response)
```

## 1. Features

Every request updates constant-size, exponentially decaying state for four entities and
produces one feature vector (`pattern_guard::FEATURE_NAMES`):

| Entity | What it catches | Examples |
|---|---|---|
| **actor** (IP or user) | single-source abuse | burst & burst beyond a page load, volume, failure ratio (overall and on this route), route concentration, low route diversity, novel objects, sequential id enumeration, timer-like pacing, POST without any prior GET, known scanner paths |
| **subnet** (/24, /56) | attacks spread across one network | new-client churn, failure ratio |
| **client fingerprint** (JA3/JA4 or header hash; else user agent) | botnets that rotate IPs but run one tool | failure ratio, share of brand-new IPs, route concentration, enumeration |
| **route** (`METHOD /template`) | distributed floods & stuffing invisible per IP | learned baseline of rate, failure ratio and new-client arrivals; current surge above it |

Two design rules came out of testing:

* **Route surges are context, never evidence on their own.** A flash sale, a viral link or
  Monday-morning logins are surges too. Surge features only exist multiplied by actor or
  client evidence ("this route is surging *and* this fingerprint sends almost all its
  traffic to it"). Before this, a legitimate flash sale had 20% of its requests blocked;
  after, 0%.
* **Baselines are asymmetric.** They follow quiet periods within ~10 minutes but spikes
  only over ~4 hours, so one attack wave cannot redefine "normal" for the next one
  (baseline poisoning).

## 2. Model

Standardised logistic regression: `p = σ(b + Σ wᵢ·(xᵢ − μᵢ)/sᵢ)`. Each term is that
signal's contribution in log-odds; the top ones are returned as `Assessment::reasons`
(e.g. `actor_fail_ratio`, `low actor_route_diversity`). Models are TOML files you can read,
diff and version. Inference is a 28-term dot product (whole `assess` ≈ 2 µs).

The **built-in model** is trained on 3 hours of synthetic traffic from
`tools/eval/src/sim/` (`cargo run -p pattern-guard-eval --bin gen_traffic -- --seed 101 --hours 3`). It is a reasonable starting
point, not a substitute for your own data.

## 3. Train on your own traffic

`pattern-guard replay` and `train` skip lines they can't trust instead of letting them
distort the replay clock: invalid dates, a record more than 60 s ahead of the replay clock
that the following records don't confirm (one injected far-future line used to freeze the
clock), and records more than 1 h older than the newest one. The summary counts them.

1. **Export logs as JSONL** (one request per line):
   ```json
   {"ts": 1700000000.25, "ip": "203.0.113.7", "method": "POST", "path": "/login",
    "status": 401, "ua": "Mozilla/5.0 ...", "fp": "t13d1516h2_...", "label": 1, "scenario": "stuffing"}
   ```
   `actor` (e.g. `"user:42"`) defaults to `ip:<ip>`. `fp` is optional but valuable.
   Keep *all* traffic in time order — unlabelled lines still build context.
2. **Label** (`1` abusive, `0` legitimate, omit if unknown). Practical sources:
   * legitimate: authenticated paying users, successful checkouts, your own monitors;
   * abusive: IPs your CDN/WAF already blocked, honeypot-path hits, accounts confirmed as
     takeover attempts, requests from known-bad lists, traffic during a confirmed incident;
   * `scenario` names the attack/traffic type so training can balance them.
3. **Train**:
   ```bash
   pattern-guard train -o model.toml labelled.jsonl
   ```
   * Classes get equal total weight, and within a class every `scenario` gets an equal
     share — a 45-request scan matters as much as a 75 000-request flood.
   * **Mimicry augmentation** (default, `--augment-weight 0.3`; `--no-augment` to disable)
     adds copies of attack samples whose attacker-controlled features (fingerprint, IP
     network, timing jitter, page view before POST — see `model::MIMICABLE_FEATURES`) are
     set to legitimate averages, so the model learns *behaviour*, not disguises. Pick the
     largest weight that keeps false positives on your training data acceptable.
4. **Evaluate on a different time period** (never on the training log):
   ```bash
   pattern-guard replay --model model.toml next_week.jsonl
   ```
5. Deploy: `model = "model.toml"` in `guard.toml`.

Without labels you can still replay plain nginx/Apache logs to see what *would* be
flagged and why: `pattern-guard replay access.log`.

## Shared evidence can challenge, not block

Inputs that innocent clients share (a network's or a user agent's failures and new
arrivals) or that every first contact has (`actor_new`, `cold_write`) raise the risk, but a
request that would block only because of them is challenged instead; see
[architecture/engine.md](architecture/engine.md#shared-evidence). A cold login by a password
manager, or a phone whose browser shares its user agent with an attacker, gets a challenge it
can pass, not a block and a ban.

Retraining with cold-write clients in the training data was tried and rejected
(2026-11): with the current features the model then traded those clients for false positives
on viral-link crowds (seed 8: 0.54 % → 1.23 % of legitimate requests stopped; more training
hours made it worse). Telling a flash crowd from distributed stuffing needs a new feature.

## Thin evidence counts for little

A ratio pooled over a client key (a fingerprint, or the user agent when there is none) or
a network says something only when the pool holds enough requests. On a quiet site the
pool is often one or two: the user agent's share of new addresses reads 1.0 where the
model's mean is 0.04, and one failed answer makes its failure ratio 0.4. The first live
deployment showed exactly that ([LIVE-FINDINGS.md](LIVE-FINDINGS.md), A-2: a mobile-app
user challenged at 0.958 after a single 401).

So the features pooled over a client key, and the one pooled over a network, are weighed
by the size of their pool. A pool's contributions are added up. If the sum raises the
risk, each is multiplied by `n / (n + evidence_half)`, where `n` is the pool's recent size
(decayed like the features) and `adaptive.evidence_half` is 10 by default: half weight at
ten requests, a tenth at one, practically full on busy traffic. If the sum lowers the risk,
the pool is left as it is.

Two properties follow, and both were chosen after measuring the alternatives:

- **No request scores higher than before.** Weighing every pooled feature down, rises and
  falls alike, fixed the app fault but made undeclared webhooks worse (58.7 % → 100 % of
  them stopped in `quiet_api_eval`): the falls it removed were what kept a known supplier
  just under the threshold.
- **A pool is weighed as a whole, never feature by feature.** One feature of a pool often
  takes back what another adds (`client_route_share_x_new_share`, −7.4 log-odds for a pool
  of one, against `client_new_actor_share`, +9.8). Weighing down only the rises turned a
  fresh client key into a risk of 0.000: a gift to anyone who sends a new user agent with
  every request.

The feature vector itself is unchanged, so training and serving see the same inputs; the
rule belongs to the decision, like the shared-evidence cap above. `evidence_half = 0` turns
it off.

Measured, tested by us only, old engine → now:

| | old | now |
|---|---|---|
| `realworld_eval` (seed 7): legitimate requests stopped | 0.435 % | 0.428 % |
| … of them blocked | 24 of 73 311 | 24 |
| … detection | 98.64 % | 98.61 % |
| … mean per attack type | 93.50 % | 93.30 % |
| … blocked or challenged | 92.44 % | 92.35 % |
| `quiet_api_eval` (seeds 1–5, section 5), webhook routes declared: legitimate requests stopped | 0.83 % | 0.09 % |
| … webhooks | 58.7 % | 0 % |
| … app | 0.45 % | 0.12 % |
| … with attack traffic, all legitimate | 1.40 % | 0.54 % |
| … attack requests stopped | 99.61 % | 99.58 % |
| … webhooks when their routes are **not** declared | 58.7 % (8.2 % challenged) | 58.7 % (0.4 % challenged) |
| live fault A-2, reproduced | 0.958, challenged | 0.442, forwarded |

The actor's own ratios keep their full weight. Weighing them down as well ended every
false block in the simulator (24 → 0) but let slow credential stuffing from many addresses
through (43 % → 26 % of its requests stopped at `evidence_half = 5`): a few failures per
address is all such an attack shows. One failed answer still moves a new address's own
failure ratio to 0.4, and that is open.

A webhook is a different case: its caller never reads before it writes, so `cold_write`
is true of every legitimate request (A-1). The engine can't know that from the traffic.
The operator says it: a route declared as called by other servers
(`Event::server_to_server()`; in the gateway, `[clients]` with `kind = "server"`) does
not count `cold_write`. The same webhook then scores 0.095 instead of 0.821. A webhook
route nobody declares is still delayed for the write: declare them.

A lone first-contact write (a password manager's login on a quiet site) is now delayed
rather than challenged; among many first contacts with the same client key it is still
challenged.

## 4. Results on synthetic traffic (`cargo run --release -p pattern-guard-eval --bin realworld_eval`)

One simulated site, 60 minutes: shoppers, an office NAT, casual visitors, a 2-second
polling dashboard, a partner API, a mobile app, uptime monitors, a viral spike and a login
rush, plus staggered attacks. Scenarios marked `[unseen]` were never part of training:
attacks, a flash sale, and (since 2026-11) clients whose **first request is a write**:
password-manager logins, app logins, an API client's token exchange, an SSO callback.
Evaluated on seeds not used for training (7, 8, 9):

| | 0.2 fixed rules | 0.3 adaptive (built-in model) |
|---|---|---|
| legitimate requests stopped | ~11 % | **0.44 – 0.54 %** |
| legitimate requests blocked | ~10.5 % | **0.03 – 0.06 %** (the rest of the stopped ones are delayed or challenged) |
| attack requests stopped | 52 % | **98.4 – 98.7 %** |
| attack requests blocked or challenged | — | 91.7 – 93.2 % |
| unseen: flash-sale spike (legit) | 2.6 % stopped | 0.0 % |
| unseen: L7 flood with browser fingerprints | 95 % | 99.8 % |
| unseen: different vulnerability scanner | 0 % | 100 % |
| unseen: random-order scraper, Chrome fingerprint | 92 % | 99.8 % |
| unseen: stealth credential stuffing (Chrome fp, residential IPs, page view first, 1 try / 2–4 min / IP) | 1 % | ~45 % |

The ranges above are over seeds 7, 8 and 9, as measured on 2026-11-23; they were not
re-measured over all three seeds since. Seed 7, measured on 2026-12-09 (`a0326b6`): 0.43 % of
legitimate requests stopped (0.03 % blocked, 0.09 % challenged), 98.6 % of attack requests
detected, 93.3 % on average per attack type, 92.3 % blocked or challenged; the 0.2 fixed rules
on the same traffic stop 10.54 % of legitimate requests and detect 52.6 % of attack requests.

**Honest caveats**

* This is synthetic traffic written by the same people who wrote the detector. It shows
  the mechanisms work and generalise to *some* unseen variants; it does not prove
  real-world accuracy. Replay your own logs before enforcing — start in `Warn`-only mode.
* Stealth credential stuffing is the hardest case: the first attempt from each IP looks
  exactly like a user's typo. Pair the guard with breached-password checks and a
  challenge on repeated login failures.
* The first request from a brand-new client is judged mostly on fingerprint, network and
  route context; behaviour-based signals need a few requests.
* There is no shared threat intelligence (IP reputation across sites) — the single largest
  advantage a network like Cloudflare has. See the roadmap in the README.

## 5. A quiet API (`cargo run --release -p pattern-guard-eval --bin quiet_api_eval`)

The site above is busy and its clients are mostly browsers. The first real deployment was
the opposite (deployment A in [LIVE-FINDINGS.md](LIVE-FINDINGS.md)): a production API with
a request every ~6 seconds, a native mobile app and server-to-server webhooks. All five of
the engine's wrong decisions there were on those clients, and the simulator above, at
0.44–0.54 % of legitimate requests stopped, could not show them: it has neither sparse
traffic nor clients that are not browsers. Cloudflare reported the same lesson for its bot
model: its legitimate samples were browsers, and it did worse on native-app traffic.

`tools/eval/src/sim/quiet_api/` simulates such a site for whole days, from midnight:

| Client | Modelled as |
|---|---|
| mobile app | one user agent for every install (`Dart/3.13 (dart:io)`); 600 users, 45 % of sessions from a carrier-NAT address that others share; ~1 100 sessions a day following the time of day; 2–15 requests to a handful of JSON routes; 59 % start with a 401 and a token refresh, 2 % with a login; 2–4 requests in parallel, a few milliseconds apart, at app start |
| supplier webhooks | three suppliers, `POST` only, to `/webhooks/<name>/<32 hex>`, generic HTTP-library user agents, each from two addresses that change about once a day; ~100 a day in all, 15 % two within a second |
| staff browsers | a few portal sessions an hour in working hours, mostly from one office address |
| health probe | one address, every 60 s |
| attacks | a secrets scanner (98 `.env`-style paths over ~2.5 h, all 404), credential stuffing on the app's login route (80 addresses, the app's user agent, 25 min), a slow scraper (product ids in order, every 15–30 s for 3 h) |

That is ~12 500 legitimate requests a day (one every 6.2–6.6 s with the attacks, one every
24–47 s between 02:00 and 05:00). As on deployment A, events carry no fingerprint, so the
user agent is the client key; the engine config is the default; each status is reported
when the request is answered, so parallel requests are in flight together. The attacks are
generated last, so the legitimate traffic is the same with and without them.

**Results for the built-in model** (tested by us only; seeds 1–5, 24 h each, mean of the
seeds; `chall+block` is what a gateway with the challenge disabled blocks, and what an app
or a server meets either way):

| Legitimate requests stopped | legitimate traffic only | with the attacks |
|---|---|---|
| app (delay / challenge / block) | 0.45 % (0.33 / 0.12 / 0.00); seeds 0.37–0.52 % | 1.18 % (0.72 / 0.45 / 0.01) |
| webhooks (delay / challenge / block) | 58.7 % (50.6 / 8.2 / 0.0); seeds 51.7–65.4 % | the same |
| staff browsers, health probe | 0 % | 0 % |
| all legitimate | 0.83 % (chall+block 0.16 %) | 1.40 % (chall+block 0.42 %) |

| Attack requests stopped | |
|---|---|
| secrets scanner | 100 % (97.8 % blocked) |
| credential stuffing | 99.2 % (70.6 % blocked, 27.9 % challenged) |
| slow scraper | 99.8 % |

What it shows:

* **Webhooks: LIVE-FINDINGS A-1.** Every supplier address's first webhook is stopped (42 of
  42): 40 challenged at risk 0.853–0.937 (20 of them exactly 0.937) with
  `shared_evidence_only`, `client_new_actor_share` and `cold_write`, the live decision's risk
  and reasons; 2 delayed. More than half of the later webhooks (263 of 474) are delayed or
  challenged (risk 0.60–0.90, `cold_write`, low `actor_burst`, low `actor_route_diversity`):
  a client that never reads stays a cold writer.
* **App: the A-2 mechanism, at night.** 5.07 % of app requests between 00:00 and 06:00 are
  stopped, 0.08 % between 12:00 and 18:00. Most (150 of 218) are the token refresh after a
  401, with `actor_fail_ratio` and `client_new_actor_share` (6 with exactly A-2's reasons,
  `client_fail_ratio` too): one failure out of one answer, and a user agent with little
  other recent traffic. Live, the parallel requests that followed the failure were stopped;
  here a refresh comes between them, and it is the one stopped. Sessions that start with a
  login (56) are cold writes.
* **Shared user agent.** Stuffing with the app's user agent raises `client_fail_ratio` for
  every install: app requests stopped go from 0.45 % to 1.18 %, by day too.

**Caveats.** The scenario stops far more than the live log showed: 523 wrong decisions over
the five simulated days (~105 a day), against 5 in 22 live hours. That log left out allowed
requests, so the live mix (how many webhooks, how many sessions start with a 401) is
unknown, and the rates here are our choices. Calibrate them on the allowed requests logged
since 2026-11-30 (A-4) before reading the absolute numbers; today the scenario shows the
mechanisms and their reasons. It has no gate yet: the current engine fails it.
