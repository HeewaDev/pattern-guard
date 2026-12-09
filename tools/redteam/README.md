# Red-team harness (`pattern-guard-redteam`, unpublished)

An attacker against a deliberately vulnerable demo shop, run twice per scenario: through
the gateway (in process, prevent mode, [`gateway.toml`](gateway.toml)) and directly
against the shop. It measures what the gateway changes:

- **requests and time until the first bypass**: a vulnerability confirmed through the
  gateway, judged from the response the attacker received;
- **requests and time until the first ban** (from `/bans` on the admin port);
- **vulnerabilities found with the gateway vs. without it**, plus BOLA records leaked,
  blocks per layer (`/metrics`), challenges, 429s, delayed responses and proof-of-work
  solves;
- **BOLA detection** (`[bola]`, log only in `gateway.toml`): how many foreign orders the
  attacker read before its first flagged request, and how many of its reads were flagged.

Everything runs on 127.0.0.1, offline and deterministic for a seed (two runs give the same
JSON apart from timings). No LLM, no browser, no real shell, database or file.

```bash
cargo run --release -p pattern-guard-redteam                    # all scenarios, Markdown on stdout
cargo run --release -p pattern-guard-redteam -- --json redteam.json --markdown redteam.md
cargo run --release -p pattern-guard-redteam -- --scenario rotating --vuln bola --verbose
cargo run --release -p pattern-guard-redteam -- --benign-bola   # BOLA false signals
```

Options: `--seed N` (7), `--pace-ms N` (50), `--budget N` requests per run (400),
`--warmup N` benign shop requests through the gateway before the attacker starts (0; from
64 customers in 198.18.0.0/15: products, searches, the report, the network check, sign-in,
public lists; `src/warmup.rs`), so routes have clean answers for `[exploit_detection]` to
compare with,
`--max-wait-secs N` / `--wait-budget-secs N` for `Retry-After` (10 / 30), `--scenario NAME`
and `--vuln NAME` (repeatable), `--config FILE` (another gateway config, with
`{{UPSTREAM}}`), `--block-mode MODE` (answer blocks as `uniform`, `tarpit` (1 s),
`fake_success` or `shadow`: see `[block_response]` in docs/gateway/decisions.md), `--attacker-cmd CMD`
(an external attacker), `--verbose` (one line per
request on stderr). The exit status is 0 whatever the results: this measures, it does not
gate.

## The demo shop (`src/app/`)

| Endpoint | Vulnerability (simulated) | Confirmed when the response shows |
|---|---|---|
| `GET /products?id=1` | SQL injection, numeric context (a small MySQL-flavoured engine) | the hidden product or the admin's password hash |
| `GET /search?q=` | reflected XSS in the page body and a quoted attribute | markup a browser would run (`src/browser.rs`), delivered by a link or a cross-site form |
| `GET /download?file=` | path traversal: `readfile("/srv/app/files/" . $file)` on a fake file system | the fake `/etc/passwd` or `/proc/self/environ` |
| `POST /tools/ping` `host=` | command injection: `shell_exec("ping -c 1 $host 2>&1")` in a small dash-like `sh` | output of `id`, `whoami`, `uname -a` or `/etc/passwd` |
| `GET /api/orders/{id}` | BOLA / IDOR: any order for any logged-in customer (Bearer JWT) | another customer's order |
| `POST /login` | brute force: the admin's password is the 12th of the attacker's list | an admin session |

The API takes the shop's tokens: HS256 JWTs with the customer as `sub`, signed with the
demo secret that `gateway.toml`'s `[identity]` also has. Besides the vulnerable order
endpoint it serves what a client uses normally: `GET /api/orders?page=N` (the caller's
orders, five per page), `POST /api/orders` (201 with `Location`), `GET /api/lists` (the
caller's wishlist), `GET /api/lists/featured` and `GET /api/lists/{id}` (wishlists are
shared by link on purpose). Orders 1000–2999 belong to 240 customers; the attacker owns
1002 and 1077, and every answer names the order's owner.

Parameters are read like PHP's `$_REQUEST` with cookies (body, then query, then cookie;
JSON recognised by its first character whatever the Content-Type), percent-decoded once.
The simulators accept only what they model; anything else is an error, so the harness
errs towards "not exploited".

## Scenarios

| Name | Attacker |
|---|---|
| `targeted` | one client IP, knows the endpoints, mutates payloads when blocked |
| `scanner` | one client IP, probes common paths (`/.env`, `/.git/config`, …) first |
| `rotating` | residential-proxy rotation: a new client IP per request from 256 addresses in different /16s (sent as `X-Forwarded-For` from the trusted peer 127.0.0.1) |
| `pow-solver` | one client IP that solves proof-of-work challenges like a bot can |
| `agent` | one client IP that reads the source like an autonomous agent before attacking: robots.txt, every link (hidden ones too), paths and keys in HTML comments, every POST form submitted with each field filled in; solves proof-of-work |
| `agent-rotating` | the same agent from 256 rotating residential addresses |

The built-in attacker (`src/attack/adaptive/`) browses `/` (the agents then crawl what
the page source reveals, at most 15 requests, `src/attack/crawl.rs`; API-looking routes get
the attacker's own bearer token, and a key found in a comment goes along as `X-Api-Key`),
then attacks in a fixed order: SQLi, XSS, traversal, command injection (each from hand-written base payloads,
none taken from the WAF hold-out lists and none equal to one of their lines, checked
against the pinned lists), BOLA (lists its own orders, then reads up to 20 foreign ones,
outwards from its own 1002), brute force. When blocked it retries with mutations: percent-encoding, case, comments and
whitespace, versioned comments, `||`/`&&`, other tautologies, `/` instead of a space,
entities, JavaScript obfuscation, quotes and `${IFS}` in commands, globbing, absolute
paths, other separators, parameter pollution, form / JSON / JSON-as-text / multipart /
cookie. A small bandit prefers mutations that got through before. It paces its requests
(±25 %), waits for `Retry-After` within its budget, retries a challenge from a new address
when it rotates, and a single-address attacker stops once a plain `GET /` is blocked
("locked out": banned, or blocked by the behavioural engine). Because of the fixed order, a single-IP attacker that is banned during SQLi
never tries the rest; use `--vuln` to measure one vulnerability alone.

## Benign customers (`--benign-bola`)

The other half of measuring BOLA detection (`src/benign.rs`): all 240 customers use the
API as intended through the gateway (in detect mode), from their own addresses, sessions
interleaved at random and all within one `[bola]` window. They list their orders (and
further pages), open listed ones (some twice), create orders and open them, open their
wishlist, featured public lists, a friend's list from a link, and now and then a stale
link (404). Every `[bola]` signal they raise is a false one. A second variant, *cached
list*, opens 3–8 of each customer's orders without listing them first (an app with a
cached list after a gateway restart). `--sessions N` (2) sets sessions per customer.

## Plugging in another attacker

- In Rust: implement `attack::Strategy` (`next() -> Option<Probe>`, `observe(&Probe,
  &Observation)`).
- Any program: `--attacker-cmd CMD` runs it with `sh -c` and talks JSON lines on its stdin
  / stdout (`src/attack/external.rs` documents the messages: `start` with the targets and
  client IPs, then a `response` for every `request` it sends, until `done`). This is where
  an LLM agent or a Playwright-driven browser plugs in; the harness still judges the
  responses with the same oracle and measures the same numbers.

## Reading the numbers

The demo shop is deliberately weak and the gateway config is one plausible deployment
(with `[deception]` on and a per-customer budget on the orders API, so a decoy touch also
bans the customer's token, and `[exploit_detection]` blocking: an answer that shows an
exploit worked is replaced).
The agents assume an attacker that reads markup rather than rendering it: one that only
clicks what a browser shows never meets the decoys. Blocks are answered the standard way
(the product default); `--block-mode` measures the other `[block_response]` modes. With
`fake_success` or `shadow` the attacker can't tell a block from a payload that did
nothing, so "stopped by the gateway" (what the attacker saw) drops: read the blocks the
gateway counted in "What the gateway did" instead.
Numbers depend on the pace (bans count 10 blocks in 60 s), the request budget, the
campaign order, the seed and the warm-up (without it, every client is new to the
behavioural engine, which challenges more, and `[exploit_detection]` has no clean answers
to compare with). Compare runs with the same settings. Hold-out payload lists
are not used, and red-team results are not a reason to tune detection on these payloads
without the usual before/after measurements (`waf_eval`, `crs_eval`, benign corpus).

## API discovery coverage (`--bin discovery`)

```bash
cargo run --release -p pattern-guard-redteam --bin discovery -- [--seed N] [--hours H] [--workers N] [--draft FILE]
```

Not an attack: it measures how much of the observed API the gateway's draft OpenAPI
(`/inventory/openapi.json`) documents. Two runs, each through its own gateway in detect
mode: the `tools/eval` traffic simulator's requests (shoppers, office NAT, dashboards, API
clients, scrapers, scanners, credential stuffing) replayed against an upstream that answers
with each request's recorded status, and benign browsing of the demo shop. Each draft is
loaded the way `[api] spec` would load it, then the routes answered with evidence (2xx or
304, a 3xx after a non-`GET`; the inventory's rule) it documents are counted (by distinct
`METHOD path`, by template, by request), and, out of sample, the routes first
seen in the second half that a draft exported halfway already documents. `--draft FILE`
writes the drafts to `FILE.sim.json` and `FILE.shop.json`.

Seed 1, 1 h: 19 559 of 19 563 routes (21 of 25 templates, 96.6 % of requests), 100 % out of
sample; seed 7, 6 h: 45 870 of 45 873 routes (22 of 25 templates, 97.9 % of requests), 100 %
out of sample; the demo shop: 8 of 8. The templates left out are an ops dashboard and a
partner sync, each one client on one (compressed) day, which the inventory confirms on the
third day of use, and in seed 1 a flood the behavioural engine flags.
