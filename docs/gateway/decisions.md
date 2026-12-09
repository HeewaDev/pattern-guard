# Quick start and decisions

## Quick start

```bash
cargo build --release -p pattern-guard-gateway
cp config/gateway.toml.example gateway.toml          # set `upstream` to your app
./target/release/pattern-guard-gateway --config gateway.toml --check
./target/release/pattern-guard-gateway --config gateway.toml
```

Start with `mode = "detect"`: every layer inspects and logs what it would do
(`decisions.jsonl`, `/metrics`), and no layer's block, challenge or delay is enforced.
Detect mode is not a pass-through, though: the gateway still refuses what it can't take in
(a body over `max_body_bytes` gets 413, so raise it for uploads first), rewrites some
headers and records trap and decoy bans. See
[What detect mode still does](#what-detect-mode-still-does). Review what *would* have been
stopped, add exclusions, then switch to `mode = "prevent"`.

The gateway speaks plain HTTP/1.1, or HTTPS with HTTP/2 itself with `[tls]` (see
[TLS, HTTP/2 and JA4](connections.md#tls-http2-and-ja4)). Otherwise terminate TLS (and HTTP/2/3) in
front of it — nginx, Caddy, HAProxy, a cloud load balancer or a CDN — and list that hop in
`client_ip.trusted_proxies`.

**The upstream** is `http://` or `https://`. HTTPS verifies the upstream's certificate
against the system's trusted CAs (the Docker image installs `ca-certificates`) and those of
`upstream_ca_file` (a PEM bundle, for a private CA); there is no switch to skip
verification. `upstream_http2 = true` offers HTTP/2 in the TLS handshake (the upstream may
still answer in HTTP/1.1); it can't be combined with `[websocket]`, whose upgrades need
HTTP/1.1. An application on a hosting platform that routes by Host (Render, Railway, Fly,
Heroku, a serverless platform's own domain) needs `preserve_host = false`, so it receives
its own host name. The gateway then sends the host the client asked for in
`X-Forwarded-Host` (replacing any the client sent), for the links and redirects the
application builds. Both TLS keys are read at start (a reload keeps them).

```toml
upstream = "https://my-app.onrender.com"
preserve_host = false
# upstream_ca_file = "internal-ca.pem"
# upstream_http2 = true
```

## What each decision does (`mode = "prevent"`)

| Decision | Response | Fed back to the ML |
|---|---|---|
| Allow | proxied to your app; `x-pattern-guard-bot-score`, `-risk`, `-request-id` added | your app's status |
| Delay | proxied after up to `delay_max_secs` | your app's status |
| Challenge | 403 page that solves a SHA-256 proof-of-work in the browser (~0.1–0.5 s at difficulty 16), then sets an HttpOnly, IP-bound clearance cookie for `ttl_secs`. A browser that reports being driven by automation (`navigator.webdriver`, set by Chrome's automation mode: Selenium's and Puppeteer's default) fails it with `[challenge] reject_automation` (on by default; counted in `pattern_guard_challenges_automation_total`); tools that hide the flag (stealth plugins, some Playwright setups) still pass, so this stops default automation, not a determined one. Turn it off, or allow-list them, for your own browser tests. A challenged form `POST` from your own pages (same-origin, URL-encoded) is sent again automatically once solved, so a login isn't lost; other browser POSTs return to the form page. Non-HTML clients get `{"error":"challenge_required"}` | neutral (humans aren't punished for meeting a challenge) |
| Block | 403 page / JSON with a request id (429 for rate limits, the protocol and operation statuses); see [Block responses](#block-responses) for other answers | the decided status (repeated attempts escalate) |

A valid clearance cookie lifts Challenge and Delay, never Block.

**With `[challenge] enabled = false`** no proof-of-work page is served, and every challenge
an operator configured becomes a block, with the same layer and the status that layer
blocks with: a `challenge` rule, `access.challenge`, `[geo] challenge_countries`, a rate
limit or operation with `action = "challenge"` (429 for a rate limit), a `[[logins]]`
lockout (its default action is `challenge`, so the account is then refused with 429 until
the window ends, as with `action = "block"`), a reputation entry that challenges (CrowdSec
`captcha`, a feed), a fake crawler under `[verified_bots] fake_action = "challenge"` (the
default) and `[bola] action = "challenge"`. The log then shows `block`, not `challenge`.
Two exceptions: the behavioural engine's unsure verdict is delayed or forwarded instead
(see [Client kinds](#client-kinds)), and `[deception]` subnet and fingerprint marks challenge
no one (they would block the neighbours).

## What detect mode still does

In detect mode no layer's decision is enforced: a request any layer would block, challenge
or delay is forwarded at once, and its decision-log line says what would have happened
(`"enforced": false`, counted in `pattern_guard_would_mitigate_total`). That makes detect
mode safe to run on real traffic, not invisible. The gateway still:

- **Refuses, before any layer runs**, what it can't take in. These answers are the same in
  both modes and are not in the decision log (there is no inspected request to log): they
  appear only in metrics (see [Connection-level protection](connections.md#connection-level-protection)):
  - **400** for a request the HTTP/1.1 parser refuses, answered before any layer sees it:
    a raw `<` or `>` in the target, a broken header line (**414** for a URI too long,
    **431** for a head too large). An XSS payload sent unencoded is refused this way, and
    only `reason="bad_request"` records it;
  - **413** for a body over `max_body_bytes` (default 10 MiB; a `Content-Length` over it is
    refused before the body is read). An upload larger than that never reaches your
    application: raise `max_body_bytes` to your largest legitimate body before you deploy;
  - **408** for a body that doesn't keep arriving (`limits.body_read_timeout_secs`,
    `limits.body_min_bytes_per_sec`);
  - **503** when buffering the body would take all bodies being buffered over
    `limits.max_buffered_body_bytes`;
  - **400** when the client breaks the body's framing (counted) or disconnects mid-body
    (not counted: no one is left to refuse);
  - **429** over `limits.max_requests_in_flight_per_ip` requests in progress per client IP;
  - no answer at all: a connection over `limits.max_connections_per_ip` from one peer
    address (trusted proxies exempt, WebSocket tunnels included) is closed at once, and so
    is one whose headers don't arrive within `limits.header_read_timeout_secs` (with
    `[tls]`, also one that sends nothing after the handshake, and an HTTP/2 connection
    that doesn't answer a ping, see [TLS, HTTP/2 and JA4](connections.md#tls-http2-and-ja4));
  - a cut answer: a connection whose client takes none of the bytes waiting for it for
    `limits.write_timeout_secs` (default 60 s) is closed, mid-answer or mid-tunnel.
- **Answers some requests itself:** 503 for a WebSocket upgrade over `[websocket]
  max_tunnels`, 503 when handling a request fails inside the gateway (a bug), 502 / 504
  when the upstream fails or times out, and `/.pattern-guard/verify` (the challenge's own
  endpoint), which is never forwarded.
- **Changes headers** on what it forwards:
  - `[response_headers]` (on by default) adds `X-Content-Type-Options`, `X-Frame-Options`
    and `Referrer-Policy` to answers that lack them and removes `Server`, `X-Powered-By`,
    `X-AspNet-Version` and `X-AspNetMvc-Version` (see [Security headers](hardening.md#security-headers));
  - `forward_scores` (on by default) adds `x-pattern-guard-request-id`, `-bot-score` and
    `-risk` to requests; any `x-pattern-guard-*` header a client sent is removed in any
    case;
  - `X-Forwarded-For` and `X-Real-IP` (and your `client_ip.header`) are replaced by what
    the gateway resolved (see [Client IP](identity.md#client-ip)); hop-by-hop headers are removed;
    `preserve_host = false` replaces `Host`; `[origin_auth]` adds its secret.
- **Records bans it doesn't enforce yet.** A trap hit or a decoy touch bans the client at
  once (also with `[bans] enabled = false`; not when a browser made it for a page), and a
  decoy touch leaves its account, subnet and fingerprint marks as configured. The bans show
  in `/bans`, and bans and marks are enforced once the gateway runs in prevent mode, for as
  long as they have left. Nothing reaches `[crowdsec] push`. Repeat offenders,
  near-duplicates and sessions are only noted (`would ban for <n>s`, `near-duplicates: would
  ban`, `session: would block`).
- **Changes answers, where you turned that on:** `[deception]` injects its decoys into HTML
  pages and robots.txt, and serves a robots.txt your application lacks. With `[origin_auth]`
  and `[response_inspection]` both on, the origin secret is overwritten in the buffered part
  of text answers. `[response_inspection]` buffers text answers up to `max_bytes` before
  passing them on, but replaces none in detect mode.

## Watching some layers

`mode` is all or nothing. To earn prevent mode layer by layer, enforce the layers whose
would-be decisions the log has shown to be right, and keep the others watching:

```toml
mode = "prevent"
detect_layers = ["behaviour"]   # everything else is enforced; the engine only watches
```

With `mode = "prevent"`, a layer in `detect_layers` decides as before, and nothing it
decides is enforced. With `mode = "detect"` the key changes nothing. The names are the
`pattern_guard.layer` values. An unknown name is a config error (`--check` reports it),
and so is a layer that can't only watch (below). The key reloads with the config, and the
startup line names the watched layers.

- **Only a watched layer would act:** the request is forwarded, and its line is the one
  detect mode writes: the would-be action and layer, `"enforced": false`, `"mode":
  "detect"`, counted in `pattern_guard_would_mitigate_total` (and in
  `pattern_guard_requests_total` and `pattern_guard_blocked_total` as detect mode counts
  it). SIEM rules written for detect mode match it unchanged. No log field, layer or
  metric is new.
- **An enforced layer acts too:** the decision is fused among the enforced layers only (the
  most severe wins, the first raised keeps a tie, the status follows the winner, as
  always) and enforced. The line shows it, and the watched layers' own fused decision is
  added to the reasons: `detect_layers: behaviour would block`.
- **Side effects follow enforcement.** A watched block bans no one and brings no ban
  closer: it is counted apart from enforced blocks, as in detect mode, and the one that
  would reach `[bans] threshold` carries `would ban for <n>s` (see
  [Bans](bans-and-deception.md#bans-and-honeypot-traps)). Nothing reaches `/bans` or `[crowdsec] push`. A
  near-duplicate ban with `waf` watched is noted `near-duplicates: would ban`. A watched
  delay doesn't wait, and with `behaviour` watched a delay another layer decides lasts
  `delay_max_secs`, not the engine's. With `data_leak` watched, a leaking answer is passed
  on: alone, its line is the one detect mode writes for a leak (the request's action,
  `"enforced": false`, the `data_leak:` reason); next to an enforced decision, the line
  adds `detect_layers: data_leak would block`.
- **Learning is unchanged.** The behavioural engine assesses every request and learns the
  application's answer to a forwarded one, whatever a watched layer would have done. A
  request a watched layer would refuse stays out of the `[bola]` baseline and the API
  inventory's clean samples, and counts as a probe for `[exploit_detection]`, as in detect
  mode.
- **Everywhere the decision is used:** `[authz]` answers 200 to a decision only a watched
  layer would make, a WebSocket handshake is tunnelled, and `[block_response]` sees only
  enforced blocks. The allow list and `allow` rules still let a request through before any
  layer.
- **Evidence still flows between layers.** `[sessions]` counts WAF findings and would-be
  WAF blocks as stages of an attack whether or not `waf` is watched, as in detect mode, so
  with `[sessions] action = "block"` a session can be blocked on evidence a watched WAF
  produced.

| Can be listed | Can't be listed, and why |
|---|---|
| `deny_list`, `protocol`, `rule`, `geo`, `rate_limit`, `operation`, `challenge_list`, `waf`, `behaviour`, `data_leak`, `bola` | `trap`: a trap hit or a decoy touch bans the client at once (in detect mode too), and the reputation layer enforces that ban from the next request, so a watched trap would still lock the client out. `reputation`: the gateway's own bans are reputation entries; watched, they would be counted, logged and sent to `[crowdsec] push` but not enforced here. Watch either with `mode = "detect"`. `exploit`, `session`, `crawler` and `api` have a log setting of their own: `[exploit_detection] action = "log"`, `[sessions] action = "log"`, `[verified_bots] fake_action = "log"`, `[api] enforce = "log"` |

## Client kinds

The behavioural engine challenges when it is unsure: its evidence is shared with innocent
clients (the network's or user agent's failures and new arrivals) or comes with every
first contact, and alone can't block. Only a browser can solve the proof-of-work challenge.
A native app or another server (a supplier's webhook, a partner's API client) can't, and
with the challenge disabled the gateway used to turn the challenge into a block. `[clients]`
says what kind of client each route serves, and the engine's unsure verdict never becomes
a block:

```toml
[clients]
default = "browser"           # browser (default) | app | server: every route not listed

[[clients.routes]]            # in file order; the first match decides
path = "/webhooks/"           # a prefix; or path_regex = "^/hooks/[a-z]+$"
methods = ["POST"]            # empty: any
kind = "server"

[[clients.routes]]
path_regex = "^/api/v[0-9]+/"
kind = "app"
```

On a `server` route the behavioural engine also stops counting a write before any read
(`cold_write`): a webhook's caller never reads first, so there the signal is true of every
legitimate request. Live finding A-1: a supplier's first webhook scored 0.82 and was
delayed; declared, it scores 0.10. Nothing else changes on the route: the WAF, rules, rate
limits, bans and the engine's other signals apply as everywhere.

| The engine is unsure (`Challenge`) on | `[challenge] enabled = true` | `enabled = false` |
|---|---|---|
| a `browser` route | the challenge, as before | a delay (the engine's `delay_secs`, at most `delay_max_secs`), reason `unsure:delayed (challenge disabled)` |
| an `app` or `server` route | forwarded, reason `unsure:not-challenged (app route)` or `(server route)` | the same |

- **Only the engine's unsure verdict changes.** A challenge an operator configured (a
  `challenge` rule, `access.challenge`, `[geo]`, a rate limit, an operation, a
  `[[logins]]` lockout, reputation, a fake crawler, `[bola]`) is served as before on every
  kind of route, and with the challenge disabled it still becomes a block (see
  [What each decision does](#what-each-decision-does-mode--prevent)). Blocks from every
  layer, the engine's own (from the client's own evidence) included, and its delays are
  unchanged.
- **Logged and counted.** A forwarded request is logged even without
  `log.include_allowed`: action `allow`, layer `behaviour`, the engine's reasons and the one
  above. It counts as `pattern_guard_requests_total{action="warn"}`, like the engine's own
  warnings; a delayed one as a delay. Detect mode logs the same, so neither is a
  would-be block any more. No log field, layer or metric is new.
- **Learning.** The engine still assesses every request and learns the application's answer
  to a forwarded or delayed one (when it was blocked, it learned the block's 403).
- **Everywhere the decision is used.** The verdict is changed where the engine's signal is
  raised, before anything reads it: `[authz]` answers 200 (after the delay), a WebSocket
  handshake is tunnelled, `[block_response]` never sees it.
- **Matching** follows `[[rules]]`: `path` (a prefix) or `path_regex` is required, with
  `methods` optional. An `app` or `server` entry lifts a mitigation, so it is an exemption:
  the raw and the canonical path must both match, exactly (`/%77ebhooks/pay`,
  `/webhooks/../account` and `/WEBHOOKS/pay` are not on `/webhooks/`). A `browser` entry
  under an `app` or `server` default brings the challenge back, so it is a protection:
  either form, ignoring case. At most 256 entries; they reload with the config.

**What a declaration gives an attacker.** On an `app` or `server` route, a client the
engine is only unsure of reaches your application: that is the point. Everything else still
applies there (the WAF, rules, rate limits, bans, reputation, operations, the engine's own
blocks). Declare such routes narrowly, by path and method, and protect a webhook with what
identifies its sender: the supplier's addresses in `[[operations]] allowed_ips`, a
signature your application checks. With the challenge disabled, browser routes now delay
the unsure requests they used to block, so a bot whose evidence is only shared (rotating
fresh addresses) gets through after the delay: keep the challenge on where browsers are
served.

## Block responses

By default each layer answers a block its own way (403 page, 429 + `Retry-After`, 405,
409, …), which tells an attacker exactly which defence it hit and how to work around it.
`[block_response]` makes the answer a policy choice. It applies to enforced blocks only:
challenges, delays and detect mode are unchanged.

```toml
[block_response]
mode = "standard"           # standard | uniform | tarpit | fake_success | shadow
standard_layers = []        # layers that keep the standard answer, e.g. ["rate_limit", "operation"]
tarpit_secs = 10            # tarpit: how long the answer takes
tarpit_max = 256            # tarpit: at most this many at once; beyond it, the uniform answer at once
# shadow_upstream = "http://127.0.0.1:9000"   # shadow: a sandbox; fake_success without one
shadow_max = 64             # shadow: at most this many at the sandbox at once; beyond it, fake_success
shadow_timeout_secs = 5     # shadow: the sandbox's whole answer must arrive within this
shadow_forward_credentials = false   # shadow: send credentials and login bodies to it
shadow_strip_headers = ["x-api-key", "api-key", "x-auth-token", "x-access-token",
                        "x-csrf-token", "x-xsrf-token", "private-token"]   # shadow: never sent
```

| Mode | The client gets |
|---|---|
| `standard` (default) | The winning layer's answer, as above |
| `uniform` | The same for every block: 403, the block page (HTML for browsers, JSON otherwise), the same headers, the same body length (the request id is padded to its longest form) |
| `tarpit` | The uniform answer, its headers at once and its body dripped out over `tarpit_secs` |
| `fake_success` | A plausible 200: an empty HTML page for browsers; for other clients `[]` when a `GET` asks for what looks like a collection (the last path segment is a plural word, `/api/orders`), `{}` otherwise. Security headers and `Cache-Control: no-store`, so no cache keeps it |
| `shadow` | The request goes to `shadow_upstream`, a sandbox (a copy of the app with fake data, a honeypot), and its whole answer is passed on with `Cache-Control: no-store`. `fake_success` instead without a sandbox, when it fails (502 / 504), when its whole answer doesn't arrive within `shadow_timeout_secs` or is larger than 512 KiB, with `shadow_max` requests at the sandbox already, and for a request on a `[[logins]]` or `[[operations]]` route |

Whatever the mode, the decision log keeps the real layer and the decided status
(`http.status`, e.g. 429 for a rate limit), and adds `pattern_guard.response_mode` with the
answer actually used (a tarpit over its cap is logged `uniform`, a shadow that fell back
or was over its cap `fake_success`). The behavioural engine is told the
decided status too, so it learns the same in every mode.
`pattern_guard_block_responses_total{mode}` counts the answers,
`pattern_guard_tarpit_active` the tarpits in progress and `pattern_guard_shadow_active`
the requests at the sandbox. A response replaced because it
leaked data (`[response_inspection]`) is still the 500 page, and refusals before the
pipeline (413, 408, 503, the in-flight 429) are unchanged.

**Trade-offs.**
- `uniform` hides *which* layer blocked, not *that* a request was blocked, nor when: a
  block is answered without asking your application, so it comes back faster than an
  allowed request (a timing oracle). `tarpit` turns that around (blocks are slow) but is
  just as recognisable; `fake_success` and `shadow` hide the block itself, `shadow` best,
  because its answers come from a real application.
- A person blocked by mistake is worse off with `fake_success` or `shadow`: they get an
  empty page or sandbox data instead of a message with a request id to quote, and a form
  they sent seems to have worked. Use these modes where blocks are near-certain (bans,
  traps, decoys), or keep the layers that can be wrong (`waf`, `behaviour`) in
  `standard_layers`.
- API clients rely on 429 + `Retry-After` to back off, and payment providers on 409 for a
  replayed transaction: `standard_layers = ["rate_limit", "operation"]` keeps those, at the
  cost of telling an attacker where the limits are.
- A tarpit holds a connection per tarpitted request for `tarpit_secs`; `tarpit_max` caps
  them, and `limits.max_connections_per_ip` caps them per client. A graceful shutdown
  waits for a tarpit in progress like for any response, at most
  `limits.shutdown_grace_secs` (7 s), so with `tarpit_secs` above that a stop while an
  attacker is tarpitted takes the whole grace period.
- `shadow` sends every enforced block to the sandbox, a flood of rate-limited or banned
  requests too (unless their layers are in `standard_layers`). `shadow_max` caps the
  requests at the sandbox at once (`pattern_guard_shadow_active`); beyond it a block gets
  `fake_success`, which costs nothing and keeps the deception. The sandbox's answer is
  read whole (at most 512 KiB) within `shadow_timeout_secs` before any of it goes to the
  client, so a slow or hung sandbox holds a request for that long at most, a client never
  gets a page cut short, and a client that stops reading holds only the buffered answer,
  not the slot or the sandbox connection.
- No cache may keep a sandbox's answer: it gets `Cache-Control: no-store`, and its
  `Expires`, `ETag`, `Last-Modified`, `Age`, `Vary`, `Surrogate-Control` and
  `CDN-Cache-Control` are removed. Otherwise a CDN in front of the gateway could store the
  honeypot's home page, fetched by a banned client, and serve it to everyone.
- Unless `shadow_forward_credentials = true`, a person blocked by mistake doesn't hand
  their credentials to the honeypot: the sandbox never gets `Cookie`, `Authorization`, the
  `shadow_strip_headers`, the headers and query parameters `[[operations]]` /
  `[[logins]]` read identities from, nor any request on a login or operation route (those
  get `fake_success`: their bodies hold passwords, payment details or transfers, and
  without them the sandbox would answer as no real login does). Its `Set-Cookie` is
  dropped too, so its fresh session doesn't replace the person's real one. A credential
  the gateway doesn't know of (a form field on another route, a header not listed) still
  reaches the sandbox: list such headers in `shadow_strip_headers`. The sandbox can't
  check a real session anyway, so it only loses the ability to tell a logged-in attacker
  from an anonymous one; set `shadow_forward_credentials` if yours fakes that from the
  cookie.
- Measured with the red-team harness (`--block-mode`, seed 7): `uniform` changed nothing for
  its attacker, which only needs to know that it was blocked. A 1 s `tarpit` left the
  request counts as they were and stretched the time to the first bypass (residential-proxy
  rotation: 20 s → 168 s). `fake_success` hid the bans: single-address attackers that used
  to stop when locked out sent ~100 requests into fake answers and found nothing. But an
  attacker that reads a fake 200 as "this payload does nothing" moves on to its next one
  sooner instead of mutating the blocked one, and through rotation it reached a payload the
  WAF misses at request 14 instead of 297. Hiding blocks is no substitute for detection.

Precedence: an `allow` list entry or `allow` rule skips everything; otherwise the most
severe layer wins (Block > Challenge > Delay > Allow). The deciding layer appears as
`pattern_guard.layer` in the decision log and in `pattern_guard_blocked_total{layer=...}`.
There are 17 values: `deny_list`, `protocol`, `trap`, `rule`, `geo`, `rate_limit`,
`operation`, `challenge_list`, `reputation`, `waf`, `behaviour`, `data_leak`, `bola`,
`exploit`, `session`, `crawler`, `api` (the order ties are broken in:
[Fusion](../architecture/gateway.md#fusion)). New in this release: `bola`
([BOLA detection](bola.md#bola-detection)), `exploit`
([exploit-success detection](hardening.md#exploit-success-detection)), `session`
([session-sequence scoring](api-and-intel.md#session-sequence-scoring)), `crawler`
([verified crawlers](bans-and-deception.md#verified-crawlers)) and `api` ([enforcing the spec](api-and-intel.md#enforcing-the-spec)).
Enforced blocks from any layer except `reputation`, `trap`, `bola`, `session`, `crawler`
and `api` (and WAF blocks for `inspection_limit` alone) count towards automatic bans.
