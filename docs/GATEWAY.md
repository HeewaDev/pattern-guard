# Pattern-Guard Gateway

A reverse proxy that sits in front of any HTTP application and enforces its decisions:

```
client ─► [TLS terminator / CDN] ─► pattern-guard-gateway ─► your app
                                        │
   every request:  allow / deny / challenge lists · custom rules · country policy
                   → verified identity (JWT: HS256, RS256, ES256)
                   → protocol enforcement · honeypot traps and decoys · rate limits
                   → business operations (per-account budgets, allowed sources, replay protection)
                     · login protection (distributed brute force, credential stuffing)
                   → IP reputation (automatic bans, CrowdSec community blocklist, Suricata & Wazuh alerts)
                   → WAF payload inspection (SQLi, XSS, traversal, RFI, RCE, SSRF, PHP/Java/Node code,
                     Log4Shell, XXE, SSTI, NoSQL, prototype pollution, session fixation,
                     malicious uploads)
                   → behavioural ML (bots, scraping, credential stuffing, L7 floods)
                   → one decision: allow · delay · proof-of-work challenge · block (403 / 429 / 4xx)
   every response: security headers · data-leak blocking · decoys (hidden link, comment,
                   honeypot field, robots.txt)
   alongside:      API discovery (inventory, shadow / zombie / changed APIs, draft OpenAPI)
```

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
[TLS, HTTP/2 and JA4](#tls-http2-and-ja4)). Otherwise terminate TLS (and HTTP/2/3) in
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
  appear only in metrics (see [Connection-level protection](#connection-level-protection)):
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
    that doesn't answer a ping, see [TLS, HTTP/2 and JA4](#tls-http2-and-ja4));
  - a cut answer: a connection whose client takes none of the bytes waiting for it for
    `limits.write_timeout_secs` (default 60 s) is closed, mid-answer or mid-tunnel.
- **Answers some requests itself:** 503 for a WebSocket upgrade over `[websocket]
  max_tunnels`, 503 when handling a request fails inside the gateway (a bug), 502 / 504
  when the upstream fails or times out, and `/.pattern-guard/verify` (the challenge's own
  endpoint), which is never forwarded.
- **Changes headers** on what it forwards:
  - `[response_headers]` (on by default) adds `X-Content-Type-Options`, `X-Frame-Options`
    and `Referrer-Policy` to answers that lack them and removes `Server`, `X-Powered-By`,
    `X-AspNet-Version` and `X-AspNetMvc-Version` (see [Security headers](#security-headers));
  - `forward_scores` (on by default) adds `x-pattern-guard-request-id`, `-bot-score` and
    `-risk` to requests; any `x-pattern-guard-*` header a client sent is removed in any
    case;
  - `X-Forwarded-For` and `X-Real-IP` (and your `client_ip.header`) are replaced by what
    the gateway resolved (see [Client IP](#client-ip)); hop-by-hop headers are removed;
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
  [Bans](#bans-and-honeypot-traps)). Nothing reaches `/bans` or `[crowdsec] push`. A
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
[Fusion](architecture/gateway.md#fusion)). New in this release: `bola`
([BOLA detection](#bola-detection)), `exploit`
([exploit-success detection](#exploit-success-detection)), `session`
([session-sequence scoring](#session-sequence-scoring)), `crawler`
([verified crawlers](#verified-crawlers)) and `api` ([enforcing the spec](#enforcing-the-spec)).
Enforced blocks from any layer except `reputation`, `trap`, `bola`, `session`, `crawler`
and `api` (and WAF blocks for `inspection_limit` alone) count towards automatic bans.

## Client IP

Every per-IP decision (access lists, rate limits, bans, reputation, the behavioural
engine, clearance cookies) uses the client IP, resolved before anything else:

- When the TCP peer is not in `client_ip.trusted_proxies`, the peer is the client.
  Whatever it writes in `X-Forwarded-For` or similar headers is ignored.
- When the peer is a trusted proxy, the client is the right-most address in
  `client_ip.header` (default `X-Forwarded-For`) that is not itself a trusted proxy.
  Every line of the header counts, in order, as if the lines were joined with commas.
  An entry that is not a bare IP address (`203.0.113.7:4711`, `unknown`) falls back to
  the peer.

List your own hops (load balancer, reverse proxy, CDN ranges) in `trusted_proxies`, and
nothing else.

Your application receives a client identity it can trust:

| Header | Value |
|---|---|
| `X-Forwarded-For` | The client, then the trusted proxies that relayed the request, ending with the gateway's peer: `203.0.113.7, 10.0.0.2, 10.0.0.1`. Entries left of the client, which the client wrote itself, are dropped. Without a trusted proxy in front, it is just the client |
| `X-Real-IP` | The client |
| `client_ip.header`, when it is not `X-Forwarded-For` (e.g. `CF-Connecting-IP`) | The client |

So the application can read the client from `X-Real-IP` or the left-most
`X-Forwarded-For` entry, as long as only the gateway can reach it. The RFC 7239
`Forwarded` header is passed on unchanged: don't let the application trust it.

## Verified identity

With `[identity]`, the gateway verifies the JWT your application already issues, so
that layers which need to know *who* sends a request (BOLA detection, the decision log)
can use the user instead of the IP:

```toml
[identity]
token = "header:authorization"          # Bearer scheme; or "cookie:<name>"
user_claim = "sub"                      # a string or an integer claim
issuer = "https://id.example.com"       # optional: iss must be exactly this
audience = "shop-api"                   # optional: aud must contain this
leeway_secs = 30                        # clock skew on exp / nbf (at most 300)
hs256_secret_env = "PG_JWT_SECRET"      # HS256 (or hs256_secret = "…"; at least 32 bytes)
key_files = ["/etc/pattern-guard/jwks.json"]   # RS256 / ES256: PEM or JWKS files
```

**Only a verified token counts.** A missing, malformed, unsigned, forged, expired or
foreign token gives no identity, and the request is handled exactly as without
`[identity]`: by its client IP. Nothing in an unverified token is trusted, and identity
never blocks a request by itself (your application still decides who is logged in).

| Check | Rule |
|---|---|
| Algorithm | **The key decides it, never the token.** An HS256 secret verifies HS256, an RSA key RS256, a P-256 key ES256. `alg: none`, any other algorithm, or a token naming an algorithm no configured key has (an HS256 token signed with your RSA public key: the key-confusion attack) fails. Keys a token brings itself (`jwk`, `jku`, `x5u`, `x5c`) are ignored; a `crit` header is refused |
| Key | A token's `kid` picks the JWKS key with that `kid`, else keys without one (PEM files); without a `kid`, every key of its algorithm. At most 4 keys are tried per token |
| Signature | HS256 compared in constant time; RS256 (PKCS #1 v1.5, 2048–8192-bit keys) and ES256 (the 64-byte `r‖s` form) with `ring` |
| Time | `exp` is required and must not be past, `nbf` not ahead, both with `leeway_secs` |
| Claims | `iss` and `aud` when configured; the `user_claim` must be a non-empty string (≤ 512 bytes) or an integer |
| Format | Compact JWS, at most 8 KiB, strict base64url, JSON objects without duplicate top-level names (two parsers that pick different duplicates would disagree on the user). Two tokens in one request (two `Authorization` headers, the cookie twice) give none |

**Keys.** `key_files` takes PEM files (`PUBLIC KEY` with an RSA or P-256 key, or `RSA
PUBLIC KEY`; several per file) and JWKS documents (a file starting with `{`: the `RSA`
and `EC` P-256 keys meant for signatures; keys for encryption, with another `alg`,
symmetric or on other curves are skipped). A private key or a certificate in a PEM file
is refused with a hint. Relative paths are relative to the config file. Keys are read at
startup and on every reload, so rotate them with `SIGHUP` (`systemctl reload`).

**Keys from the provider** (`jwks_url`): the gateway fetches the identity provider's JWKS
itself (Auth0, Okta, Keycloak, Entra ID, Google: `https://…/.well-known/jwks.json` or the
`jwks_uri` of its OpenID configuration) at start, every `jwks_refresh_secs` (3600, at
least 60), a minute after a failure, soon after a reload that changes the URL, and when a
token names a key it doesn't have (the provider rotated) — at most once every 10 s, so
bad tokens can't make it hammer the provider. A failed fetch keeps the last keys. The keys
add to `key_files` and the secret; requests never wait for a fetch, and a reload keeps
the fetched keys. HTTPS with the system's trusted CAs (the Docker image installs
`ca-certificates`); `http://` only to 127.0.0.1 or localhost. Metrics:
`pattern_guard_jwks_refreshes_total{result}`, `pattern_guard_jwks_keys`.

```toml
[identity]
issuer = "https://id.example.com/"
audience = "shop-api"
jwks_url = "https://id.example.com/.well-known/jwks.json"
```

**What is kept.** The user is a 64-bit SHA-256 hash of the issuer and the user claim. It
appears in the decision log as `pattern_guard.user` (16 hex digits) on every logged
request with a verified token; the token and the claim are never stored or logged.
`[bola]` also gets a 64-bit hash of the claim bound to its issuer, to recognise answers
that name the user as an object's owner, but only when every token comes from one issuer:
`issuer` is set, or all keys come from one place (the secret, or one key file). With
several signers and no `issuer`, one claim may name different people at different
issuers (one that lets users pick their `sub` could name anyone), and an answer naming
an owner carries no issuer, so it is not used.
Verifications are cached per token (up to 16 384 tokens, keyed by a hash of the token;
the expiry is still checked on every request), and the cache starts empty after a
reload. `pattern_guard_identity_tokens_total{result="verified|invalid|expired|claims"}`
counts tokens; many `invalid` or `claims` usually mean a wrong key, issuer or audience.

**The behavioural engine** keeps using the client IP as its actor. With
`engine_actor = true`, requests with a verified token are the actor `user:<hash>`
instead, so one account is one actor across IPs. `[guard.actors."ip:…"]` overrides then
no longer apply to those requests.

## Custom rules

`[[rules]]`, evaluated in file order. Every condition you set must match. The first
terminal action wins; `log` and `skip_waf` keep evaluating.

**How paths are matched (rules, rate limits, operations, logins, traps, restricted
extensions, `waf.exclude_paths`).** Your application decodes the path before routing it
(`/%61dmin` is `/admin`, `/a/../b` is `/b`, `//admin` is `/admin`, `/x/..;/admin` is `/admin`
on Tomcat and Spring, `\` is `/` on IIS). So the gateway matches against both the raw path
and a canonical one:
- a **protection** (block / challenge / delay / log rules, rate limits, operations, logins,
  traps, restricted extensions) applies when either form matches, ignoring upper and lower case;
- an **exemption** (`allow` and `skip_waf` rules, `waf.exclude_paths`) applies only when both
  forms match exactly. `/health/..;/app` is not exempted by `exclude_paths = ["/health"]`.

The request is forwarded with its original path. Prefixes are plain string prefixes:
`/health` also matches `/healthz`, so write `/health/` or use `path_regex` when that matters.

| Condition | Meaning |
|---|---|
| `path` / `path_regex` | Path prefix / regex (query string excluded) |
| `methods` | e.g. `["POST", "PUT"]` |
| `hosts` | Exact host, or `*.example.com` for subdomains |
| `ips` / `not_ips` | Client IP in / not in these CIDRs |
| `countries` | Client country (needs `[geo] database`) |
| `user_agent_regex`, `query_regex` | Regex on User-Agent / raw query string |
| `headers` | `[{ name, regex }]` present and matching, or `[{ name, absent = true }]` |

| Action | Effect |
|---|---|
| `allow` | Forward with no further inspection (terminal) |
| `block` / `challenge` / `delay` | As the decisions above (terminal) |
| `log` | Note the match in the decision log, continue |
| `skip_waf` | Skip payload inspection for this request, continue |

Typical uses:
- **Virtual patching:** block a vulnerable endpoint until the app is fixed.
- **Admin areas:** allow them only from the office network.
- **Known attack tools:** challenge them.
- **Signed webhooks:** turn off WAF inspection for them.

## Rate limits

`[[rate_limits]]` is a token bucket per route and key. Each rule sets `requests` per
`per_secs`, and bursts up to `requests` are allowed.

- **Route:** `path`, `path_regex`, `methods`.
- **Key:**
  - `ip` (the default);
  - `ip_route`: per IP and per route template (`/api/items/{n}`);
  - `header:<name>`: per header value, e.g. an API key; falls back to the IP if the header
    is missing.
- **Action:**
  - `block`: **429 Too Many Requests** with `Retry-After` (HTML or JSON);
  - `challenge`;
  - `delay`.

Every matching limit consumes a token. The most severe exceeded limit decides.

**A `header:<name>` key is chosen by the client.** Each distinct value gets its own
bucket, and the gateway can't tell a real API key from an invented one, so a client
that sends a new value with every request is never limited. Such a limit throttles
honest clients (per-customer quotas), not attackers. Pair it with an `ip` limit on the
same route:

```toml
[[rate_limits]]
name = "API per key"
path = "/api/"
key = "header:x-api-key"
requests = 600
per_secs = 60

[[rate_limits]]
name = "API per IP"           # header values are chosen by the client
path = "/api/"
requests = 1200
per_secs = 60
```

## Business operations

Rate limits per IP don't stop an attacker who spreads requests over many IPs, or who
replays one valid payment confirmation many times. `[[operations]]` protects the routes
that move money or data: checkout, transfers, payment callbacks.

```toml
[[operations]]
name = "checkout"
path = "/checkout"
methods = ["POST"]
account = "header:authorization"            # who performs the operation
limit = { requests = 5, per_secs = 3600 }   # budget per account, from any IP

[[operations]]
name = "payment callback"
path = "/payment/callback"
allowed_ips = ["203.0.113.0/24"]            # only the payment provider may call it
unique = "json:transaction_id"              # each transaction accepted once
```

| Setting | Effect | Answer when enforced |
|---|---|---|
| `account` | Identifies the account: `header:<name>`, `cookie:<name>`, `query:<name>`, `form:<name>` or `json:<dotted.path>`. Values are hashed (SHA-256); tokens and user names are never stored or logged | |
| `require_account` | Refuse requests without the identifier | 403 `account_missing` |
| `limit` | Token bucket per account (per IP if there is no account). A token is reserved when the request arrives, so concurrent bursts are limited, and given back if the request is not forwarded (another layer stopped it) or your app answers 401 or 403 (the requester was not that account) | 429 + Retry-After `account_limit` |
| `allowed_ips` | Only these sources may call the route | 403 `source_not_allowed` |
| `unique` + `unique_ttl_secs` | A value that may be used once. It is held while its request is in flight, so concurrent duplicates (race-condition double spends) are refused, and kept as used only if your app answered 2xx, so a provider retrying after a failure still gets through | 409 `replay` |
| `action` | `block` (default), `challenge`, `delay` or `log` (record only) | |

The deciding layer is `operation`; the decision log reason names the operation, the
check and a short account hash, e.g. `operation:checkout:account_limit account=fa8c06dd`.

**Key budgets on what your application authenticates**: a session cookie or the
`Authorization` header, not a public identifier such as a user name, e-mail address or
account number in the query or body. Anyone who knows a public identifier can send
requests in that account's name. Their tokens come back only when your app answers 401
or 403, so requests it accepts, or refuses with another status (400, 422, …), still
spend the owner's budget and can lock the owner out.

**Identifiers in the body** (`form:` and `json:`, for operations and logins) are read
the way applications read them, not by the declared Content-Type alone, so an attacker
can't hide an account by switching it:
- the text is decoded first (byte-order mark, `charset`, UTF-16 / UTF-32);
- `multipart/*` bodies are read as form fields (file parts are skipped);
- URL-encoded bodies are read as form fields, then as JSON if they look like JSON;
- any other body is read as JSON when the Content-Type says JSON or the body starts
  with `{` or `[`, otherwise as form fields;
- `form:name` also matches a top-level JSON field `name`, and `json:name` (one segment)
  a form field `name`, since Laravel, Rails, Express and others merge both.

A repeated form field keeps its first value, a repeated JSON key its last. The whole
body is read, once per request and in one pass for every matching entry, without being
built in memory: only the values on the configured paths are kept.

These checks are a safety net, not a replacement for verifying payments in your
application: confirm every payment server-to-server with your provider (amount,
currency, order) and store each transaction id once.

## Login protection

`[[logins]]` counts **failed** logins (your app's `failure_statuses`, default 401/403):

- **Per account, from any IP.** After `max_failures` within `window_secs` the account is
  protected with `action` (challenge by default, answer 429), however many IPs the
  attacker uses. A successful login resets the count.
- **Per IP, across accounts.** An IP that fails on more than `max_accounts_per_ip`
  different accounts is stuffing credentials and is refused for new accounts.

Only failures count, so an office behind one NAT where people log in normally is never
flagged.

```toml
[[logins]]
name = "login"
path = "/login"
account = "json:email"        # or "form:username"
max_failures = 5
max_accounts_per_ip = 10
window_secs = 900
```

`account` takes the same sources as for operations, and body fields are read the same
way, whatever the declared Content-Type (see [Business operations](#business-operations)).
User names are compared without regard to case.

**A lockout can be turned against your users.** Failures count per account from any
IP, so anyone who knows a user name can fail `max_failures` times on it and lock it
for the rest of `window_secs`. With `action = "block"`, the owner is refused too (429)
until the window ends, and so is the owner with the default `challenge` while
`[challenge] enabled = false` (a disabled challenge is a block). Keep the default
`challenge`, with challenges on, unless that is acceptable: the real
user's browser solves the proof-of-work and its login form is sent again automatically
(same-origin, URL-encoded forms), or it returns to the login page; a browser that already
holds a clearance cookie goes straight through. Scripts and API clients without a cookie
get 403 `challenge_required`.

## BOLA detection

Broken object level authorization (BOLA, also IDOR; OWASP API1) is a logged-in user
reading or changing objects that aren't theirs by changing an id in the request:
`GET /api/orders/1077`, then `/api/orders/1078`. Each request looks normal; only *who*
asks for *which* object tells. With [verified identity](#verified-identity), `[bola]`
learns from your API's own answers which objects belong to each user and flags users who
touch other people's:

```toml
[bola]
# enabled = true                 # the default; false: off, with the endpoints kept
action = "log"                   # default: record only; "challenge" / "block" (prevent mode)
window_secs = 900                # the counts below are per user and endpoint in this window

[[bola.endpoints]]
path = "/api/orders/{id}"        # literal segments and {name} parameters
name = "orders"                  # in reasons, the log and the state file; default: path
# param = "id"                   # the object parameter; default: the last one
# methods = ["GET", "PUT", "PATCH", "DELETE"]   # the default
# sensitivity = "high"           # halves this endpoint's thresholds
# unowned = 3                    # per-endpoint thresholds override the section's
```

`[bola]` acts only with endpoints listed, and then needs `[identity]` (the config is refused
without it). `enabled = false` (the default is `true`) turns it off and keeps the endpoints in
the file: nothing is judged or learned, and `[identity]` is not required.

**Ownership is learned, not configured.** Every 2xx JSON answer to a verified user (any
route, not only the endpoints) is read for ids as it streams to the client: the values of
`id`, `_id`, `uuid`, `*_id`, `*Id`, `*_uuid` and of the lists `ids`, `*_ids`, `*Ids`,
anywhere in the document, within its JSON caps (depth 32, 1 000 items) and
`max_response_bytes` (256 KiB). Each id is owned **within its resource** (below), so the
product ids of a catalog never make anyone the owner of the orders with the same numbers.
Creates count too: the last segment of the `Location` of a `POST` / `PUT` answered `201
Created` when it is an id (not its parents: `/api/orders/1077/items/5` names the order the
item was added to, not one the user owns; a redirect's `Location` never teaches: a
`return_to`-style parameter could name anything), and a `PUT` to an endpoint's object
answered `201` (an object created under an id the client chose) is the user's at once.
**A request never teaches what it named itself**: ids in its path, query or top-level body
fields (the first 64 KiB) are skipped in its answer, so a filter echo
(`?order_id=1077` answered `{"filters": {"order_id": 1077}}`), a sub-route
(`/api/orders/1077/items` answering `{"order_id": 1077}`) or an error echoing a sent field
hands over nothing. Only answers to the user's own requests teach: the answer to an object
that isn't (yet) theirs, whatever the method (also one outside `methods`, which isn't
judged), to a request that raised a signal, or to one another layer blocked (or would have,
in detect mode) names someone else's objects and teaches nothing, unless it names the user
as the owner: an `owner`, `user_id`, `customer`,
`created_by`, `email`, … field at the top of the object or one level down holding the
user's verified claim, or `id` / `username` / `email` of such an object (when tokens come
from one issuer: see [verified identity](#verified-identity)). Then the object
was theirs, and that access no longer counts. An object that `shared_after` (3) other
users got with a 2xx, without owning it and without being flagged, is shared or public
and counts against nobody.

**Resources.** An endpoint's resource is the path segment before its parameter
(`/api/orders/{id}` → `order`) and the parameter's own name without an id suffix
(`{order}`, `{order_id}`); an endpoint with neither (`/{id}`) is refused. An id in an
answer belongs to the resource its key names (`order_id`, `parentOrderId` → `order`), or,
for a bare `id`, to the nearest enclosing key that names one (`{"orders": [{"id": 7}]}`).
Envelope keys (`data`, `items`, `results`, `records`, `edges`, `node`, …) are looked
through, unless an object that showed its own `id` first wraps them: the `items` of an
order are its line items, not orders. A bare `id` with nothing naming it belongs to the
route the answer came from: an endpoint and its collection (`/api/orders`,
`/api/orders/recent`) are the endpoint's resource, any other path that of its last word
(`/api/products?page=2` → `product`). A compound key names the resource of its last word
that is one (`myOrders`, `recentOrders`, `orderList`, `order_history` → `order`), and
`data`, `results` or `payload` stay envelopes even under an object with an `id` (a request
id beside the list). Singular and plural meet (`orders` / `order`,
`categories` / `category`, `addresses` / `address`); irregular ones don't (`people` /
`person`: name the parameter as your id fields do, `/api/people/{person}`). Ids of
resources no endpoint has are not kept at all.

**Scope.** An endpoint with other parameters (`/t/{tenant}/invoices/{id}`,
`/api/users/{user}/orders/{order}`) keys its objects by them too, for APIs that number
objects per parent: invoice 5 of `acme` is not invoice 5 of `globex`. Its objects are
learned from answers to its own routes (`/t/acme/invoices`, the objects, a create's
`Location`) or from an answer naming the user as owner; an id learned elsewhere doesn't
vouch for them.

**Ids as the application reads them.** Leading zeros are stripped before the 256-byte cap
(`000…0001077` is 1077, as integer parsing reads it), a `;` ends the id (matrix parameters,
which servlet containers drop) and `5.0` is 5; a longer value is judged as an opaque object
that is never owned.

**Signals**, per user and endpoint within `window_secs`, all counting only objects that
aren't the user's own:

| Signal | Raised when the user, in the window, … | Default |
|---|---|---|
| `unowned` | touched this many distinct objects that were neither theirs nor shared | 5 |
| `distinct` | touched this many distinct objects that weren't theirs (shared ones too) | 50 |
| `sequential` | touched this many unowned numeric ids within a block of 16, among their last 32 unowned numeric ids (enumeration; at most 16) | 5 |
| `not_found` | got this many 403 / 404 answers, and they were at least half of the answers (probing) | 10 |
| `pollution` | named the object twice with different values: `?id=` (or the parameter's name) in the query, or a top-level body field (form, multipart or JSON), against the path. Every value of a repeated one counts (`?id=MINE&id=VICTIM`: PHP, Django and Rack read the last), and the whole query and body are read, empty `&&` pairs skipped | on (`pollution = false` turns it off) |

`pollution` reads keys as lenient frameworks bind them: any case (`?ID=`), `;` as a
separator, and `.` or a space for `_` (PHP's `order.id`).

`0` turns a count off. **An access to an object that is the user's own never raises a
signal** (only `pollution`, which names another object), so users always reach their own
objects, however many, even with `action = "block"`.

**Thresholds that follow the endpoint.** `unowned` and `distinct` rise with the
endpoint's normal level: once 30 windows have ended, the threshold is at least `factor`
(3) times the level, the 95th percentile of what users' windows held. On an endpoint
whose objects your answers don't reveal (everyone looks foreign), the threshold rises
instead of flagging everyone. Only clean windows count: a window that raised any signal,
or in which a request was refused (blocked or challenged, or would have been in detect
mode), stays out. So every window counted held less than the threshold of its time, and
the level in use moves towards the percentile by at most one bucket (×2) an hour, up or
down, and never lifts a threshold above 8 times its configured value (`unowned` 5 → at most
40, `distinct` 50 → 400): users who keep reading others' objects under the threshold can
slow detection that far, and no further.
Path values made of lower-case letters, `-` and `_` only (`/api/orders/recent`,
`/api/users/me`, slugs) name routes, not objects, and are not judged; nor are requests
without a verified token.

**Sensitive endpoints.** `sensitivity = "high"` halves an endpoint's count thresholds
(rounded up, at least 2); thresholds set on the endpoint win over both. The route's
data-classification label sets it automatically: once the API inventory found phone
numbers, IBANs, secrets, national ids or card numbers in the route's sampled answers
(`[api] classify_one_in`, see [Sensitive data](#sensitive-data-endpoint-labels-and-log-masking)),
the endpoint counts as `high`; e-mail addresses alone, which nearly every account answer
holds, don't. A configured `sensitivity` keeps winning.

**What happens.** `action` belongs to the section (or to an endpoint) and is independent
of `mode`; in detect mode nothing is enforced anyway. With `log` (the default) a flagged
request is logged as an `alert` with the reason
`bola:orders:unowned+sequential user=385e72fd object=daf2da93` and the field
`pattern_guard.bola`, and counted, while another layer still decides it. With `challenge`
or `block`, in prevent mode, `bola` is the deciding layer like any other (raised after
`behaviour`, so it never takes a tie from another layer); a block answers 403. **A `bola`
block never counts towards an automatic ban**: it judges one verified user, who keeps
being refused while over a threshold, and banning the IP would lock out everyone behind
it (a NAT, an office) on a signal that can fire on legitimate use.

`pattern_guard.bola` in the decision log (only on flagged requests):

```json
{"endpoint": "orders", "signals": ["unowned", "sequential"], "action": "log",
 "object": "daf2da93b81c0e44", "unowned": [5, 5], "distinct": [5, 50],
 "sequential": [5, 5], "not_found": [0, 10]}
```

`object` is the 64-bit hash of the object id; each count is `[value, threshold]` (the
threshold as adapted). Metrics: `pattern_guard_bola_flagged_requests_total`,
`pattern_guard_bola_signals_total{signal}`, `pattern_guard_bola_learned_ids_total` (owned
ids learned from answers), `pattern_guard_bola_users` (users with owned objects
remembered) and `pattern_guard_bola_unread_responses_total` (answers read only in part
because all readers together held their memory budget; non-zero means ownership was
missed under load).

**Memory and privacy.** Users and objects are 64-bit SHA-256 hashes; no id, token or
claim is stored or logged. Each user's owned objects are two Bloom filters of
`max_ids_per_user` (512) ids each: the last 512 to 1 024 ids, in 1 KiB each, with ~1 %
false "owned" answers per resource of an endpoint (a missed signal, never a false one).
One answer adds at most half of `max_ids_per_user` (256) new ids, so no single answer can
push out what the user owned before it. At most `max_users` (20 000) users and as many
windows (~0.6 KiB each, ~1.1 KiB with 32 unowned numeric ids) are kept, the least
recently active evicted, plus the sharers of 100 000 objects: up to ~70 MiB at the
defaults. Answers being read for ids hold at most
64 MiB together; past that, an answer is read only as far as it got. With
[persistence](#persistence), the owned objects and the baselines are saved to
`<path>.bola`.

**Where it can be wrong** (why `log` is the default; read the flagged lines before
enforcing):

- **Objects opened without having been shown.** A client that opens objects straight away
  (an app's cached list, links from e-mails) after the gateway restarted without
  persistence or forgot the user (more than `max_users` active) looks foreign, unless the
  object's answer names its owner by the token's user claim. Five such objects in a window
  raise `unowned`. The same goes for objects that came back only under another name (an
  order shown only as `{"purchase": {"id": …}}`, or a bare `id` from an unrelated route).
- **Staff and integrations** that read many users' objects legitimately (support, admin
  tools, exports) are flagged. Keep their traffic off the configured endpoints, or raise
  the endpoint's thresholds.
- **Public objects on a configured endpoint** count as foreign until three users have
  read them, and sequential public ids (`/api/articles/1`, `/2`, …) can raise
  `sequential` meanwhile. Configure endpoints whose objects belong to users.
- **Answers without ids** (HTML pages, ids only in fields such as `number` or `ref`)
  teach nothing: every user looks foreign until the baseline has 30 windows.
- **What answers vouch for.** Learning trusts the user's own answers: a list route with
  its own BOLA (`/api/orders?owner=bob` answering bob's orders to mallory), or an answer
  echoing what the user stored (free-form JSON with an `order_id` key), makes those ids
  theirs. Line items listed *before* their order's `id` count as the route's resource.
- **`pollution`** flags an API that uses `?id=` on an object route for something else.
- **Objects learned elsewhere on scoped endpoints.** Objects of an endpoint with other
  parameters listed only on another route (`/api/me/invoices` for
  `/t/{tenant}/invoices/{id}`) look foreign until a scoped route or the object's owner field
  shows them.
- **Capacity.** One answer teaches at most 256 new ids, so the 257th order of a long export
  looks foreign; and the owned set is shared by the user's resources, so scrolling about
  1 000 ids of one configured resource pushes out another's.
- **No escalation.** Without bans, a user under `block` can read up to the threshold minus
  one foreign objects per window, indefinitely (about 380 a day at the defaults), and the
  403 shows where the threshold is. With `challenge`, a solved challenge's clearance lifts
  the later ones too, so it slows a script only once.
- **Heavy users.** Windows over the threshold never count towards the baseline, so a group
  of users whose objects your answers don't reveal and who read many of them stays flagged
  instead of raising the level.
- **Claims and issuers.** A user claim is bound to its issuer, and one key file counts as
  one issuer; a JWKS file that holds several identity providers' keys needs `issuer` set
  for owner fields to vouch.

## Verified crawlers

`[verified_bots]` (off by default: it fetches the lists below) recognises search engines'
and AI crawlers by the IP ranges their operators publish. A request whose User-Agent names
a provider's crawler is:

* **verified** when its address is in that provider's ranges: the behavioural engine's
  challenge, delay or block is skipped (`verified crawler google: behavioural challenge
  skipped` in the reasons). A crawler behaves like a bot because it is one; challenging
  Googlebot takes a site out of search. The WAF, custom rules, rate limits, bans and traps
  still apply.
* **fake** when it isn't, once those ranges are loaded: `fake_action` (`challenge` by
  default, a block while `[challenge] enabled = false`; `log` or `block`), layer `crawler`
  (`crawler:google claimed from outside its published ranges`). A real crawler never
  claims to be another; scanners often do.
  These blocks don't count towards a ban.
* neither while the provider's ranges aren't loaded: a failed fetch never makes the real
  crawler look fake.

```toml
[verified_bots]
enabled = true
providers = ["google", "bing", "apple", "openai", "duckduckgo"]   # the default: all
refresh_secs = 86400            # 3600 to 604800; an hour after a failure
fake_action = "challenge"

[[verified_bots.custom]]        # any operator that publishes its addresses
name = "uptime"
user_agents = ["UptimeRobot"]   # case-insensitive substrings of the User-Agent
urls = ["https://example.com/uptime-ips.txt"]   # JSON like the search engines', or one address / CIDR per line
```

| Provider | User agents | Lists |
|---|---|---|
| `google` | Googlebot, Google-InspectionTool, GoogleOther, Storebot-Google, AdsBot-Google, Mediapartners-Google | common-crawlers.json, special-crawlers.json |
| `bing` | bingbot, AdIdxBot, BingPreview | bingbot.json |
| `apple` | Applebot | applebot.json |
| `openai` | GPTBot, OAI-SearchBot | gptbot.json, searchbot.json |
| `duckduckgo` | DuckDuckBot | duckduckbot.json |

The lists are fetched at start and every `refresh_secs` by one background task (HTTPS with
the system's CAs; at most 4 MiB and 100 000 prefixes each), kept across reloads, and the
last good list stays when a fetch fails. Metrics: `pattern_guard_crawlers_total{result}`
(verified, fake), `pattern_guard_crawler_lists_total{result}`.

## Bans and honeypot traps

- `[bans]` (on by default): `threshold` enforced blocks within `window_secs` ban the IP for
  `ban_secs`. Each repeat ban lasts `escalation`× longer, up to `max_ban_secs`.
  In detect mode no repeat offender is banned, and the ban is noted instead: the block
  that would have triggered it carries the reason `would ban for <n>s` in the decision log, and for
  as long as that ban would have lasted the client's further blocks count towards
  nothing, as they would under a real ban. So `grep "would ban"` over a detect-mode log
  lists the clients prevent mode would ban; look for a real user among them before
  switching. Nothing reaches `/bans` or `[crowdsec] push`, and what detect mode counted
  never lengthens a later real ban. A block by a layer in `detect_layers` is counted the
  same way, apart from the enforced blocks (see [Watching some layers](#watching-some-layers)).
  `enabled = false` turns off these bans, their `would ban` notes and the bans other
  layers make through `[bans]` (near-duplicates, exploit success, sessions); it doesn't
  turn off trap and decoy bans (below).
- `[traps]`: path prefixes your site never serves, e.g. `/wp-login.php` on a
  non-WordPress site. One request to a trap bans the client for `traps.ban_secs` (longer
  for a client banned before: `[bans] escalation`, up to `max_ban_secs` or `traps.ban_secs`,
  whichever is longer), in detect mode too (enforced only in prevent mode) and whatever
  `[bans] enabled` says, unless a browser made it for a page or a link previewer fetched
  it (the signs in [Who touched it](#who-touched-it)): a third party can make that happen
  to anyone (an
  `<img src=/wp-login.php>` in a comment is fetched by every viewer's browser). Such a hit
  is forwarded and logged (action `allow`, reason `trap-log:<prefix> (<why>)`), and bans
  nobody. A scanner sending those signs walks past the trap; it still shows in the log.
- Bans live in the reputation store as source `gateway:ban`, so they are enforced, expire
  on their own, and are logged like CrowdSec decisions.
- On the admin port: `GET /bans` lists bans and `POST /bans/unban?ip=…` lifts one.

## Deception

`[deception]` (opt-in) puts decoys into your pages that a person never sees and an attacker
reading the page source can't resist: an autonomous agent, a scanner, a form-filling bot.
Touching one is near-certain proof of an attacker, unless a browser did it for a page
(see [Who touched it](#who-touched-it)).

```toml
[deception]
enabled = true
# secret = "…"              # hex, ≥ 32 characters; default: derived from the challenge key
# max_body_bytes = 524288   # larger HTML pages are streamed unchanged
# ban_accounts = true       # also ban the account ([[operations]] / [[logins]] identities)
# challenge_subnet = true   # challenge the client's /24 (IPv6 /64) for as long
# challenge_fingerprint = false
```

| Decoy | Where | A touch is |
|---|---|---|
| Hidden link to an admin-looking route (`/staff/reports/4f1c2a9e`) | before `</body>` of HTML pages | a request to it or below it, by whole path segments (any method, encoding or case; `/staff/reports/4f1c2a9e7` is another route) |
| Comment naming an internal API endpoint and an API key (`<!-- internal endpoint /api/private/billing/7e3f01ab, auth: Bearer key_live_… -->`) | next to the link, before `</head>` or right after `<body>` (per deployment) | a request to the endpoint, or the key used as a value of its own (see below) |
| Honeypot field (`<input name="website_2f9c" form="…" hidden …>`) | before `</form>` of same-origin POST forms | the field sent with a non-empty value (form, multipart, JSON or query) |
| `Disallow:` lines: the two routes above and two more (`/backup-3f9a1c/`) | robots.txt | a request to any of them |

**The key** counts only where a client that read the comment would put it: as a header's
whole value (`X-Api-Key: <key>`, also one of several a proxy joined with commas), after a
scheme (`Authorization: Bearer <key>`, `Token token="<key>"`), as the user or password of
`Authorization: Basic`, as a query, form, multipart text or JSON string value (anywhere in
the document), a path segment, or the whole body. Never as part of a longer text: a HAR file or a saved page sent to a support form, an editor saving the page's
HTML, a quote of a post that shows the key. And never in `Cookie`, `Referer` or `Origin`,
which a browser fills in by itself from what a page or another site chose (an attacker's
page can send its own URL, key included, as the referrer; attribution scripts copy landing
URLs and their parameters into cookies, which would then re-ban on every request).

**Payload exemptions.** Where the WAF doesn't inspect payloads (paths in
`waf.exclude_paths`, requests a `skip_waf` rule matches: an upload route, a webhook, an
editor), the key isn't looked for in the target or the body, and neither is the field:
that is where echoes of a page arrive. The key in a request header still counts there
(`waf.exclude_paths = ["/api/"]` doesn't let `X-Api-Key: <key>` through), and so do the
decoy routes, like traps. Names in `waf.exclude_params` are never looked at for the key or
the field, wherever they appear.

**Per deployment.** Every route, word, key and field name is derived with HMAC-SHA-256
from `deception.secret`, or from the challenge key when it is empty, and so is some of their
shape: the layout of the link's path, the key's prefix and length, the comment's wording and
where it goes, the order of the attributes. They look like an ordinary site's routes and
keys and differ from site to site, so a list of them from one site is no use on another.
That doesn't make them impossible to spot: the word lists are in this repository, and a
tool that knows what to look for (a link with `hidden`, `aria-hidden` and `tabindex="-1"`,
a field that names a form the page doesn't have, a comment with a key in it) can skip them
on any site. They catch agents and scanners that read the markup without that knowledge.
They stay the same across reloads (unless the secret or the challenge key changes). Across
restarts too when either secret is set, or with [`[persistence]`](#persistence), which then
saves the generated challenge key (also when challenges are off). With neither, the random
per-process key gives new decoys on every restart. When several instances serve one site,
set `deception.secret` (or `challenge.secret`) to the same value on all of them, or a page
from one instance would carry decoys the others don't know.

### Who touched it

A third party can make a victim's browser touch a decoy: an image in a comment
(`![](/staff/reports/…)`) that every viewer's browser fetches with its cookies, a link or a
redirect to the hidden link or to `/?q=<key>` on another site, a link sent by email. So a
touch only bans when nothing says a browser made the request for a page. Browsers say so
in their [Fetch Metadata](https://developer.mozilla.org/en-US/docs/Glossary/Fetch_metadata_request_header)
headers, and a touch with any of these is **logged, never banned**:

- `Sec-Fetch-Site` of `same-origin`, `same-site` or `cross-site` (a page, a script or
  another site caused it);
- `Sec-Fetch-User: ?1`: a navigation the user started, a link click. Also with
  `Sec-Fetch-Site: none`, because that is how a browser opens a link clicked in an email or
  chat application (and a typed address);
- `Sec-Fetch-Dest` of a subresource (`image`, `script`, `style`, `iframe`, …);
- `Sec-Purpose`, `Purpose` or `X-Moz` of `prefetch` / `prerender` (speculation rules,
  `<link rel=prefetch>`, JavaScript prefetchers);
- for browsers without Fetch Metadata: an `Origin` header (a cross-origin form post or
  fetch), an `Accept` that asks for an image, media or a stylesheet first, a `Referer`
  from another host than the one asked (a link or a frame on another site; the port is
  ignored), or a Safari or iOS user agent older than 16.4, the first WebKit with Fetch
  Metadata (every browser and WebView on iOS uses the system's WebKit);
- the user agent of a link previewer or mail link scanner, which fetches a URL someone
  posted or mailed: Slack (`Slackbot`, `Slack-ImgProxy`), Microsoft Teams / Skype
  (`SkypeUriPreview`, `MicrosoftPreview`) and Office (`ms-office`, `Microsoft Office`, also
  its check of a link before opening it), Discord, Telegram, WhatsApp, LinkedIn,
  Facebook (`facebookexternalhit`, `Facebot`; iMessage previews send that string too),
  Twitter / X, Gmail's image proxy (`GoogleImageProxy`) and `Google-Safety`.

What remains are clients that chose the request: curl, scripts, scanners and the HTTP tools
of most agents (no Fetch Metadata; a `Referer` from this same host, which crawling scanners
send, changes nothing), and `Sec-Fetch-Site: none` without user activation (browser
automation navigating to a URL, an extension). Their touch is a trap hit. Old Chrome and
Firefox user agents are not taken as a sign, because scanners commonly send such strings.

A logged touch is forwarded like any other request and leaves no ban or mark. It appears in
the decision log (action `allow`, reason `trap-log:decoy:<kind> (<why>)`, e.g.
`trap-log:decoy:link (sec-fetch-dest)`) and in
`pattern_guard_decoy_touches_total{result="logged"}`. A client can send these headers to
walk past the decoys; that is the price of never banning a victim. Decoys are a bonus
signal, and those touches stay visible.

**A trap hit**: layer `trap`, reason `trap:decoy:<kind>` (`link`, `endpoint`, `robots`,
`key`, `field`), and the client IP is banned at once for `[traps] ban_secs`, escalating like
`[bans]` (ban reason `decoy <kind>` in `/bans`). For as long as that ban:

- the **account** is banned too (blocked from every address, layer `reputation`, reason
  `gateway:decoy: account=<hash>`) when the request carried an identity that an
  `[[operations]]` or `[[logins]]` entry reads from a header or a cookie, hashed as that
  entry hashes it:
  - a **header token** the client sends on purpose (a bearer token, an API key header):
    always;
  - a **cookie** or cached Basic, Digest, Negotiate or NTLM credentials: only when the key
    came in a request header that only the client's own code sets (`X-Api-Key: <key>`,
    `Authorization: Bearer <key>`). A page on another site can't add such a header
    without a CORS preflight (and its request would carry `Origin` and Fetch Metadata), so
    the client chose to send the key with its session. Any other touch (the hidden link,
    the key in the query or the body, cached Basic credentials) leaves a cookie or Basic
    session alone: a browser attaches those to every request to the site by itself, also
    to one a third party makes it send, and a browser without Fetch Metadata can't always
    be told apart from a script;
  - never a query, form or JSON field: anyone can type someone else's user name there,
    and lock them out.

  A `header:` identity must be one that no client attaches by itself. A native app whose
  HTTP layer adds `Authorization: Bearer` to every request to your host (also to image
  URLs taken from user content), or a front proxy that derives `X-Forwarded-User`,
  `X-Auth-Request-User` or `Cf-Access-Authenticated-User-Email` from a cookie, makes that
  header as ambient as a cookie: a post with an image pointing at the hidden link would
  ban each viewer's account. Don't name such headers in `[[operations]]` / `[[logins]]`,
  or set `ban_accounts = false`;
- the client's **subnet** (/24, IPv6 /64) is **challenged**, not blocked (reason
  `gateway:decoy: subnet …`): other people share it, and a person passes the challenge
  once. Not when the client is itself a trusted proxy, and not while `challenge.enabled =
  false` (it would block the neighbours);
- with `challenge_fingerprint = true`, every client with the same
  `client_ip.fingerprint_header` value is challenged, but only when that header came from
  a trusted proxy (the TLS terminator that computes it). Off by default: a JA3/JA4 value
  is shared by everyone on the same browser or app build, so one agent would challenge all
  of them, and an API or mobile client can't solve a challenge.

Like traps, a touch records the bans in detect mode too (they show up in `/bans` and are
enforced once you switch to prevent mode), and also with `[bans] enabled = false`. Decoys
are injected in both modes.
`POST /bans/unban?ip=…` also lifts the subnet, fingerprint and account marks that this
client's touches left. The marks are bounded (100 000 per kind) and, with
`[persistence]`, saved with the bans (hashes only, as held in memory) and restored for
what is left of them.

**Injection never breaks a page.**
- No script and no inline style: a Content-Security-Policy stays intact. The elements are
  hidden with the `hidden` attribute plus `aria-hidden="true"` and `tabindex="-1"` (so screen
  readers and keyboards skip them); the link has `rel="nofollow"`, the field
  `autocomplete="off"`.
- The field names a form id that doesn't exist, so browsers never submit it (and an
  application that rejects unknown fields never sees it); only a client that builds the
  request from the markup does.
- Forms get a field only when they POST to this site (no `action`, or a relative one):
  a form posting to a payment provider is left alone.
- Only real markup is changed: never inside a comment, a tag or attribute value,
  `<script>`, `<style>`, `<textarea>`, `<title>` or another raw-text element. A page that is
  malformed where it matters (an unterminated tag, comment or script), not UTF-8,
  containing NUL bytes, declaring another charset, or carrying a body digest, is left as it
  is. A page without `</body>` gets the link at its end only if it is a whole document;
  fragments get only form fields. The comment goes next to the link when the page has no
  `</head>` or `<body>` in markup for it.
- Pages of client-hydrated apps (React / Next.js, Vue / Nuxt, Svelte, Angular, Remix,
  Gatsby, Qwik, Solid, Inertia; recognised by their markers) are left alone: an extra
  element in hydrated markup makes the framework discard it or report a mismatch.
- Pages with speculation rules (`<script type="speculationrules">` or a
  `Speculation-Rules` header) get no hidden link, only the comment and the fields: eager
  rules make the browser prefetch or prerender every matching link, the hidden one too.
  Those requests carry Fetch Metadata and would only be logged, but every visitor would
  log one. In Astro pages (recognised by `/_astro/`, `<astro-island` or `data-astro-`) the
  link also gets `data-astro-prefetch="false"`, which Astro's `prefetchAll` honours.
- Only `200 text/html` responses that aren't compressed (any `Content-Encoding`), partial
  (`Content-Range`), answers to `HEAD`, downloads (`Content-Disposition: attachment`) or
  marked `Cache-Control: no-transform` (the way to exclude a page). A page is buffered until it ends, at most
  `max_body_bytes` and one second; a longer or slower one (a streamed page) is passed on
  unchanged, the buffered part first. `Content-Length` is set to the new length, and a
  strong `ETag` becomes weak. JSON, images and every other type are never touched.
- Decoys go in after `[response_inspection]`, so a decoy key never looks like a leak.

**robots.txt.** The gateway asks your application for `/robots.txt` without compression,
then adds the decoy routes as `Disallow:` lines to every group, after its last `User-agent`
line (blank and comment lines between a group's `User-agent` lines don't end it, as in RFC
9309; a crawler follows only the most specific group that names it), and adds a
`User-agent: *` group if there is none. When your application has none (404 / 410, or the
HTML page an app serves for every path), the gateway serves a minimal one. Listing the
hidden link there keeps search engines, which may follow `nofollow` links, away from it.

**Compression.** Compressed pages are never changed, so decoys only appear when your
application sends HTML uncompressed: compress in the TLS terminator in front of the
gateway instead.

**False positives to know about.**
- Crawlers that ignore robots.txt (the Internet Archive's, some SEO tools) and link
  checkers or extensions that fetch every link of a page from outside a page (no Fetch
  Metadata, or `Sec-Fetch-Site: none`) touch the hidden link or a robots.txt route and are
  banned. Add the ones you want to `access.allow`.
- Search engines cache robots.txt for up to a day: right after you enable deception, a
  crawler that still has the old file may follow the hidden link. Enable it in detect mode
  first and look at `/bans` before switching to prevent mode.
- A browser without Fetch Metadata whose user agent doesn't say so (Firefox before 90,
  Chrome before 76) that a third party makes open a decoy link without a Referer (a
  redirect, a link with `rel=noreferrer`) looks like a script: its IP is banned and its /24
  challenged. Its cookie session is not. Images, stylesheets and form posts from such
  browsers are still recognised by `Accept` and `Origin`.
- Mail scanners that fetch links with a browser's user agent and no Fetch Metadata
  (Proofpoint, Mimecast, Microsoft Safe Links detonation) look like scripts: a decoy link
  mailed to a protected mailbox bans the scanner's address and challenges its /24, which
  can break its scans of your real links. Put their ranges in `access.allow` if that
  matters.
- `Sec-Fetch-Site: none` without user activation still bans. Browsers send it, besides
  automation, for some loads nobody clicked (unverified): a restored session or a
  discarded mobile tab reloaded on return, an in-app WebView loading a tapped link, an
  extension's background fetch. A logged touch is forwarded, so a decoy URL a person was
  tricked into opening stays in their tabs and history, and such a reload asks for it
  again.
- A site stylesheet that overrides the `hidden` attribute (`a { display: inline }` beats
  `[hidden]`) makes the link visible. A person who clicks it is only logged (a click carries
  `Sec-Fetch-User`), but test your pages.
- Text browsers that ignore `hidden` (lynx) show the link, and send no Fetch Metadata.
- The subnet challenge reaches everyone in the /24 (a campus, an office, a mobile carrier's
  NAT, a cloud provider's range) for the length of the ban. People pass it once each, but
  API clients, apps and scripts can't solve it: they are refused (`challenge_required`)
  until the ban ends. On API-heavy sites set `challenge_subnet = false`, or put partners in
  `access.allow`.

Metrics: `pattern_guard_decoys_injected_total{response="html|robots_txt"}` and
`pattern_guard_decoy_touches_total{decoy="…",result="banned|logged"}`; trap hits also count
in `pattern_guard_blocked_total{layer="trap"}`.

## Protocol enforcement

`[protocol]` (on by default) applies the ideas of OWASP CRS 911/920. Each refusal uses
its proper status:

| Check | Status |
|---|---|
| Method not in `allowed_methods` | 405 |
| Request target over `max_url_bytes` | 414 |
| More than `max_headers` fields, or over `max_header_bytes` | 431 |
| More than `max_query_args` | 400 |
| NUL byte (raw or `%00`) in the target | 400 |
| Missing Host | 400 |
| Path ending in a `restricted_extensions` entry (e.g. `.bak`, `.sql`) | 403 |

## Security headers

`[response_headers]` (on by default). Added only where your app hasn't set them:
`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and `Referrer-Policy`.
HSTS, CSP, Permissions-Policy and COOP are opt-in. Fingerprinting headers (`Server`,
`X-Powered-By`, `X-AspNet-Version`, …) are removed. Set a value to `""` to disable it.

## Origin authentication

If attackers can reach your application without going through the gateway, every
protection here is bypassed. The strongest fix is the network: bind the application
to localhost or a private network, or firewall it so only the gateway can connect.
When that isn't possible (a cloud load balancer, a shared network, a public IP you
can't close), `[origin_auth]` adds a secret header to every request the gateway
forwards, and the application, or the web server in front of it, refuses requests
without it:

```toml
[origin_auth]
enabled = true
header = "x-origin-auth"                     # default
secret_env = "PATTERN_GUARD_ORIGIN_SECRET"   # or secret = "..."
```

* The secret is at least 32 visible ASCII characters (letters, digits, punctuation; no
  spaces), with at least 8 different ones: `aaaa…` is refused.
* A copy of the header sent by a client is replaced, so clients can't forge it.
* `TRACE` and `TRACK` requests never carry the secret, and lose a client's copy: an
  upstream answers them by echoing the request, headers included, in the body (Apache's
  `TraceEnable` is on by default), and `[protocol]` refuses them only in prevent mode.
* The header is removed from response **headers**. An application that echoes request
  headers in a response **body** (phpinfo, Django or Laravel debug pages, Spring's
  `/actuator/httpexchanges`) still reveals it, unless `[response_inspection]` is on: then
  the gateway overwrites the secret with `*` in the part of each uncompressed text
  response it buffers (`max_bytes`, 256 KiB) and logs `data_leak:origin_auth_secret`.
  Compressed responses, other content types and anything past `max_bytes` are not
  covered, so turn such pages off in production.
* Reserved names are refused: headers the gateway, hyper, proxies or frameworks give a
  meaning to (`authorization`, `cookie`, `host`, `expect`, `accept-encoding`, `range`,
  `content-*`, `if-*`, `x-forwarded-*`, `x-pattern-guard-*`, the client-IP header, …),
  so the secret can't replace or confuse a header already in use.
* A missing `secret_env` variable (or one that isn't valid Unicode) stops start-up (and
  `--check`), and refuses a reload.
* The section applies on reload. `secret_env` is read from the environment of the running
  process, so a new value there needs a restart; a new inline `secret` reloads.

Check it upstream. In application code, compare with a constant-time function
(`hmac.compare_digest`, `crypto.timingSafeEqual`, `subtle::ConstantTimeEq`). In nginx:

```nginx
map $http_x_origin_auth $from_gateway { default 0; "<the secret>" 1; }
server {
    if ($from_gateway = 0) { return 403; }
    ...
}
```

Generate the secret with `openssl rand -hex 32` and rotate it like any other credential:
it is only as private as the gateway's environment and the network between the
gateway and the application. Prefer a private network for that hop: the header travels in
plain HTTP.

## Data-leak blocking

`[response_inspection]` (opt-in) scans uncompressed text responses for things that
should never reach a visitor:
- SQL errors (MySQL, PostgreSQL, Oracle, SQL Server, SQLite);
- PHP, Java, Python, .NET and Node error pages and stack traces;
- directory listings;
- private keys and AWS access keys.

```toml
[response_inspection]
enabled = true
action = "block"     # the default when omitted; "log" passes leaks on and logs them
max_bytes = 262144   # bytes of each response inspected (256 KiB)
content_types = ["text/html", "text/plain", "application/json", "application/xml", "text/xml"]
```

`action` defaults to `block`: in prevent mode a leaking response is replaced by a generic
500 page, unless `data_leak` is in `detect_layers`. With `action = "log"`, in detect mode or
with `data_leak` watched, it is passed through and logged (layer `data_leak`). Responses
larger than `max_bytes` are inspected at the start and the rest is streamed unchanged.

## Exploit-success detection

An attacker, or an agent, iterates until a payload works, and the WAF misses the one that
does. The answer shows it worked. `[exploit_detection]` (off by default, `action = "log"`
when on) reads the answers `[response_inspection]` buffers (it needs it enabled, and that
section's own `action` defaults to `block`, so leaks are then blocked in prevent mode; set
`response_inspection.action = "log"` to only log them) and flags two kinds of
answers, layer `exploit`, reason `exploit:<kind> on <METHOD /template> (…)`:

* **Exploit output** to a request that asked for it: `/etc/passwd` lines (`unix_passwd`),
  a process environment (`proc_environ`), `win.ini` (`win_ini`), the output of `id`
  (`id_output`) or `uname -a` (`uname_output`). "Asked for it": a value of the request
  names the file (`passwd`, `/etc/`, `environ`, `/proc/`, `win.ini`), or the WAF found
  command-injection traces in one (any score, even far below `log_score`). A tutorial page
  that shows a passwd line is read by requests that don't, so it passes.
* **A probe's answer far from the route's normal.** A request is a *probe* when the WAF
  scored one of its values at least `probe_score` (default 4, its log level) without
  blocking it, when another layer challenged it and it passed with a clearance (an agent
  that solves proof-of-work), or when its client had a WAF block within
  `waf.near_duplicate.window_secs` (needs `[waf.near_duplicate]`, on by default). A
  request with SQL or NoSQL traces in a value, at any score (`1 OR 1 IN (1)` scores 2), is
  a weak probe: compared too, with twice the margin for records. So is a value of
  another type than its parameter's usual one, as the API inventory learned it from
  clean requests (at least `min_samples`, 95 % of one type): `1 OR 1 LIKE 1`, which the
  WAF sees nothing in, sent where `id` was always an integer. A broken link with a text
  id is a weak probe too, but its answer ("no such item") lists no more than usual. Its answer is compared
  with the last 16 clean answers of the same path template (`/products`, `/api/orders/{n}`,
  whatever the method: an application that reads `$_REQUEST` answers a `POST` of JSON
  like the `GET`), once there are `min_samples` (5):
  * `records`: `extra_records` (3) more records than the most the route returned, and
    1.5 times as many (`<tr>`, `<li>`, JSON objects: a tautology or `UNION` that lists the
    table, another customer's data);
  * `size`: `size_factor` (3) times the largest clean answer and 1 KiB more (sizes of
    unbuffered answers from `Content-Length`);
  * `server_error`: a 5xx where the route's clean answers had none;
  * `slow`: `slow_secs` (2 s) later than the slowest clean answer and three times as late
    (a time-based injection: `SLEEP(5)`).

Only clean requests teach a route: no WAF finding, nothing challenged, allowed, from a
client without WAF blocks. Probes never do, so an attacker can't make its dump the normal.

In prevent mode with `action = "block"` the answer is replaced by the generic 500 page of
data-leak blocking (it looks like the application failing, not like a block: no signal to
iterate on) and the client is banned through `[bans]` (`ban_secs`, escalation). Detect
mode and `action = "log"` only log. `exclude_paths` (prefixes) are never checked, e.g. an
admin console that shows system files. Metrics
`pattern_guard_exploit_successes_total{kind="output|records|size|server_error|slow"}` and
`pattern_guard_exploit_answers_replaced_total`.

```toml
[response_inspection]
enabled = true
action = "block"     # the default: prevent mode replaces leaking answers; "log" only logs

[exploit_detection]
enabled = true
action = "log"       # "block": replace the answer (prevent mode) and ban the client
probe_score = 4.0    # a WAF score that makes a request a probe (below waf.block_score)
min_samples = 5      # clean answers of a route before probes are compared with them
extra_records = 3    # more records than the route's most (and 1.5x): flagged
size_factor = 3.0    # times the largest clean answer (and 1 KiB more): flagged
slow_secs = 2.0      # later than the slowest clean answer (and 3x): flagged
max_routes = 10000   # routes remembered (LRU)
exclude_paths = []   # path prefixes never checked
```

The answers to a probe, or to a request that asked for a file or a command's output,
are read whatever their type (a traversal's `/etc/passwd` comes as a download), up to
`response_inspection.max_bytes`.

What it doesn't see: an exploit whose answer looks like any other (blind injection
without a delay, a write that returns 200), answers it doesn't buffer (compressed,
binary, or past `max_bytes`: only `Content-Length`, the status and the delay), and probes
on a route with fewer than `min_samples` clean answers (a new route, or one only
attackers use).

## Session-sequence scoring

One request rarely shows an attack; the order of many does. `[sessions]` (off by default,
`action = "log"` when on) scores what a client does through the stages of an attack:

| Stage | What counts |
|---|---|
| recon | paths that map an application: `robots.txt`, `sitemap.xml`, `swagger` / `api-docs` / `openapi*`, `.git`, `.env`, `server-status`, `actuator`, `phpinfo`; a decoy or trap touch; the third distinct path answered 404 |
| probe | a WAF finding (at `log_score` or above), a `[protocol]` violation, a `[bola]` signal |
| mutation | a near-duplicate of a blocked payload that is still suspicious; WAF blocks in two attack classes, or three WAF blocks |
| exploit | an `[exploit_detection]` detection; a `[bola]` signal on a 2xx answer (another user's object was read) |

A session is kept per client IP and, when the request carries one, per **account**: the
verified user of `[identity]`, else a keyed hash of the `Authorization` or `X-Api-Key`
value. An agent that rotates its address but keeps its token is one session. When a
session reaches `block_after` (3) stages in order within `window_secs` (a stage may be
skipped; a stage counts after another when it was seen after that one was first seen),
it is decided, once per window:

* prevent mode, `action = "block"`: the request is blocked (layer `session`, reason
  `session:recon>probe>mutation (robots.txt, waf, near_duplicate)`), the IP banned
  through `[bans]` (`ban_secs`, escalation), and with `block_accounts` (default) the
  account blocked from every address for `bans.ban_secs` (`session:account blocked
  after …`). A decision on the answer (a 404, an exploit) bans for the requests that
  follow.
* detect mode, or `action = "log"`: the decision is logged (`session: would block`).

A person rarely gets there: a false positive is a probe, editing it is no mutation (only
a near-duplicate the WAF still finds suspicious is), and recon paths are what crawlers,
scanners and agents fetch, not browsers. A developer who reads the API docs, then sends
payloads in two attack classes, does: run security tests from an `allow` address.
Metrics `pattern_guard_sessions_decided_total`, `pattern_guard_session_account_blocks_total`.

```toml
[sessions]
enabled = true
action = "log"         # "block": block, ban the IP, block the account (prevent mode)
block_after = 3        # stages reached in order that decide (2–4)
window_secs = 600      # how long a stage counts
block_accounts = true  # with "block": the account too, from every address, for bans.ban_secs
max_sessions = 100000  # sessions remembered (LRU)
```

## API discovery

The gateway keeps an inventory of your API as its traffic shows it, compares it with the
API description you give it, and exports a draft description of what it saw. It never
blocks anything.

```toml
[api]
spec = "openapi.yaml"      # OpenAPI 3.0 / 3.1 or Swagger 2.0, JSON or YAML; relative to this file
zombie_after_days = 30     # 1–3650
learn_requests = 100       # ≥ 1
confirm_clients = 3        # 1–16: distinct clients that confirm an undocumented route
classify_one_in = 10       # classify the JSON of 1 in N responses for sensitive data; 0 = off
```

**Per route** (`METHOD /template`): the engine's route template (`/api/orders/{n}`,
`{uuid}`, `{hex}`, `{token}`), except that API version segments (`v1`, `V2`, `v10`) are
kept, so `/api/v1/…` and `/api/v2/…` stay apart, e-mail addresses become `{email}`, and
segments that look generated become `{token}`: letters and digits mixed the way random
strings mix them (`/s/V1StGXR8_Z5jdHi6B-myT`, `/reset/aB3dE5fG7hI9`, `cus_NffrFeUfNV2Hib`),
and 8–15 characters of upper case, lower case and digits that change class at least every
other character (`/s/9DbyByTvJ0`), while names with digits stay (`v1beta1`,
`oauth2callback`, `sha256sum`). Values that look like words (usernames, slugs, file names)
are recognised by their number: once one parent (`/users`) has 64 distinct literal children
in confirmed routes (the root: 256, so `/graphql` or `/api` deployed later keeps its name),
its other children become `{param}` (`/users/{param}/orders`); the first ones keep their
names.

With a spec, a **documented** request is templated from its operation instead: the raw path
is matched first, so an operation name that looks generated (`/api/getS3PresignedURL`)
stays itself, a documented literal (`/users/search`) is never collapsed, and every value at a
documented parameter becomes a placeholder (`/users/alice` under `/users/{username}` is
`/users/{param}`, `/files/report.json` under `/files/{name}.json` is
`/files/{param}.json`).

**Evidence and confirmation.** Only evidence that an endpoint exists shapes the inventory:
a **clean** request (allowed, no WAF finding, no behavioural flag; in detect mode, one that
would have been allowed) that isn't a well-known scanner probe (`/.env`, `/wp-admin`,
`.bak`, …, the engine's probe list) and isn't an `OPTIONS` preflight, answered by the
application with a 2xx or 304, or with a 3xx for an operation the spec documents with a 3xx
response (`/oauth/authorize`, `/logout`). A 401, a 403, any other redirect (also after a
`POST`), a 404 or a blocked request is no evidence: an application that checks credentials
before it routes, or a single-page app that answers 200 to every path, can't turn a
scanner's probes into routes. A request that is no evidence adds no route and doesn't
refresh one's place in the tables.

A route is **confirmed** when the spec documents it, or once evidence for it came from
`confirm_clients` distinct clients (by address; IPv6 by /48, since one subscriber usually
holds a /56 or a /48) or on as many distinct days (UTC; an endpoint only one admin or
partner uses). Only confirmed routes learn parameters, raise shadow and change alerts,
appear in the draft OpenAPI and are persisted. A route with evidence that isn't confirmed
yet is **on probation**: counted (requests, blocks, statuses, first and last seen, labels)
in a table of 10 000 that forgets the least recently seen route when it needs the room, and
listed in `/inventory` with `"confirmed": false`. Confirmed routes are capped at 10 000 the
same way. Since 404s, blocked requests and probes add nothing, a flood of junk can't push a
waiting route out or reset its count of clients and days.

The inventory records requests, blocks, up to 16 status codes, first and last seen, and
how often the application itself answered (**served**: not blocked by the gateway, and not
404, 405, 410, 501, 502 or 504). From evidence on a confirmed route it also learns:

- **parameters**: query (`query:page`), form and multipart fields (`form:email`) and JSON
  body fields (`json:user.email`, `json:items[].sku`, 4 levels deep), at most 64 per
  request; campaign and click trackers (`utm_*`, `fbclid`, `gclid`, …, `_`) are ignored.
  Names that are values become placeholders (`items[0][sku]` → `items[][sku]`, a map keyed
  by ids, e-mail addresses or dates → `json:scores.{n}`, a generated name such as a bare
  `?aB3dE5fG7hI9` → `query:{token}`, a short id such as `abc123` → `{id}`; `sha256`,
  `rfc3339` and other technical names stay), so a name never carries a value and a map is
  one field;
- **their types**: integer, number, boolean, uuid, email, date, date-time, string (also any
  value over 256 bytes), null, object, array, counted per type. **Values are never kept**,
  in memory or on disk; only the counts per type;
- **credentials**: whether requests carry `Authorization` (bearer, basic, digest or
  another scheme), `X-API-Key`, `Api-Key` or `X-Auth-Token`, and how many did. Never the
  value.

**Against the spec** (`[api] spec` set):

| Alert | When | How often |
|---|---|---|
| `shadow` | A confirmed route the spec doesn't document: evidence for it came from `confirm_clients` distinct clients or on as many distinct days | once per route |
| `zombie` | A documented operation was unused for `zombie_after_days`, counted from its last use or from when it was first seen in a loaded spec (checked every minute). A use is evidence for the operation (see above: a clean request answered with a 2xx or 304, or a 3xx the operation documents), or the same answer to a request from the allow list or an `allow` rule (those skip inspection and are otherwise not recorded). Attack traffic, `OPTIONS` preflights (CORS middleware answers them for any path), a login redirect and a 400 or 401 on an allow-ruled path don't keep a zombie alive, and a partner's webhook isn't one | once, again after it was used and went unused again |
| `change` | A request carried a parameter or body field the documenting operation doesn't declare. Where the spec doesn't say (no parameters or body schema, a free-form object), on an undocumented route, or without a spec: a parameter first seen after the route's first `learn_requests` evidence requests | once per parameter and route |

Matching follows the spec: base paths from `servers[].url` (variables at their defaults)
or `basePath`, path templates with typed parameters (an `integer` parameter doesn't match
`/orders/export`, a `uuid` one only UUIDs), literal segments before parameters, `HEAD` as
`GET`, and `OPTIONS` (CORS preflight) as any operation on the path. Query parameters,
`deepObject` prefixes, `requestBody` schemas (`properties`, `items`, `allOf` / `oneOf` /
`anyOf`, local `$ref`s, 4 levels deep) and Swagger 2.0 `formData` / `body` parameters
are read; external `$ref`s and free-form objects (`additionalProperties`, objects without
properties) count as "doesn't say". The file is read at startup and on every reload; an
unreadable or invalid spec is refused like any config error (at most 16 MiB, 2 000 000
YAML values and 32 MiB of text with aliases expanded and anchored copies counted, so an
alias of a long scalar counts its length; 20 000 operations). A path is matched once per
spec (4 096 matches cached), outside the inventory's lock, in time linear in its length;
paths longer than 512 bytes match nothing.

Each alert is counted in `pattern_guard_api_alerts_total{kind="shadow"|"zombie"|"change"}`
and written to the decision log as its own line, `event_type: "api"` (at most 60 lines a
minute; beyond that, alerts are only counted):

```json
{"timestamp":"…","event_type":"api","src_ip":"198.51.100.20","srcip":"198.51.100.20",
 "http":{"hostname":"shop.example","http_method":"GET","status":200},
 "pattern_guard":{"request_id":"…","api":{"kind":"change","route":"GET /api/orders/{n}",
   "method":"GET","template":"/api/orders/{n}","param":"debug","in":"query","type":"integer",
   "spec_path":"/api/orders/{id}"}}}
```

`pattern_guard.api` always has `kind`, `route`, `method` and `template`; a `change` adds
`param`, `in` (`query`, `form` or `json`) and `type`, and `spec_path` when the route is
documented; a `zombie` names the operation by its spec path and adds `spec_path`,
`unused_days` and `last_used` (Unix time, `null` if never used). A zombie line has no
`src_ip`, `http` or `request_id` (no request caused it). These lines carry no URL, query or
value, and no `pattern_guard.action` or `layer`: select decisions with
`event_type != "api"`. With `[log] mask` (the default), `route`, `template` and `param` are
masked like the rest of the log, in case a value got past the templates.

**Draft OpenAPI.** `GET /inventory/openapi.json` on the admin port returns an OpenAPI
3.0.3 document of every confirmed route the application served: paths from the templates
(path parameters named `n`, `n2`, `uuid`, `token`, `param`, …), query parameters (required
when every sampled request had them), JSON and form bodies with their fields, the status
codes seen, and `security` where requests carried credentials. `x-pattern-guard` on each
operation gives the request count, first and last seen, and with a spec whether it is
documented. Review it before you use it as your API description; the gateway loads it as
`[api] spec`. In the simulator (`cargo run --release -p pattern-guard-redteam --bin
discovery`, 1 h) the draft documents 20 of the 24 route templates the application answered
with evidence (19 558 of 19 562 distinct routes, 96.6 % of the requests; a form post that
redirects is no evidence): the four it leaves out are an
ops dashboard and a partner sync, each one client on one day (confirmed on the third day
they are used), and a flood on a fresh endpoint that the behavioural engine flags. A draft
exported halfway through documents 100 % of the routes first seen afterwards.

**Known limits.**

- Evidence from `confirm_clients` distinct clients, or on as many days, is what makes a
  route real. Scanners on that many addresses, or one scanner coming back on that many
  days, that send clean-looking requests to the same unlisted path of an application that
  answers 200 to every path still confirm it; raise `confirm_clients`, and read shadow
  alerts of such an application with that in mind. With `confirm_clients = 1`, one clean
  request is enough again.
- An undocumented route one client uses is confirmed on the `confirm_clients`-th day it is
  used, not before; an undocumented route that only ever redirects (a form that posts and
  redirects, a `GET` behind a login) is never confirmed and isn't in the draft: document
  it, with its 3xx response.
- Clients that share a /48 count once, so an undocumented route used only from one mobile
  carrier's pool may wait for its days.
- Until a parent has 64 confirmed literal children, the routes of rarely visited
  usernames or slugs are on probation with their names, listed in `/inventory` (never
  persisted, exported or alerted on). Letters-only tokens (`/s/kHgTqWxZ`) and about a
  quarter of 8-character mixed ones look like names until their parent collapses. A JSON
  object keyed by usernames keeps those keys as parameter names (up to 32 per route).
- Undocumented RPC-style names that look generated (`/api/getS3PresignedURL` without a
  spec) share one `{token}` route.
- An application that answers 200 to every path, probed with deep junk paths from
  `confirm_clients` addresses, can still confirm junk and push rarely used confirmed routes
  out of the 10 000.
- Probation starts empty after a restart; the persisted confirmed routes teach the
  collapser their shape again (in the order they were first seen, so the names it kept
  stay kept) and keep their order of recent use.


### Enforcing the spec

With `enforce` (off by default) the spec also decides which requests get through under
`enforce_paths` (the prefixes the spec covers; required, so pages outside the API aren't
judged by it). A request is a violation when no operation documents its method and path
(typed path parameters count: `/items/abc` doesn't match `/items/{id}` with an integer
`id`), or, with `enforce_params` (on by default), when it carries a query parameter or
body field (JSON or form) that its operation doesn't declare. A free-form object or an
undocumented body declares nothing, so nothing in it is a violation. An undeclared body
field is how mass assignment gets in (`"isAdmin": true` on a sign-up).

```toml
[api]
spec = "openapi.yaml"
enforce = "log"                 # off | log | block: start with log, read the reasons
enforce_paths = ["/api/"]
enforce_params = true
```

`log` notes `api:undocumented GET /api/admin/users (not in the OpenAPI spec)` or
`api:undeclared json:isAdmin on POST /api/users (...)` in the decision log; `block` answers
400 with that reason (layer `api`; it doesn't count towards bans: a client built against
an older spec isn't banned). Metric: `pattern_guard_api_violations_total{kind}`
(`undocumented`, `undeclared`). The spec is read again on reload, so a deploy that adds
an endpoint ships its spec with it.

## Sensitive data: endpoint labels and log masking

**Labels.** The JSON of 1 in `[api] classify_one_in` responses (default 10; 0 = off) is
classified: its first `response_inspection.max_bytes` (256 KiB) are copied as they pass,
and walked on a background thread once they are in, so forwarding waits for nothing
(with `[response_inspection]` on, the prefix it already buffers is used). An unsampled
response costs one atomic increment. At most 64 responses are buffered or being
classified at a time; beyond that, responses aren't sampled. Compressed responses are
skipped. Classifying costs about 4 µs per KiB of JSON (~1 ms for a full 256 KiB of user
records), on a blocking thread: for a high-volume API with large responses, raise
`classify_one_in`. The route gets every class found, and keeps it:

| Class | Recognised by its look | Field name needed |
|---|---|---|
| `card` | 13–19 digits passing Luhn with the prefix and length of a real scheme (Visa, Mastercard, Amex, Discover, JCB, Diners, UnionPay, Mir) | a card-like name (`card_number`, `pan`, `cc`, `card.number`, `primaryAccountNumber`), or written in groups (`4111 1111 1111 1111`). Never under an id-like name (`id`, `order_number`, `reference`, `sku`, `tracking`, …); an account is not one (`account.card_number` is a card) |
| `national_id` | 5–24 characters with at least 5 digits | `ssn`, `national_id`, `tax_id`, `passport`, `nin`, `bsn`, `cpf`, … |
| `secret` | a JWT, an AWS access key, a private key, GitHub / GitLab / Slack / Stripe / Google keys, a Telegram bot token | or under a credential name: any real password (not `********` or `[REDACTED]`; `password`, `pwd`, `pass`, `user_pass`, not `boarding_pass`), a card code or PIN (3–4 digits), a token, API key or session value of a token alphabet with two character kinds and ≥ 3 bits of entropy per character. Names that describe a credential (`password_policy`, `token_type`, `expires_at`), cursors and CSRF tokens don't count |
| `iban` | the country's IBAN length and mod 97 | no (`bank_account`, `account_iban`, a `reference`: the check digits are enough) |
| `phone` | 7–15 digits with `+ ( ) - .` and spaces | `phone`, `mobile`, `tel`, `msisdn`, `fax` |
| `email` | `local@domain.tld`, not a file name (`logo@2x.png`) | no |

Sensitivity runs from `card` (most) down to `email`. `/inventory` shows per route
`data: {"classified": n, "classes": [...], "sensitivity": "card" | null}`, the draft OpenAPI
the same under `x-pattern-guard.data`, and the labels are persisted with the inventory.
Metrics: `pattern_guard_responses_classified_total` and
`pattern_guard_sensitive_responses_total{class}`. In Rust,
`state.learned.inventory.sensitivity("GET /api/cards/{n}")` or
`.sensitivity_of("GET", "/api/cards/7")` returns the most sensitive class
(`hardening::classify::Class`).

Order numbers pass Luhn one time in ten, UUIDs and base64 ids have a token's entropy, and a
page cursor is base64 JSON: so a bare number is a card only under a card-like name, an id
name rules a card out, and entropy counts only under a credential name. A response that
returns an order number `4000000000000002` and a request id UUID isn't labelled. A bare
card number under `account_number` isn't labelled either (it may be a bank account
number); grouped, or under a card-like name, it is.

**Masking** (`[log] mask`, default on). Before values are cut to their log lengths, the
decision log and the console line mask:

- `http.url`: query values by their name and look (`card=4111********1111`,
  `email=j***@example.com`, `password=********`, `pass=********`, `db_root_pass=********`,
  `otp=******`, `ssn=***-**-**89`, `api_key=f3Kq********`, `key=f3Kq********` for a random
  key, `iban=DE89**************3000`), and path segments by their look
  (`/cards/4111********1111`, `/users/j***@example.com`, `/bot1102********/sendMessage`,
  `;jsessionid=A1B2********`), a token after a credential segment (`/reset/********`,
  `/invite/V1St********`, `/share/…`, `/hooks/…`, `/download/…`) and a one-time code after
  `/verify/` or `/otp/` (`/verify/******`). An e-mail address is taken to be letters,
  digits and `. _ + -` before the `@`, so appending `@x.io` to a URL masks only that
  address: `?url=http://169.254.169.254/latest/?a@b.co` keeps its target in the log. A card number
  (Luhn and a scheme) or an IBAN is masked whatever its name or the segment before it
  says (`order_id=4111********1111`, `/accounts/DE89**************3000`). A masked value is
  percent-encoded again (`&`, `=`, `#`, `/`, `+`, `%` and non-ASCII as `%XX`, a space as `+`
  in the query), so the logged URL has exactly the parameters and segments the client
  sent; everything else is logged as received;
- WAF `sample`: card numbers, IBANs, e-mail addresses and known secret formats in it, and
  values a credential name marks (`cvv`, `api_key`, `sid`). An attack in a password
  field stays readable: it is the evidence. A serialised object under a credential name
  keeps its stream header and first class name, the evidence of a deserialisation attack,
  when its head decodes to a class descriptor: Java (`rO0ABXNy…`, `aced00057372…`) up to
  the class name (`java.util.PriorityQueue`), Ruby Marshal up to the object's class, a PHP
  object its class name (`O:8:"stdClass"********`), .NET only its 12-character header. A
  class name of at most 64 characters that doesn't look generated, and the kept head is
  masked like free text. A serialised string (`rO0ABXQ…`), a token in the class-name slot,
  Python pickles and other formats whose first bytes can be data are masked like any token. The WAF cuts a sample at 160 bytes
  without a mark, so in a sample that long a run of 7 digits or more at the end is masked
  but for its first 4, whatever it is;
- WAF `location`, `reasons` and `http.http_user_agent`: card numbers, IBANs, e-mail
  addresses and known secret formats.

Without a field name, a card-like number is masked whatever it is: a masked order number
costs a little debugging, an unmasked card number a PCI finding. Field names, types and
the rest of each line are unchanged. `mask = false` logs values as received.

## Country access control

`[geo]` loads an IP-to-country CSV in the format `start_ip,end_ip,country_code`, IPv4
and IPv6. The free DB-IP "IP to Country Lite" database uses this format (CC BY 4.0,
attribution required).

- `deny_countries`: blocked.
- `challenge_countries`: challenged.
- `allow_countries`: if set, every other known country is blocked. Private and unknown
  addresses are never blocked.
- Custom rules accept `countries = [...]`.
- The decision log records each request's `country`.

## Threat intelligence

**CrowdSec (shared IP reputation).** The gateway is a CrowdSec *bouncer*: it pulls the
decision stream (community blocklist + detections from your own CrowdSec agents) from the
local API.

```bash
cscli bouncers add pattern-guard-gateway      # prints an API key
export CROWDSEC_BOUNCER_KEY=...
```
```toml
[crowdsec]
enabled = true
url = "http://127.0.0.1:8080"
api_key_env = "CROWDSEC_BOUNCER_KEY"
```

`ban` decisions block, `captcha` decisions challenge; IPs and ranges are supported.

**Pushing the gateway's bans to CrowdSec.** With `push = true` the gateway is also a
CrowdSec *machine*: every ban of its own (trap hits, repeat offenders, near-duplicate
floods, decoy touches) goes to the local API as an alert with a ban decision (scenario
`pattern-guard/ban`, origin `pattern-guard`, the ban's remaining time). CrowdSec's other
bouncers (the host firewall, other proxies) then enforce it too, and the ban comes back
through the decision stream to every gateway that pulls from the same local API: that is
how several gateways share their bans.

```bash
cscli machines add pattern-guard --password "$(openssl rand -hex 24)" -f /dev/null
export CROWDSEC_MACHINE_PASSWORD=...      # the password just set
```
```toml
[crowdsec]
enabled = true                      # push needs the bouncer too
push = true
machine_id = "pattern-guard"
password_env = "CROWDSEC_MACHINE_PASSWORD"
```

Bans are pushed every `poll_secs`, at most 500 at a time; a failed push is retried (the
queue holds 10 000, then the oldest go), a refused token makes the gateway log in again.
Detect mode never pushes: its bans are recorded but not enforced, and CrowdSec's bouncers
would enforce them. `POST /bans/unban` lifts the gateway's ban only; lift CrowdSec's with
`cscli decisions delete --ip …`, which the stream then removes here too. Metrics:
`pattern_guard_crowdsec_bans_pushed_total`, `pattern_guard_crowdsec_push_failures_total`.
Tested against CrowdSec v1.6.4.

**Suricata (network layer).** Point a feed at `eve.json`. Alerts with severity ≤
`min_severity` block the attacking IP for `block_secs` (direction-aware: for `to_client`
alerts the attacker is `dest_ip`).

**Wazuh (host layer).** Point a feed at `alerts.json`. Alerts with `rule.level` ≥
`min_severity` and a `data.srcip` block that IP. An SSH brute-forcer flagged by Wazuh is
then also blocked from the web app.

**Sending gateway events to Wazuh / Elastic / Splunk.** `log.decisions` writes one JSON
object per mitigated (or WAF-flagged) request using EVE/ECS-style fields (`timestamp`,
`event_type`, `src_ip`, `srcip`, `http.url`, `http.http_user_agent`, `http.status`) plus a
`pattern_guard` object (`action`, `layer`, `enforced`, `risk`, `bot_score`, `reasons`, `waf`,
`reputation`, and `response_mode` for an enforced block), with sensitive values masked
(`log.mask`). API discovery alerts are lines of their own, `event_type: "api"` (see
[API discovery](#api-discovery)). Wazuh can read it with
`<localfile><log_format>json</log_format><location>/path/decisions.jsonl</location></localfile>`
and a rule on `pattern_guard.action`. An example rule follows; it has not been tested
against a live Wazuh manager:

```xml
<group name="pattern-guard,web,">
  <rule id="100500" level="3">
    <decoded_as>json</decoded_as>
    <field name="pattern_guard.request_id">\.+</field>
    <description>Pattern-Guard: $(pattern_guard.action) $(srcip)</description>
  </rule>
  <rule id="100501" level="10">
    <if_sid>100500</if_sid>
    <field name="pattern_guard.action">^block$</field>
    <description>Pattern-Guard blocked $(srcip) ($(pattern_guard.layer))</description>
  </rule>
</group>
```

## WAF tuning

* `block_score` (default 7) / `log_score` (4): each attack class is scored 0–10.
* `paranoia` (default 1, up to 4): the strictness. At 2 the WAF's strict indicators count
  too: what OWASP CRS flags at its default level but real users also send. A PHP
  variable call (`$a(1)`), `[php]` tags, PHP ini directives, a shell parameter, brace or
  tilde expansion (`${cmd}`, `{l,-lh}s`, `~-1`), process substitution and here-strings,
  a command line as a whole value (`gunzip -c /var/log/x.gz`), any SQL function call
  (`coalesce(`), any call of a CRS high-risk PHP function, an `onxyz=` handler outside a
  tag, a DOM property on its own (`window.location`), `<style>@import`, Node.js code
  (`function() {`, `module.exports=`) and endless loops (`while(true);`). On the CRS
  regression tests (rules at paranoia level 1) 80.2 % of attacks are blocked at 2, 72.8 %
  at 1; the cost is code pasted into text fields: 11 of 1 730 code lines from
  documentation are blocked (shell prompts like `> mkdir hello`, inline code in prose),
  1 at level 1, and no name, English word or user agent at either. **On recorded traffic
  of 185 real sites, level 2 blocks 41 % of legitimate requests** (level 1: 3.2 %;
  [BENCHMARKS.md](BENCHMARKS.md)): JSON-like values in cookies set by analytics, consent
  and bot-management scripts read as shell brace expansion. Don't enforce level 2 on a
  site with third-party scripts; try it with `detection_paranoia` first, and expect many
  notes. Levels 3 and 4 are reserved and act as 2 for now.
* `detection_paranoia` (unset by default): a higher level to try on real traffic before
  enforcing it. The WAF inspects again at that level when `paranoia` found nothing to
  block, and notes what the higher level alone would block in the decision log
  (`waf at paranoia 2 would block: php_injection at query:x (score 8.0; php_variable_call)`)
  and in `pattern_guard_waf_detection_only_total`; the decision doesn't change. Raise
  `paranoia` once those notes are attacks and not your users. It costs a second
  inspection of clean requests while set.
* `inspect_body_bytes` (default 131 072, ModSecurity's `SecRequestBodyNoFilesLimit`; Azure's
  and Cloudflare Enterprise's WAFs inspect 128 KB): parameter bytes inspected, counted as
  received (text that decodes longer doesn't count twice). File content has its own budget,
  `inspect_file_bytes` (default 65 536): a file body, or a multipart body's text files
  together, is inspected that far, never flagged (at 128 KiB, binary read as text blocked
  uploads); binary files are searched whole for server code. Part headers: 8 KiB; 256
  fields, 1 024 parts.
* `flag_oversize` (default `true`): input the WAF could not inspect whole gets an
  `inspection_limit` finding (7, so blocked in prevent mode): a body of parameters longer
  than `inspect_body_bytes`, a value longer than 64 KiB (or `inspect_body_bytes`, if
  larger; the finding is at the value's location), multipart fields and names past
  `inspect_body_bytes`, more than 256 fields or 1 024 parts, or a part header block over
  8 KiB. Without it, padding a request past the limit hides a payload behind it.
  * **Parameters or a file?** The content decides, not only the header the client chose.
    A form, JSON, XML or multipart body is parameters by its type, and so is any body
    whose content reads as JSON or a form (`{`, `[`, `name=`), whatever its type: Go's
    `json.NewDecoder(r.Body)`, PHP's `json_decode(file_get_contents('php://input'))` and
    Flask's `get_json(force=True)` don't look at the type. Anything else (binary content,
    plain text, CSV, with any other type or none, as `curl -T` sends) is a file: not
    flagged, its first `inspect_file_bytes` inspected, binary content searched whole for
    server code. A form body stays a form whatever it holds, because every framework
    reads `&q=` out of binary or CSV-looking padding too: `curl --data-binary @file`
    without `-H 'Content-Type: …'` sends `application/x-www-form-urlencoded`, so declare
    the file's type or use `-T`.
  * **Why the flag blocks rather than logs.** Logged only, the bypass stays open in the
    default configuration, and inspecting the tail of the body as well as its head
    doesn't close it: the attacker moves the payload to the middle, padded on both sides,
    at no cost. In a probe of 38 padded attacks (JSON, form and multipart bodies of 70 KB
    and 1 MB, payload at the end or in the middle, seven content types), blocking stops 38;
    head + tail inspection with a log-only flag would stop 26 (none of the 12 with the
    payload in the middle). The false positives the flag used to cause came from
    misreading what a body is, and are fixed: of 19 large legitimate requests in the same
    probe (Latin-1 and UTF-16 text, raw images and text with no type, CSV, 300 and 1 000
    photos in one upload, 20 text files of 100 KB), 11 were blocked before and 4 are now:
    two JSON bodies over 64 KiB, the limit then (by design: see below), and two raw uploads
    with curl's default form type (one, binary, also scores 8 on its content, as always).
  * Such a block **doesn't count towards a ban**: a client whose bodies are too large to
    inspect is refused each time, not banned.
  * If an API takes larger JSON or form bodies, raise `inspect_body_bytes` (CPU grows with
    it, linearly: about 31 ms per 64 KiB of random text in one JSON string, so 62 ms at the
    default, and 4.5 ms per 64 KiB of prose; `body_size_bench`) or exempt the route with a
    `skip_waf` rule. `exclude_params` can scope a long value (the finding is at its
    location) but not a long body: the uninspected rest may hold any parameter.
  * `false` restores the old behaviour. Both keys apply on reload.
* `exclude_paths`: path prefixes skipped entirely (health checks, webhooks you verify by signature).
* `exclude_params`: field names whose values are not inspected (rich-text editors, code snippets).
  Applies to query, form, JSON and multipart fields, and to upload file names (`filename:<field>`).
  A name is excluded **wherever it appears and on every path**: in the query or body of
  any route, as a JSON key at any depth (`json.post.body` and `json.body[3]` count as
  `body`), and as a cookie or header of that name. An attacker can put a payload in a
  parameter with an excluded name on any route and the WAF won't look at it. Keep the
  list short and the names specific (`article_html`, not `text`). When only one route
  needs it, a `skip_waf` rule for that route's path confines the gap to that route,
  at the price of not inspecting its other parameters. **Prefer an exclusion** (below).
* `[[waf.exclusions]]`: what the WAF leaves out, where: indicators (by name, as logged) or
  attack classes, at some locations of some paths (and methods). Each value is scored
  without the excluded indicators and keeps everything else it matches, so excluding
  `xss` from an editor's `content` field still blocks SQL injection in it, and every
  other field and path is inspected as before.

  ```toml
  [[waf.exclusions]]
  name = "notes accept shell snippets"     # in the decision log when it leaves something out
  paths = ["/api/*/notes"]                 # `*`: the whole path matches; no `*`: a prefix
  methods = ["POST", "PUT"]                # empty: every method
  locations = ["json.text", "args:snippet"] # as logged; `args:` = query or body; `*` wildcards
  classes = ["command_injection"]          # and / or indicators = ["unix_command_path"]
  ```

  A path matches only if the path as sent and its canonical form both match, so
  `/api/v1/notes/../../admin` doesn't borrow `/api/v1/notes`'s exclusion. An exclusion
  must name paths or locations (one of everything everywhere is `waf.enabled = false`);
  listing neither indicators nor classes excludes every indicator at those locations.
  Decision-log lines note each exclusion that left something out (`waf exclusion: <name>`),
  and the console's event drawer offers the exclusion for a finding, ready to paste.
* `exclusion_packages`: built-in exclusions for an application, applied before your own:
  `wordpress` (after the OWASP CRS WordPress plugin: passwords, the post and comment
  editors, the block editor's REST API, autosave, widgets, the customizer, global styles,
  profile fields; paths also match WordPress in a subdirectory; unlike the plugin they
  don't look at the request's `action` parameter, so they cover every action of a path).
* Measured accuracy, including hold-out results and their limits: [FEATURES.md](FEATURES.md) §3.

### Near-duplicates of a blocked payload (`[waf.near_duplicate]`)

An attacker, or an automated agent, whose payload was blocked edits it and tries again:
another case, quotes inside a command (`i\d`, `i""d`), a comment, one character at a
time, another location or body type, until a variant gets through. On by default,
because it only acts on clients that had a WAF block in the last `window_secs`:

* For every value the WAF blocks, the gateway remembers a fingerprint of the WAF's
  normalised value (decoded, lower-cased) per client (the resolved client IP, as for the
  behavioural engine). A later value from that client whose character 3-grams overlap a
  remembered one by at least `similarity` (Jaccard, default 0.5) is a near-duplicate.
* A near-duplicate the WAF still scores at least `min_score` (default 4, the WAF's log
  level) in the **same attack class**, below `block_score`, is **blocked**: layer `waf`,
  reason `waf:near_duplicate at <location> (<class> score N, similarity S to a blocked payload)`.
  The blocked variant is remembered in turn, so the chain follows the edits.
* Any other near-duplicate (no indicator left, or a weak one) is only **counted**.
  `ban_after` *distinct* ones (default 5) within `window_secs` block that request and ban
  the client through `[bans]` (`ban_secs`, escalation; not when `[bans]` is disabled).
  Values in the path and in headers never count: they repeat from request to request
  (the User-Agent, a Referer on the same site).
* **A person whose input was blocked by mistake** and who edits the trigger out sends a
  value the WAF doesn't find suspicious: it is never blocked, and sending it again is the
  same value, which counts once. Only `ban_after` different edits within the window ban.
* **Typing is not counted.** A search box that sends every keystroke, or an autosave,
  re-sends a field with small changes many times. A value that is a typing edit of the
  client's previous value in the same parameter (ignoring whitespace: text added or
  removed at the end, or one character inserted or deleted anywhere) never counts; for
  that, the gateway keeps the last value (first 256 bytes) of four parameters per client (cookies aside)
  that had a block, in memory only. An attacker's variants replace or rewrite characters
  (`i$9d`, then `i$8d`), so they still count. The risk left: a person who, after a false
  positive, pastes or rewrites several characters at once, in the middle of the text, five
  times within the window. Raise `ban_after`, or set it to 0 (block suspicious
  near-duplicates, never ban), if your app has fields like that.
* Detect mode logs the blocks and the bans it would make (`near-duplicates: would ban`),
  enforces neither. Excluded parameters (`exclude_params`) are ignored here too.
* Metric `pattern_guard_near_duplicates_total{result="block|count|ban"}`.

```toml
[waf.near_duplicate]
enabled = true
similarity = 0.5     # Jaccard similarity (0–1] of character 3-grams (first 256 bytes)
min_score = 4.0      # a near-duplicate scoring this (same class, below block_score): blocked
ban_after = 5        # distinct other near-duplicates within window_secs: ban (0 = never)
window_secs = 600    # how long blocked payloads are remembered
remember = 8         # blocked payloads per client (1–64)
max_clients = 10000  # clients remembered (LRU)
```

Per-client and not per payload: a client that rotates its address with every request
(residential proxies) is not caught by this; the rate of WAF blocks across clients is
what shows that.

## Decision endpoint: nginx `auth_request`, Envoy `ext_authz`

For a site that keeps its proxy, `[authz]` (off by default) answers "should this
request pass?" on a listener of its own, without forwarding anything. The proxy asks
before it proxies; the gateway judges the request like any other (bans, rate limits,
custom rules, business operations, the WAF on its URL and headers, the behavioural engine,
sessions) and answers:

| Decision | Answer |
|---|---|
| allow (a delay: after it) | 200, with `X-Pattern-Guard-Request-Id`, `-Action`, `-Bot-Score`, `-Risk` |
| challenge | `challenge_status` (401) |
| block | `block_status` (403) |

Detect mode always answers 200 and logs what it would have done. The original request
comes from `X-Original-URI` and `X-Original-Method` (nginx is told to send them); without
them it is the check's own method and path minus `path_prefix` (Envoy sends it so). The
client address follows `client_ip` as usual: list the asking proxy in `trusted_proxies`
and pass `X-Forwarded-For`.

What it doesn't see: the body (an `auth_request` subrequest has none) and the application's
answer, so the response-side checks (data leaks, exploit success, BOLA ownership, decoys)
don't run and the behavioural engine learns no outcomes (a client's failures). For all of
that, put the gateway in the request path instead.

```toml
[authz]
enabled = true
listen = "127.0.0.1:9100"   # private: the asking proxy is its only client
path_prefix = ""            # Envoy: the ext_authz path_prefix
challenge_status = 401
block_status = 403
```

nginx:

```nginx
location / {
    auth_request /pattern-guard;
    auth_request_set $pg_request_id $upstream_http_x_pattern_guard_request_id;
    error_page 401 = @challenged;     # a challenge: answer it your way (or proxy it to the gateway)
    proxy_pass http://app;
}
location = /pattern-guard {
    internal;
    proxy_pass http://127.0.0.1:9100/authz;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

Envoy (`envoy.filters.http.ext_authz`, HTTP service):

```yaml
http_service:
  server_uri: { uri: 127.0.0.1:9100, cluster: pattern_guard, timeout: 0.25s }
  path_prefix: /ext_authz          # and path_prefix = "/ext_authz" in [authz]
  authorization_request:
    allowed_headers: { patterns: [{ safe_regex: { regex: ".*" } }] }
```

## TLS, HTTP/2 and JA4

`[tls]` (off by default) makes `listen` an HTTPS listener: the gateway terminates TLS
itself (rustls with the ring provider; TLS 1.2 and 1.3, or 1.3 only with `min_version =
"1.3"`) and speaks HTTP/2 to clients that offer it (ALPN `h2`; `http2 = false` keeps
HTTP/1.1). `[tls]` doesn't change how the upstream is spoken to: HTTP/1.1, or HTTP/2 with
`upstream_http2` for an `https://` upstream that accepts it (see [Quick start](#quick-start)).
An HTTP/2 request's `:authority` becomes its `Host` header.

On every connection the gateway reads the client's ClientHello before the handshake and
computes its **JA4** fingerprint (FoxIO's JA4, BSD 3-Clause; not the JA4+ family):
`t13d1516h2_8daaf6152771_e5627efa2ab1` (TLS version, SNI or not, numbers of cipher
suites and extensions, ALPN; then hashes of the sorted cipher suites and of the
extensions with the signature algorithms). Browsers of one family and version share a
fingerprint; a script or a headless tool with another TLS stack has its own, whatever
User-Agent it sends. With `ja4 = true` (default) it is the client fingerprint the
behavioural engine groups clients by, unless `client_ip.fingerprint_header` names one a
trusted proxy sets, and every decision-log line of the connection carries it
(`tls.ja4`).

The certificate chain and key are read when the config is compiled, so `SIGHUP` (or
`systemctl reload`) picks up renewed files; a file that doesn't load refuses the reload
and keeps the running certificate. A handshake that fails or doesn't finish within
`limits.header_read_timeout_secs` drops the connection
(`pattern_guard_tls_handshake_failures_total`).

After the handshake the client has `header_read_timeout_secs` again to start its first
request: the HTTP/2 preface, or the first bytes of an HTTP/1.1 request line, whose head
then has the usual header timeout. A connection that sends nothing is closed (not
counted), one that sends half a preface is closed and counted
(`pattern_guard_requests_rejected_total{reason="header_timeout"}`). Before this, hyper's
protocol detection waited for ever, and so did HTTP/2, which has no header timeout.

An HTTP/2 connection that has sent no new request (or request-body bytes) for
`header_read_timeout_secs` is sent a PING, and closed if the answer doesn't come within
`limits.write_timeout_secs` (default 60 s; the answer can only come once the client has
taken every byte sent before the PING, so this is the slow-read rule). A live client
answers at once, so a browser keeps its idle HTTP/2 connection for as long as it likes
(bounded per address by `limits.max_connections_per_ip`); a client that is gone, or
stuck in a header block it never finishes (HEADERS without END_HEADERS), can't answer
and is closed within `header_read_timeout_secs` + `write_timeout_secs` (70 s by default)
of the last request or answer it sent. One closed this way before its first request
is counted as `reason="header_timeout"`. With `write_timeout_secs = 0` there are no
pings, and an HTTP/2 connection stays open until the client closes it.

```toml
[tls]
enabled = true
cert = "/etc/letsencrypt/live/shop.example/fullchain.pem"   # leaf first
key = "/etc/letsencrypt/live/shop.example/privkey.pem"      # PKCS#8, PKCS#1 or SEC1
http2 = true
min_version = "1.2"
ja4 = true
```

Clients then talk to the gateway directly: leave `client_ip.trusted_proxies` empty (or
list only a load balancer that passes TCP through), and the client address is the
connection's.

## WebSockets

`[websocket]` (off by default) passes WebSocket upgrades through. The handshake (`GET`
with `Upgrade: websocket`) goes through the whole decision like any request: its URL,
headers and cookies are inspected, the behavioural engine, bans and `[sessions]` see it,
and a blocked one never reaches the app. When it is allowed and the app answers 101, the
gateway joins the client's connection and its own to the app and copies the bytes both
ways until either side closes. Frames are not inspected; a browser's handshake carries
its cookies, so a clearance cookie lifts a challenge as for any page.

* `paths`: prefixes that may upgrade (empty: any path). A handshake elsewhere reaches the
  app as a plain request, without the upgrade headers.
* `max_tunnels` (10 000): tunnels open at once; a further upgrade gets 503. Each holds
  the client's connection and one connection to the app, and counts towards
  `limits.max_connections_per_ip` (256 by default, trusted proxies exempt) until it
  closes, like the connection it was: one address can't take all of `max_tunnels`, and a
  page's few tunnels and its own connections fit far below the cap. Tunnels are cut when
  the gateway stops.
* Metrics: `pattern_guard_websocket_tunnels` (open), and
  `pattern_guard_websocket_upgrades_total{result="tunnelled|refused"}`.

Off, a handshake reaches the app as a plain `GET` without the upgrade headers (most
servers answer 400 or 426), as before.

```toml
[websocket]
enabled = true
paths = ["/ws", "/socket.io/"]   # empty: any path
max_tunnels = 10000
```

## Connection-level protection

* `limits.max_connections_per_ip` (default 256): concurrent connections per peer address
  (trusted proxies exempt), a WebSocket tunnel included for as long as it is open; a
  connection over it is closed without an answer
  (`pattern_guard_connections_rejected_total`).
* `limits.max_requests_in_flight_per_ip` (default 256, 0 = unlimited): requests in
  progress (body upload, inspection, waiting for the upstream) per client IP *after*
  `client_ip.trusted_proxies` is applied; more get **429** with `Retry-After: 1`. Behind a
  CDN or load balancer every client arrives from a trusted peer, which the connection cap
  exempts, so this is the per-client bound there. Without a proxy it changes nothing: one
  HTTP/1.1 connection carries one request at a time, so 256 matches the connection cap.
  Raise it if many users share one address (an office NAT) *and* your app holds requests
  open for long (long polling). The allow list is exempt.
* `limits.header_read_timeout_secs` (default 10): clients that trickle headers
  (slowloris) are dropped. The same timeout closes a keep-alive connection that waits
  that long for its next request, and one that never sends a byte; only a connection
  that sent part of a head and never a whole one is counted (`reason="header_timeout"`).
  With `[tls]` it also bounds the handshake and the start of the first request, and an
  HTTP/2 connection (which has no header timeout) is pinged after this long without a
  new request instead of closed (see [TLS, HTTP/2 and JA4](#tls-http2-and-ja4)).
* `limits.write_timeout_secs` (default 60, 0 = never): a client that takes none of the
  bytes waiting for it (an answer, a WebSocket frame) for this long is disconnected. This
  stops slow reads: a client that requests a large answer and then keeps its receive
  window shut holds its connection, an upstream connection and the answer's buffers
  (0.8–1.2 MiB per connection, measured with slowhttptest) for as long as it likes
  otherwise. It is about progress, not a deadline, like nginx's `send_timeout` (also 60 s):
  the clock runs only while a write is waiting and starts again whenever the client takes
  bytes, so a large download over a slow mobile link is never cut as long as it moves,
  and an idle keep-alive connection or a quiet WebSocket tunnel has nothing waiting. Only
  a connection that takes nothing for a whole minute while bytes wait for it (a client
  gone, or attacking) is closed. With `[tls]` the limit is on the encrypted bytes, so it
  covers HTTPS and HTTP/2 alike, and an HTTP/2 ping not answered within it closes the
  connection too.
* `max_body_bytes`: larger bodies get 413 before any work is done (a `Content-Length`
  over the limit is refused before the body is read).
* `limits.body_read_timeout_secs` (default 30) and `limits.body_min_bytes_per_sec`
  (default 1024): request bodies are buffered for inspection, so they must keep arriving.
  Within every 30-second period at least 30 KiB (or the rest of the body) must come in,
  otherwise the client gets **408** and the connection is closed. This stops bodies
  trickled a few bytes at a time and uploads that stop just before the last byte, each of
  which used to hold a buffer and a connection forever. The defaults never touch real
  clients: 1 KiB/s is well below a GPRS uplink, a 30-second gap is far longer than any
  live connection pauses, and a large upload over a slow link is fine as long as it keeps
  moving (the rule is per period, not a deadline for the whole body). Set
  `body_min_bytes_per_sec = 0` to cut off only stalls.
* `limits.max_buffered_body_bytes` (default 256 MiB, 0 = unlimited, never less than
  `max_body_bytes`): request-body bytes buffered at once by all requests together. Bytes
  are reserved as they arrive and released when the request ends, so a stalled upload
  holds only what it has sent. A request whose body would go over the budget gets **503**
  with `Retry-After: 1`. 256 MiB is 25 maximum-size (10 MiB) bodies arriving at the same
  moment, or tens of thousands of typical API bodies; raise it with `max_body_bytes` if
  your site takes many large uploads at once. `pattern_guard_buffered_body_bytes` shows the
  current use. Without it, 40 connections each withholding the last byte of a 10 MiB body
  held 405 MiB.
* The process's open-file limit is the ceiling above all of these: a proxied request takes
  two descriptors. A container started without `ulimits: nofile` has 1 024, which a
  slow-read attack fills in seconds; the gateway warns at start below 4 096. Set 65 536
  (the systemd unit and `deploy/docker/compose.yml` do).
* `limits.max_buffered_response_bytes` (default 256 MiB, 0 = unlimited, never less than
  `response_inspection.max_bytes` or `deception.max_body_bytes` of a section that is on):
  answer bytes read before they are passed on, by all answers together
  (`[response_inspection]`, `[exploit_detection]`, `[deception]`). Bytes are reserved as
  they are read and released once handed to the connection. An answer that would go over
  it is passed on unread, the part already read first: no leak check or redaction, no
  decoys; its status, latency and `Content-Length` are still judged. It is counted in
  `pattern_guard_unread_responses_total{reader="inspection"|"deception"}`: a value that
  grows means inspection is being skipped. At the default
  `max_requests_in_flight_per_ip` one client can hold at most a quarter of the budget with
  256 KiB answers.

Refusals are counted in `pattern_guard_requests_rejected_total{reason="body_timeout" |
"body_budget" | "in_flight_per_ip" | "bad_request" | "bad_body"}` (and 413s in
`pattern_guard_body_too_large_total`). They happen before inspection, so they are not in
the decision log, only in this metric, and they apply in detect mode too (see
[What detect mode still does](#what-detect-mode-still-does)). `bad_request` is a request
the HTTP/1.1 parser refused (400, 414 or 431, answered before the gateway has a request
to inspect or log: a raw `<` in the target, a broken header line); `bad_body` a 400 for a
body whose HTTP/1.1 framing broke (a chunk size that isn't hex). A client gone mid-body
also gets that 400, unseen, and is not counted, nor is a clean close. Connections closed
by the write timeout are counted in the same metric, `reason="write_timeout"` (the
request was logged when its answer started), and so are those closed by the header
timeout with part of a head, `reason="header_timeout"`.

Volumetric L3/L4 floods must be absorbed upstream (ISP / CDN / cloud scrubbing). No
software on your server can absorb more traffic than its uplink carries.

## Reloading the config

Send `SIGHUP` to reload the config file without a restart: `systemctl reload
pattern-guard-gateway` (the unit in `deploy/systemd/` sets `ExecReload`) or
`kill -HUP <pid>` (in Docker: `docker kill --signal HUP <container>`). The gateway reads
the same `--config` file again, and the `guard_config` file and model it points to.
Validate a file first with `--check`.

A reload validates and compiles **everything** before it changes anything: every section,
every regex and CIDR, the geo database, the CrowdSec key, the engine config and its
model. If any of it fails, the running config stays as it was, and one line names the
problem:

```
pattern-guard-gateway: reload refused, the running config is kept: rate limit "api": key must be ip, ip_route or header:<name>
```

`pattern_guard_config_reloads_total{result="ok|error"}` counts reloads. Library users call
`pattern_guard_gateway::reload(&state, cfg)` or `reload_from_path(&state, path)` directly.

Nothing is interrupted. Connections stay open, and the listener keeps accepting. A
request is judged on the config current when its body has finished arriving, and keeps
that config until its response is sent. A request already waiting on your app during a
reload finishes with the config it was judged on. An upload still arriving is judged on the
new config, however long it has been sending (its body-read limits, `max_body_bytes` and the
`limits.body_*` keys, come from the config current when its head arrived). The next request,
also on the same keep-alive connection, uses the new config. Connection settings
(`max_connections_per_ip`, `header_read_timeout_secs`) apply to connections accepted after
the reload.

**What is kept.** Everything the gateway learned: behavioural baselines and actor history,
reputation (bans, CrowdSec and feed entries), ban escalation counts, the API inventory, and
clearance cookies. The challenge key is kept as long as `challenge.secret` is unchanged
(including an empty secret, whose random key lives as long as the process). A new secret
is a new key, so clearances issued before it end.

**Rate limits, operations and logins** keep their learned state by `name`. A limit,
operation or login that is still configured keeps its buckets, budgets, unique values and
failure counts, even if its other settings changed (a lower `requests` takes effect on the
next request; tokens above the new capacity are cut). One that is removed or renamed has
its entries dropped at the reload. A request that was judged on the old config and is still
running can write entries for it afterwards. They stay in the capped table until they are
evicted, and if a definition of that name is added back before then, it picks them up
instead of starting fresh. Definitions that share a name are matched by their order among
those of that name, so removing the first of two limits both named `api` hands its state
to the second. Give each definition its own name to avoid that.

**CrowdSec and feeds** are restarted when their config changed and left running when it
didn't. A restarted bouncer fetches the full decision list again, and the old decisions stay
in place until it arrives. Turning CrowdSec off removes its decisions. A new or changed feed
starts at the end of its file, as at startup. A removed feed's entries expire on their own
(`block_secs`).

**The behavioural engine** (`guard_config`) reloads its thresholds, rules, per-actor overrides,
mode and model, and keeps its baselines. A reload doesn't switch to a model trained for
another version's features (one that lacks some of this version's features or names
unknown ones; `pattern-guard train` writes all of them): it is refused, and the running
model stays. At startup such a model is still accepted, so an older model keeps working
after an upgrade, and later reloads keep working with it too. A model with the same
layout as the running one is accepted, with a warning on the first such reload.

**Keys that need a restart.** These own something built once at startup. A reload keeps
their running values and warns, naming each key:

| Key | Why |
|---|---|
| `listen`, `admin_listen` | the sockets are bound once |
| `log.decisions`, `limits.decision_log_queue_bytes` | the decision-log writer owns its file and its queue |
| `limits.max_bans`, `limits.max_intel_entries_per_source` | they size the reputation store |
| `guard.time_source` | the engine's clock |
| `guard.max_actors`, `[guard.adaptive]` | they size and shape the learned baselines |
| `persistence.path` | the state was loaded from it; saving elsewhere would lose it |

```
pattern-guard-gateway: reload: listen, guard.max_actors can only change with a restart; the running values are kept
```

Every other key applies on reload, including `persistence.interval_secs` and
`limits.shutdown_grace_secs`. The WAF signatures are part of the binary; a new version
needs a restart.

## Graceful shutdown

On SIGTERM (`docker stop`, `systemctl stop`, Kubernetes) or SIGINT (Ctrl-C) the gateway:

1. closes its listeners (traffic and admin), so new connections are refused at once and
   your load balancer moves on to another instance;
2. lets the requests in progress finish: each one gets its response, then its connection
   is closed. Idle keep-alive connections are closed straight away;
3. closes the connections still open after `limits.shutdown_grace_secs` (default 7,
   0 = at once, at most 3600; it applies on reload);
4. then, **after** the grace period, writes the decision-log lines still queued (until
   the end of the grace period, at least 1 second), saves the learned state
   (`[persistence]`, about a second at full caps) and exits.

A stop therefore takes as long as the slowest request in progress, at most
`shutdown_grace_secs` plus what comes after it (about a second). The supervisor must wait
longer than that before it kills the process. The default of 7 s leaves 3 s inside
Docker's default stop timeout of 10 s; compose here sets `stop_grace_period: 15s`
([deploy/docker/compose.yml](../deploy/docker/compose.yml), or `docker stop -t 15`), and
the systemd unit `TimeoutStopSec=20` (systemd's default is 90 s,
[deploy/systemd/](../deploy/systemd/pattern-guard-gateway.service)). If your upstream has
slow endpoints (reports, uploads, long polling), raise `shutdown_grace_secs` towards
`upstream_timeout_secs` and the supervisor's timeout with it.

## Persistence

Without it, a restart forgets everything the gateway has learned: route baselines and
client behaviour, bans, and (with a random challenge key) every solved challenge. With a
path set, that state is saved and loaded at the next start:

```toml
[persistence]
path = "/var/lib/pattern-guard/state.json"   # unset (default) = off; relative to this file
interval_secs = 300                          # 0 = only at a graceful shutdown; else ≥ 10
```

| Kept | Not kept (starts empty) |
|---|---|
| Behavioural engine: actor, client, subnet and route tables (baselines), rule windows, cooldowns | Rate-limit buckets |
| Reputation: gateway bans (traps, repeat offenders, decoys), CrowdSec, Suricata and Wazuh entries, with their expiry | The escalation history of `[bans]` (the next ban of a repeat offender is a first one) |
| `[deception]` marks: subnets and fingerprints challenged, accounts banned (hashes only) | Operation and login caches |
| The challenge key, **only** when it was generated (no `challenge.secret`): clearance cookies stay valid, also across later reloads. Also with challenges off when `[deception]` derives its decoys from it (no `deception.secret`), so they stay the same | |
| The API inventory: confirmed routes, parameters with their type counts, credential kinds, status codes, labels, alerts already raised, the use of the spec's operations | Routes on probation |
| `[bola]`: each user's owned objects and the endpoints' baselines (only while `[bola]` has endpoints) | `[bola]` windows and sharers |

- **Three files** (four with `[bola]`). `path` holds the reputation and the challenge key
  (about 80 bytes per entry); `<path>.engine` holds the behavioural engine;
  `<path>.inventory` the API inventory; `<path>.bola` the owned objects (a few hundred bytes
  per user, ~4 KiB for one with both filters full at the defaults). Each is read and
  versioned on its own, so a damaged or incompatible engine, inventory or BOLA file costs
  only that part: bans and clearances still come back. Owned objects saved with another
  `max_ids_per_user`, and baselines of endpoints no longer configured, are dropped. A
  `.bola` file larger than four times what `max_users` users can need is refused without
  being read, and only the last `max_users` users are kept while it is read, so a damaged
  or crafted file can't exhaust memory at startup.
- **When.** Every `interval_secs` (it applies on reload), and after the graceful shutdown
  (once the connections are closed and the decision log is written; the last save waits
  for a reload in progress and stops the CrowdSec and feed tasks first). Saves run on a
  background thread; the engine is copied 1 024 entries per hold of its lock, so requests
  barely notice (the slowest request during a save at full caps waited ~5–20 ms).
- **How.** Each file is written to `<file>.tmp` next to it with mode 0600 (it may hold the
  challenge key), fsynced and renamed over the file. A crash or `kill -9` during a save
  leaves the previous file; a failed save removes its temporary file. A configured
  `challenge.secret` is never written.
- **Loading.** At startup, before the first request and before the first CrowdSec pull
  (CrowdSec's full list then replaces the restored CrowdSec entries; if CrowdSec is down,
  the restored ones keep protecting). Files are streamed, never copied into memory whole.
  No file: that part starts empty. A file that can't be read, isn't a state file or comes
  from an incompatible release: one warning line, the file is renamed to `<file>.bad`,
  and that part starts empty. The gateway still starts. If the directory doesn't exist, or
  a state file's name is taken by something that isn't a regular file (a directory), the
  gateway refuses to start (`--check` says so too); nothing but a regular file is ever
  renamed.
- **What is restored.** Only the reputation sources the current config produces: the
  gateway's own bans, CrowdSec if `[crowdsec]` is enabled, Suricata or Wazuh if a feed of
  that kind is configured. Entries of an integration you switched off would keep blocking,
  and `/bans/unban` can't lift them, so they are dropped (counted in the log line). A
  gateway ban must name one host (an address, or the `/64` of merged IPv6 bans) and must
  expire; reasons are cut at 512 bytes; malformed entries are dropped with a warning.
  Decoy marks come back only for the kinds `[deception]` uses now (`challenge_subnet`,
  `challenge_fingerprint`, `ban_accounts`), for at most `bans.max_ban_secs`.
- **Time.** An entry never gets more time than it had left at the save, minus the time
  since (a clock that is now behind gives none back), and at most what its source can give:
  `bans.max_ban_secs` (or `ban_secs` / `traps.ban_secs` if longer), the feed's
  `block_secs`, a year for CrowdSec. Engine counters store absolute times, so they decay
  by the time that really passed (minutes or weeks).
- **Privacy.** Clients are stored as 64-bit hashes of their keys, and bans by address.
  The hashes are not anonymous (an IPv4 address is quick to brute-force), so treat the
  files like an access log.
- **Size.** About 210 MB at the default caps with every table full (100 000 actors,
  50 000 clients and subnets, 10 000 routes: 138 MB engine; 100 000 bans and 500 000
  CrowdSec entries: 74 MB): a save takes 0.4–0.9 s, a load 1–2 s. The inventory adds at
  most 30 MB (10 000 confirmed routes with 512-byte templates and 100 000 parameters with
  128-byte names). A small site's files are a few MB or less.
- **Metrics.** `pattern_guard_state_saves_total{result="ok" | "error"}`,
  `pattern_guard_state_save_seconds`, `pattern_guard_state_save_bytes`,
  `pattern_guard_state_last_save_timestamp_seconds`. A failed save is also one line on
  stderr.

Give each instance its own `path`. With Docker, keep the directory on a volume
([DEPLOYMENT.md](DEPLOYMENT.md#0-docker-quickest)); with systemd, `StateDirectory=` creates it
([DEPLOYMENT.md](DEPLOYMENT.md#3-systemd)).

## Admin endpoints (`admin_listen`, keep private)

**Console.** Open `http://127.0.0.1:9901/` (the admin port) in a browser:

- **Overview**: requests, mitigated, served and decision time for a time range (30 min,
  1 h, 6 h, 24 h, 7 days); traffic over time stacked by action; mitigations by layer;
  WAF attack classes; top clients, countries, paths (as templates) and user agents, each
  with its mitigated share; responses by status class. A top client or path opens its
  security events.
- **Security events**: mitigations over time and the latest 500 blocks, challenges and
  delays, filtered by text (IP, path, request id, reason), action and layer; a row opens
  the whole decision (reasons, WAF findings with their indicators and sample, reputation,
  TLS fingerprint, the decision-log line to copy).
- **Incidents**: the latest mitigations grouped by client, split where the client was
  quiet for 15 minutes: when, how many and how (layers), which attack kinds, which paths,
  whether it ended in a ban; severity high (banned, 5+ blocks or two attack kinds),
  medium (any block) or low. An incident opens its client's events.
- **Bot analytics**: the bot-score distribution (1 automated … 99 human) and its shares.
- **Bans** (lift one, with a confirmation), **API inventory** (routes, parameters and
  their types, authentication, data in responses, spec status; the draft OpenAPI) and
  **System** (mode, addresses, model, what is turned on).

It refreshes while the tab is visible, follows the system's light or dark theme (or the
one you pick), and works at phone width. The history behind the charts is the
[`/analytics`](#admin-endpoints-admin_listen-keep-private) store: per minute for 24 hours,
per hour for 7 days, in memory (a restart starts it again). The console is a React app
(`ui/`) whose build is part of the binary: no CDN, no web fonts, nothing loaded from
elsewhere, served under a Content-Security-Policy that allows only its own script and
connections to the admin port (styles may be inline: its dialogs add a `<style>` for
scroll locking). It reads the endpoints below with the token you give it, kept for the
browser tab only.

**Token** (`[admin]`, recommended): every endpoint but `/healthz`, the UI's files and,
with `metrics_public`, `/metrics` then needs `Authorization: Bearer <token>`.

```toml
[admin]
token_env = "PATTERN_GUARD_ADMIN_TOKEN"   # at least 24 visible ASCII characters
metrics_public = false                    # true: Prometheus scrapes /metrics without it
hosts = []                                # names a browser may use besides IPs and localhost
```
```bash
export PATTERN_GUARD_ADMIN_TOKEN=$(openssl rand -hex 24)
curl -H "Authorization: Bearer $PATTERN_GUARD_ADMIN_TOKEN" http://127.0.0.1:9901/bans
```

Prometheus sends it with `authorization: { credentials: <token> }` in its scrape config.
The token is read when the config is compiled, so a reload picks up a new one; it is kept
as its SHA-256 and compared in constant time. Without a token the port is open to whoever
reaches it, as before, and the gateway warns at start when it listens beyond loopback.

**Browser checks** (always, token or not): a browser request from another site
(`Sec-Fetch-Site: cross-site` or `same-site`, or an `Origin` that isn't the admin port) is
refused with 403, so a page the operator happens to visit can't lift a ban through their
browser (CSRF). A browser request must name the port by an IP address, `localhost` or one
of `hosts`, so a name an attacker points at 127.0.0.1 can't read it (DNS rebinding). curl,
Prometheus and other clients that aren't browsers send none of these headers and aren't
affected. Every admin answer carries `Cache-Control: no-store`, `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.

| Path | |
|---|---|
| `/` , `/ui/` | The web UI (open: it holds no data) |
| `/summary` | Version, mode, listen and upstream addresses, uptime, model, and which features are on (`admin_token`, `decision_log`, `features.*`) |
| `/analytics?range=30m\|1h\|6h\|24h\|7d` | Traffic for the console (default 24 h): `series` (requests by action per step: 1 min up to 1 h, 5 min for 6 h, 15 min for 24 h, 1 h for 7 days), `totals` (actions, statuses, `logged_only` in detect mode), `layers` (mitigations by layer), `waf_classes`, `bot_scores` (10 bins), `decision_ms` (p50/p95/p99), `top` (`ip`, `country`, `path`, `user_agent`: count and mitigated, lower bounds). Every request is counted; per minute for 24 h and per hour for 7 days, at most about 6 MB, in memory |
| `/events?limit=N` | The latest blocks, challenges and delays (and in detect mode what would have been), newest first, as their decision-log lines (default 100, at most 500 kept, in memory) |
| `/metrics` | Prometheus: requests by action, blocks by layer, requests refused before inspection and connections closed by a limit, by reason (`pattern_guard_requests_rejected_total`, see [Connection-level protection](#connection-level-protection)), WAF findings by class, challenges passed/failed, feed alerts, reputation entries (and entries evicted at a cap), CrowdSec status and pushed bans, decision time, dropped decision-log lines, config reloads (`result="ok"` / `"error"`), state saves (`[persistence]`), verified tokens (`[identity]`), BOLA signals (`[bola]`), decoys injected and touched, block answers by mode and tarpits in progress, API discovery alerts by kind and the confirmed routes in the inventory |
| `/healthz` | `ok` |
| `/inventory` | [API discovery](#api-discovery): every route seen (`GET /api/items/{n}`), confirmed ones first, each tier most requested first, with `confirmed`, `stats` (requests, blocked, served, status codes, first/last seen), `auth` (requests with and without credentials, the kinds), `params` (name, `in`, main `type`, counts per type, seen, first/last seen) and, with a spec, `spec.status` (`documented` with its `path`; for a confirmed route `shadow`; on probation `unconfirmed`, or `unserved`: never answered by the application). Top level: `count`, `confirmed`, `probation`, and with a spec, `spec` with its version, operations, how many were used, and the zombies. At most 10 000 confirmed and 10 000 probation routes; templates longer than 512 bytes are cut (ending in `…`); requests refused by `[protocol]` are not recorded |
| `/inventory/openapi.json` | A draft OpenAPI 3.0.3 document of the confirmed routes the application served (see [API discovery](#api-discovery)) |
| `/bans` | Active automatic, trap and decoy bans: IP (or `/64`, see below), reason, seconds left; soonest-expiring first |
| `POST /bans/unban?ip=…` | Lift a ban. A merged IPv6 ban is lifted as its `/64` (`?ip=2001:db8:1:2::/64`) |

Gateway bans are capped by `limits.max_bans` (default 100 000; the ban closest to expiry
is dropped first, counted in `pattern_guard_intel_evicted_total`). When 16 addresses of
one IPv6 `/64` are banned at the same time, they are merged into one `/64` ban that
lasts as long as the longest of them, and later bans inside it extend it: a client that
rotates through its `/64` costs one entry and is banned on addresses it hasn't used yet.
IPv4 bans are never merged (one address may be a whole carrier-grade NAT).

## Performance

`cargo run --release -p pattern-guard-gateway --example loadtest` (`crates/gateway/examples/loadtest.rs`) (4 vCPU shared by load
generator, gateway and upstream; every request fully inspected and proxied in detect mode):
**~28 000 req/s, p50 ≈ 2.2 ms, p99 ≈ 3.4 ms**, against ~200 000 req/s for the bare upstream.
WAF inspection alone costs ~17 µs for a typical request and 0.35–0.5 ms for an 8 KiB
value (`cargo bench -p pattern-guard-waf`).
The behavioural engine runs behind a single lock today; sharding it is the next
performance step.

### Memory bounds

Every table the gateway keeps per client, key or route is capped, and no entry stores an
attacker-sized value:

| Table | Cap | Per entry |
|---|---|---|
| Request bodies being buffered | `limits.max_buffered_body_bytes` in total (default 256 MiB), `max_body_bytes` each | the body bytes received so far |
| Answers being read before they are passed on (`[response_inspection]` and `[exploit_detection]`; `[deception]` pages and robots.txt) | `limits.max_buffered_response_bytes` in total (default 256 MiB, 0 = unlimited, never less than one answer's cap), `response_inspection.max_bytes` (256 KiB) or `deception.max_body_bytes` (512 KiB) each, plus the last frame read (at most ~408 KiB, hyper's read buffer) | the bytes read so far, until they are handed to the connection, and for at most `upstream_timeout_secs` (30 s): an answer the upstream stalls in is scanned as far as it got and passed on. An answer that would go over the total is passed on unread, the part already read first: no leak check, origin-secret redaction or exploit check of its body (status, latency and `Content-Length` are still judged), no decoys; counted in `pattern_guard_unread_responses_total` (`reader`: `inspection`, `deception`) |
| Rate-limit buckets | 200 000 (least recently used evicted) | fixed: keyed by a keyed 64-bit hash of the IP, route or header value, never the value itself |
| Reputation store: gateway bans (traps, decoys, repeat offenders) | `limits.max_bans` (default 100 000); the ban closest to expiry is dropped; IPv6 bans of one `/64` merged after 16 | ~350 bytes; 100 000 bans plus the offender history ≈ 50 MiB |
| Decoy marks: subnets, fingerprints and accounts touched (`[deception]`) | 100 000 per table (least recently used evicted; expired marks dropped when met) | fixed: a /24 or /64 prefix, or a 64-bit hash, and an expiry |
| HTML pages and robots.txt being rewritten (`[deception]`) | `deception.max_body_bytes` each (default 512 KiB), for at most one second, within `limits.max_buffered_response_bytes` (see above) | the response body |
| Sandbox answers (`[block_response]` `shadow`) | `shadow_max` (64) at a time, 512 KiB each, read whole within `shadow_timeout_secs` | the sandbox's answer: ≤ 32 MiB in all |
| Reputation store: each external source (every CrowdSec origin, Suricata, Wazuh) | `limits.max_intel_entries_per_source` (default 500 000); the source's entry closest to expiry is dropped, entries without expiry last | ~350 bytes (≈ 170 MiB for a full source) |
| API inventory | 10 000 confirmed and 10 000 probation routes (each the least recently seen first out); 32 parameters per route and 100 000 in all (confirmed routes only); 16 status codes per route; 16 client hashes per probation route; 20 000 tracked spec operations; the template collapser: 4 096 parents (least recently used out) of 64 child hashes (the root 256), 16 segments deep; 4 096 cached spec matches; 1 024 labels waiting for their route | method + template, cut at 512 bytes; parameter names of at most 128 bytes with 11 type counters, never a value; `[protocol]` rejects are not recorded; `/inventory` copies the table 256 routes per hold of its lock and serialises it afterwards. Full: ~37 MiB confirmed, a few MiB more on probation |
| Responses being classified (`[api] classify_one_in`) | 64 at a time; more are not sampled | the first `response_inspection.max_bytes` (256 KiB) of the body: ≤ 16 MiB in all |
| `[bola]` owned objects per user | `bola.max_users` users (default 20 000, least recently active evicted) | two Bloom filters of `max_ids_per_user` (512) hashed ids, 1 KiB each (the second only once the first is full); one answer adds at most 256 |
| `[bola]` windows per user and endpoint, sharers per object | `bola.max_users` windows; 100 000 objects | ~0.6 KiB per window, ~1.1 KiB with the last 32 unowned numeric ids (as block hashes); ~60 bytes per object (at most 4 users each, hashed) |
| `[bola]` answers being read for ids | 64 MiB in total, `bola.max_response_bytes` each | the answer's bytes so far; past the total an answer is read only as far as it got (`pattern_guard_bola_unread_responses_total`) |
| Answers waiting for a client that doesn't read (slow read) | the connections open (`limits.max_connections_per_ip` per peer address; no cap across addresses), each for at most `limits.write_timeout_secs` (60 s) without progress | 0.8–1.2 MiB of RSS per connection (hyper's write queue towards the client and read buffer from the app, measured with slowhttptest -X), and two file descriptors; 1 000 such connections from 250 addresses: 36 → 839 MiB. The allocator keeps the freed memory: RSS stayed at its peak after they closed |
| WebSocket tunnels (`[websocket]`) | `max_tunnels` (default 10 000) open at once; more get 503 | the client's connection and one to the app, with their buffers (8 KiB each way) |
| Sessions (`[sessions]`) | `max_sessions` (default 100 000; least recently used evicted) | ~150 bytes keyed by a 64-bit hash of the IP or account; stage times, counts and three hashed 404 paths, no path, value or token |
| Clean answers per route (`[exploit_detection]`) | `max_routes` (default 10 000; least recently used evicted) | the last 16 sizes, record counts and latencies, keyed by a 64-bit hash of the route: ~200 bytes, nothing of the answers |
| Near-duplicates of blocked payloads (`[waf.near_duplicate]`) | `max_clients` (default 10 000; least recently used evicted), only clients with a WAF block | at most `remember` (8) fingerprints of 32 × 4 bytes, `ban_after` 64-bit hashes and the last value of 4 parameters (≤ 256 bytes each, to recognise typing): ~2.5 KiB |
| Decision-log queue (lines waiting for the disk) | 10 000 lines and `limits.decision_log_queue_bytes` (default 16 MiB, minimum 64 KiB) | one line, a few KiB at most (see below) |

**Decision log under pressure.** With `log.mask` on, sensitive values are masked before
they are truncated (see [Sensitive data](#sensitive-data-endpoint-labels-and-log-masking)).
The request path never waits for the disk: when the
writer is 10 000 lines or `decision_log_queue_bytes` behind (a slow, full or hung disk),
new lines are dropped and counted in `pattern_guard_decision_log_dropped_total`. Values a
client controls are truncated before they are logged, so a ~400 KB request head can't
turn into a ~400 KB line: `http.hostname` at 256 bytes, `http.url` at 8 KiB (the default
`protocol.max_url_bytes`, so URLs the defaults accept are logged whole),
`http.http_user_agent` at 1 KiB, each reason and reputation value at 512 bytes, WAF
`location` and `sample` at 256 bytes. A truncated value ends in `…`; field names don't
change. A line lists at most 16 WAF findings, the highest-scoring ones in their original
order; when more were found, `pattern_guard.waf_omitted` says how many were left out (all
of them still count in `pattern_guard_waf_findings_total`). Without this, a 31 KB cookie
of tiny XSS fragments made a 247 KB line; it now makes a 3.5 KB one.

**Reputation store under pressure.** Each source has its own cap and only ever evicts its
own entries, so a flood of trap bans from rotating addresses can't push out CrowdSec or
Suricata decisions, and the CrowdSec stream can't push out your bans. Evicting the entry
closest to expiry keeps the long, escalated bans of repeat offenders and drops the
short-lived ones first. The store keeps an expiry-ordered index per source: the
30-second sweep visits only expired entries (in batches, releasing its lock in between),
and the entry count behind `pattern_guard_intel_entries` is a counter, so a `/metrics`
scrape no longer walks the table. Ranges other than IPv6 `/64` are still matched by a
linear scan; keep CrowdSec range decisions to a few thousand.

## Limits of this version

* HTTP/1.1 towards the upstream, or HTTP/2 to an `https://` upstream with `upstream_http2`
  (not over plain `http://`, and not with `[websocket]`); HTTP/1.1, and HTTP/2 with `[tls]`,
  towards clients (no HTTP/3); WebSocket upgrades only with `[websocket]`, frames not
  inspected.
* Request bodies are buffered (up to `max_body_bytes` each, `limits.max_buffered_body_bytes`
  in total) for inspection; responses are streamed.
* No cap on connections across addresses: `limits.max_connections_per_ip` bounds one
  peer address, not many. A slow reader costs 0.8–1.2 MiB and two file descriptors
  until `limits.write_timeout_secs` cuts it, so a slow read from many addresses costs
  memory and descriptors in proportion. Give the gateway a descriptor limit well above
  the connections you expect (the systemd unit sets `LimitNOFILE=65536`): at a limit of
  1 024, 636 slow readers from 250 addresses took every descriptor, and new clients were
  refused (`accept error: Too many open files`) until the write timeout freed them.
* CrowdSec local API over `http://` only (it normally runs on localhost).
* Single process: reputation, clearances and ML state are per instance (set `challenge.secret`
  so clearances work across instances behind a load balancer).
