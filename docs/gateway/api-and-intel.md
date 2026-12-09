# Sessions, APIs, sensitive data, countries and intel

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
