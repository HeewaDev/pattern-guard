# Protocol, headers, origin, leaks and exploits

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
