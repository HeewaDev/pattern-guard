# Rules, rate limits, operations and logins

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
