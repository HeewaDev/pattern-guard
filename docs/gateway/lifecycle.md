# Reload, shutdown, persistence and admin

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
([deploy/docker/compose.yml](../../deploy/docker/compose.yml), or `docker stop -t 15`), and
the systemd unit `TimeoutStopSec=20` (systemd's default is 90 s,
[deploy/systemd/](../../deploy/systemd/pattern-guard-gateway.service)). If your upstream has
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
([DEPLOYMENT.md](../DEPLOYMENT.md#0-docker-quickest)); with systemd, `StateDirectory=` creates it
([DEPLOYMENT.md](../DEPLOYMENT.md#3-systemd)).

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
| `/metrics` | Prometheus: requests by action, blocks by layer, requests refused before inspection and connections closed by a limit, by reason (`pattern_guard_requests_rejected_total`, see [Connection-level protection](connections.md#connection-level-protection)), WAF findings by class, challenges passed/failed, feed alerts, reputation entries (and entries evicted at a cap), CrowdSec status and pushed bans, decision time, dropped decision-log lines, config reloads (`result="ok"` / `"error"`), state saves (`[persistence]`), verified tokens (`[identity]`), BOLA signals (`[bola]`), decoys injected and touched, block answers by mode and tarpits in progress, API discovery alerts by kind and the confirmed routes in the inventory |
| `/healthz` | `ok` |
| `/inventory` | [API discovery](api-and-intel.md#api-discovery): every route seen (`GET /api/items/{n}`), confirmed ones first, each tier most requested first, with `confirmed`, `stats` (requests, blocked, served, status codes, first/last seen), `auth` (requests with and without credentials, the kinds), `params` (name, `in`, main `type`, counts per type, seen, first/last seen) and, with a spec, `spec.status` (`documented` with its `path`; for a confirmed route `shadow`; on probation `unconfirmed`, or `unserved`: never answered by the application). Top level: `count`, `confirmed`, `probation`, and with a spec, `spec` with its version, operations, how many were used, and the zombies. At most 10 000 confirmed and 10 000 probation routes; templates longer than 512 bytes are cut (ending in `…`); requests refused by `[protocol]` are not recorded |
| `/inventory/openapi.json` | A draft OpenAPI 3.0.3 document of the confirmed routes the application served (see [API discovery](api-and-intel.md#api-discovery)) |
| `/bans` | Active automatic, trap and decoy bans: IP (or `/64`, see below), reason, seconds left; soonest-expiring first |
| `POST /bans/unban?ip=…` | Lift a ban. A merged IPv6 ban is lifted as its `/64` (`?ip=2001:db8:1:2::/64`) |

Gateway bans are capped by `limits.max_bans` (default 100 000; the ban closest to expiry
is dropped first, counted in `pattern_guard_intel_evicted_total`). When 16 addresses of
one IPv6 `/64` are banned at the same time, they are merged into one `/64` ban that
lasts as long as the longest of them, and later bans inside it extend it: a client that
rotates through its `/64` costs one entry and is banned on addresses it hasn't used yet.
IPv4 bans are never merged (one address may be a whole carrier-grade NAT).
