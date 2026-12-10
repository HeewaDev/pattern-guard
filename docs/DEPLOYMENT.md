# Deployment

## Topology

```
internet ─► TLS terminator (Caddy / nginx / HAProxy / cloud LB / CDN)
              │  sets X-Forwarded-For
              ▼
            pattern-guard-gateway  :8080   (admin :9901 on loopback)
              │
              ▼
            your app              :3000
```

The gateway speaks HTTP/1.1, or terminates TLS itself with HTTP/2 (`[tls]`, see
[gateway/connections.md](gateway/connections.md#tls-http2-and-ja4)), which also gives it each client's JA4 TLS
fingerprint. Otherwise put TLS, HTTP/2/3 and certificates in the terminator in front of it,
and list that hop in `client_ip.trusted_proxies`. Your app should only accept
traffic from the gateway (bind it to localhost, or firewall it), otherwise attackers can
go around the gateway. Where the app has to stay reachable some other way, turn on
`[origin_auth]` and have the app refuse requests without the gateway's secret header
(see [gateway/hardening.md](gateway/hardening.md#origin-authentication)).

## 0. Docker (quickest)

```bash
docker build -t pattern-guard .
docker run -d --name pattern-guard -p 8080:8080 -p 127.0.0.1:9901:9901 \
  --stop-timeout 15 \
  -v "$PWD/gateway.toml:/etc/pattern-guard/gateway.toml:ro" \
  -v pattern-guard-logs:/var/log/pattern-guard \
  -v pattern-guard-state:/var/lib/pattern-guard \
  pattern-guard
docker run --rm -v "$PWD/gateway.toml:/etc/pattern-guard/gateway.toml:ro" pattern-guard \
  --config /etc/pattern-guard/gateway.toml --check
```

- `docker stop` sends SIGTERM. The gateway then refuses new connections, gives the
  requests in progress `limits.shutdown_grace_secs` (default 7) to finish, and after that writes the
  queued decision-log lines. Docker kills a container 10 s after SIGTERM by default, so
  give it a few seconds more (`--stop-timeout 15`, or `stop_grace_period: 15s` in
  compose). See [gateway/lifecycle.md](gateway/lifecycle.md#graceful-shutdown).

- The image (~125 MB, Debian slim) runs as an unprivileged user (uid 10001). It contains
  `pattern-guard-gateway`, the `pattern-guard` CLI and the example configs in
  `/etc/pattern-guard/`.
- Its default config is [deploy/docker/gateway.toml](../deploy/docker/gateway.toml):
  detect mode, upstream `http://app:80`, decision log in the
  `/var/log/pattern-guard` volume, learned state (`[persistence]`) in
  `/var/lib/pattern-guard/state.json`. Mount your own config over it, and keep
  `/var/lib/pattern-guard` on a named volume: otherwise every new container starts with
  nothing learned (see [gateway/lifecycle.md](gateway/lifecycle.md#persistence)).
- Publish the admin port (9901) on a private address only, and give it a token
  (`[admin] token_env`, see [gateway/lifecycle.md](gateway/lifecycle.md#admin-endpoints-admin_listen-keep-private)):
  it lifts bans and shows the decisions. Its console is at `http://127.0.0.1:9901/`
  (through an SSH tunnel from your machine: `ssh -L 9901:127.0.0.1:9901 server`).
- [deploy/docker/compose.yml](../deploy/docker/compose.yml) runs the gateway in front of a
  demo app: `docker compose -f deploy/docker/compose.yml up --build`, then replace `app`
  with your application.

## 1. Build from source

```bash
cargo build --release -p pattern-guard-gateway -p pattern-guard-cli
sudo install -m 0755 target/release/pattern-guard-gateway target/release/pattern-guard /usr/local/bin/
sudo mkdir -p /etc/pattern-guard /var/log/pattern-guard
sudo cp config/gateway.toml.example /etc/pattern-guard/gateway.toml
sudo cp config/guard.toml.example   /etc/pattern-guard/guard.toml      # optional, ML tuning
```

Edit `/etc/pattern-guard/gateway.toml`:

```toml
listen = "127.0.0.1:8080"
upstream = "http://127.0.0.1:3000"
mode = "detect"
guard_config = "guard.toml"
[client_ip]
trusted_proxies = ["127.0.0.1"]
[challenge]
secret = "<64 hex chars: openssl rand -hex 32>"
[log]
decisions = "/var/log/pattern-guard/decisions.jsonl"
```

```bash
pattern-guard-gateway --config /etc/pattern-guard/gateway.toml --check
```

## 2. TLS terminator in front

Or keep your proxy and only ask the gateway: `[authz]` answers nginx's `auth_request` and
Envoy's `ext_authz` (see [gateway/decision-endpoint.md](gateway/decision-endpoint.md#decision-endpoint-nginx-auth_request-envoy-ext_authz));
it sees no bodies and no answers, so it judges less than a gateway in the request path.

Or none: `[tls]` with your certificate (Let's Encrypt's `fullchain.pem` and `privkey.pem`
work as they are; renew them and `systemctl reload pattern-guard-gateway`), `listen =
"0.0.0.0:443"`, and no `trusted_proxies`. A terminator in front stays the choice for HTTP/3
or a CDN.

**Caddy** (adds `X-Forwarded-For` automatically):

```
shop.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

**nginx**:

```nginx
server {
    listen 443 ssl http2;
    server_name shop.example.com;
    # ssl_certificate ...;
    client_max_body_size 10m;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

**Behind a CDN** (e.g. Cloudflare): add the CDN's published IP ranges to
`trusted_proxies`. If the CDN puts the client in its own header, set it in
`client_ip.header` (e.g. `cf-connecting-ip`). If your terminator can compute a JA4 TLS
fingerprint, pass it in a header and set `client_ip.fingerprint_header`.

## 3. systemd

A hardened unit is in [deploy/systemd/pattern-guard-gateway.service](../deploy/systemd/pattern-guard-gateway.service):
it validates the config before every start (`ExecStartPre=... --check`), reads secrets
from `/etc/pattern-guard/env`, and runs with no capabilities, a read-only system, a
system-call filter and write access to `/var/log/pattern-guard` only.

```bash
sudo cp deploy/systemd/pattern-guard-gateway.service /etc/systemd/system/
```

The essential part:

```ini
# /etc/systemd/system/pattern-guard-gateway.service
[Unit]
Description=Pattern-Guard Gateway
After=network-online.target
Wants=network-online.target

[Service]
User=pattern-guard
Group=pattern-guard
ExecStart=/usr/local/bin/pattern-guard-gateway --config /etc/pattern-guard/gateway.toml
Restart=always
RestartSec=1
TimeoutStopSec=20                             # > limits.shutdown_grace_secs (default 7)
StateDirectory=pattern-guard                  # /var/lib/pattern-guard for [persistence]
StateDirectoryMode=0700
# EnvironmentFile=/etc/pattern-guard/env      # CROWDSEC_BOUNCER_KEY=...
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/log/pattern-guard
PrivateTmp=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

```bash
sudo useradd --system --no-create-home pattern-guard
sudo chown pattern-guard: /var/log/pattern-guard
sudo systemctl daemon-reload && sudo systemctl enable --now pattern-guard-gateway
journalctl -u pattern-guard-gateway -f
```

`systemctl stop` and `systemctl restart` send SIGTERM: the gateway drains (see
[gateway/lifecycle.md](gateway/lifecycle.md#graceful-shutdown)) and exits within `limits.shutdown_grace_secs`
plus about a second. `TimeoutStopSec` must stay above that, or systemd kills it before
the decision log is written and the learned state is saved.

To keep learned state across restarts, set in `gateway.toml`:

```toml
[persistence]
path = "/var/lib/pattern-guard/state.json"
```

`StateDirectory=pattern-guard` makes systemd create `/var/lib/pattern-guard` (mode 0700,
owned by the service user) and keep it writable under `ProtectSystem=strict`.

To read Suricata or Wazuh alert files, add the service user to the group that owns them
(e.g. `sudo usermod -aG wazuh pattern-guard`) and add their directories to
`ReadOnlyPaths=`.

### Kubernetes

`deploy/helm/pattern-guard` installs the gateway between your Ingress and the
application's Service: the Ingress points at the gateway's Service, `upstream` in the
chart's `config` at the application's Service. See its README for the install command;
the pod runs as UID 10001 with a read-only root filesystem, a changed `config` restarts
it, the admin token comes from a Secret, and the console is reached with
`kubectl port-forward svc/<release>-pattern-guard-admin 9901`. No image is published
yet: build the Dockerfile and push it to your registry.

## 4. Integrations

**CrowdSec** (shared IP reputation):

```bash
# install CrowdSec per its docs, then:
sudo cscli bouncers add pattern-guard-gateway        # copy the key
echo 'CROWDSEC_BOUNCER_KEY=<key>' | sudo tee /etc/pattern-guard/env
```
```toml
[crowdsec]
enabled = true
url = "http://127.0.0.1:8080"      # CrowdSec LAPI. If it also uses 8080, move one of them.
api_key_env = "CROWDSEC_BOUNCER_KEY"
```

CrowdSec's LAPI defaults to `127.0.0.1:8080`. Either run the gateway on another port, or
change the LAPI's `listen_uri`.

To push the gateway's own bans to CrowdSec (so the host firewall bouncer drops those
clients too), add a machine and `push = true`
([gateway/api-and-intel.md](gateway/api-and-intel.md#threat-intelligence)):

```bash
sudo cscli machines add pattern-guard --password "$(openssl rand -hex 24)" -f /dev/null
echo 'CROWDSEC_MACHINE_PASSWORD=<the password>' | sudo tee -a /etc/pattern-guard/env
```

**Suricata** (network IDS): enable the `eve-log` output with `alert` events, then:
```toml
[[feeds]]
kind = "suricata"
path = "/var/log/suricata/eve.json"
min_severity = 2
block_secs = 3600
```

**Wazuh** (host monitoring, SIEM):
- *Wazuh → gateway:* add a `[[feeds]] kind = "wazuh"` entry with
  `path = "/var/ossec/logs/alerts/alerts.json"`.
- *Gateway → Wazuh:* have the Wazuh agent read `/var/log/pattern-guard/decisions.jsonl`
  as JSON. A rule example is in [gateway/api-and-intel.md](gateway/api-and-intel.md#threat-intelligence).

**Prometheus**: scrape `http://127.0.0.1:9901/metrics`. Alert examples are in
[OPERATIONS.md](OPERATIONS.md#metrics-and-alerts).

### Monitoring

Prometheus scrapes `/metrics` on the admin port: `deploy/prometheus/prometheus.yml` is a
minimal config, `deploy/prometheus/pattern-guard-alerts.yml` the alert rules (gateway down,
upstream errors, a high share of blocks, slow decisions, an exploit success, dropped
decision-log lines, failing state saves and reloads, CrowdSec, TLS handshakes). Import
`deploy/grafana/pattern-guard-dashboard.json` into Grafana for the dashboard.

### Failing open or closed

The gateway fails **closed**: if it is down, traffic through it stops, and a request whose
handling fails inside it (a bug) gets 503, counted in
`pattern_guard_internal_errors_total` (alert `PatternGuardInternalErrors`) and logged with
the panic. It can't fail open by itself (the request is consumed by then), so if your site
must stay up without protection rather than go down, route around the gateway in front of
it. Both recipes below were tested with nginx 1.27:

* **Gateway in the request path:** the application as nginx's `backup` upstream, used only
  when the gateway doesn't answer.

  ```nginx
  upstream protected {
      server 127.0.0.1:8080 max_fails=1 fail_timeout=10s;   # the gateway
      server 127.0.0.1:3000 backup;                          # the application, unprotected
  }
  location / {
      proxy_pass http://protected;
      proxy_next_upstream error timeout;
      proxy_connect_timeout 1s;
  }
  ```

* **Gateway as a decision service** (`[authz]`, nginx `auth_request`): nginx answers 500
  when the decision can't be had; to let the request through instead, catch that in the
  decision location (the gateway's own 401 and 403 still apply while it is up):

  ```nginx
  location = /pattern-guard {
      internal;
      proxy_pass http://127.0.0.1:9100/authz;
      # ... as in gateway/decision-endpoint.md
      proxy_connect_timeout 1s;
      proxy_read_timeout 2s;
      error_page 500 502 503 504 = @pattern_guard_down;
  }
  location @pattern_guard_down { return 204; }
  ```

Failing open trades protection for availability while the gateway is down: alert on it
(`PatternGuardDown`) so it doesn't stay that way unnoticed.

## 5. Several instances

- Run N gateways behind your load balancer.
- Set the same `challenge.secret` on all of them, so a clearance from one is accepted by
  the others.
- Behavioural state is per instance. Use client-IP affinity (sticky by source IP) on the
  load balancer, so each client's behaviour is seen by one instance.
- Each instance pulls CrowdSec decisions itself. With `[crowdsec] push = true` on all of
  them, a ban by one instance reaches the others through CrowdSec within two `poll_secs`.
- Give each instance its own `persistence.path`. Instances don't share or merge state
  files.

## 6. Sizing

- One instance did about 28 000 fully inspected req/s on 4 vCPU that it shared with the
  load generator and the upstream (`crates/gateway/examples/loadtest.rs`), measured in
  November 2026 before the 2026-11 fixes and not re-measured since. Measure on your own
  hardware and traffic mix.
- Memory is bounded by the LRU caps (`max_actors`, `adaptive.max_routes`,
  `max_fingerprints`, `max_subnets`), plus request buffers up to `max_body_bytes` per
  in-flight request.
- The `[persistence]` files grow with the same caps: about 210 MB together when every
  table is full (100 000 actors, 100 000 bans, 500 000 CrowdSec entries). A save takes
  up to about 1 s of one core, the load at startup 1–2 s. Expect a few MB for a small
  site.

## 7. Upgrading

- Engine models are TOML files. Point `guard.toml`'s `model = "..."` at a new file and
  reload (`systemctl reload pattern-guard-gateway`, or `kill -HUP`): baselines are kept,
  and a reload doesn't switch to a model trained for another version's features. Most
  config changes reload the same way; the few that need a restart are listed in
  [gateway/lifecycle.md](gateway/lifecycle.md#reloading-the-config).
- The `[persistence]` state files carry format versions. A release that can't read the
  previous ones says so in one warning line at startup, keeps the unusable file as
  `<file>.bad` and starts with nothing learned for that part only: an engine with a new
  feature layout still gets the bans and the clearance key back.
- Read [CHANGELOG.md](../CHANGELOG.md) for breaking config changes.
- Run `--check` before restarting or reloading.

## 8. Shadow deployment on a live site (detect mode first)

The first weeks in front of a real application: the gateway inspects, scores and logs
everything and enforces no layer's decision, so a false positive costs a log line, not a
customer. It still refuses what it can't take in (a body over `max_body_bytes` gets 413),
rewrites some headers and records trap bans: see
[gateway/decisions.md](gateway/decisions.md#what-detect-mode-still-does).
This is how a real false-block rate gets measured before anything is enforced.

**Before you start**

- **Estimate first, from the logs you have.** `pattern-guard replay access.log` (nginx /
  Apache combined, or JSONL) runs your site's traffic through the behavioural engine and
  the WAF and reports what each layer would stop, and the WAF's blocks by class and
  location: every one a real user made is a false positive to fix before going live.
  `--export stopped.jsonl` lists them one per line, each WAF finding with the
  `[[waf.exclusions]]` entry that leaves it out. A log line holds no body or cookies, so
  the gateway will see more than replay does.
- **Hosting.** The gateway has to sit in the request path: it runs on a VPS, a container
  host or Kubernetes, and your domain points at it. The application can stay where it
  is, also on a hosting or serverless platform (Vercel, Netlify, Render, …): give its
  platform URL as `upstream = "https://my-app.example-platform.app"` with
  `preserve_host = false` ([gateway/decisions.md](gateway/decisions.md#quick-start)). Then make the platform
  URL reachable only through the gateway if the platform allows it (`[origin_auth]` sends
  a secret header the app can require), or attackers can go around the gateway.
- **WebSockets** are passed through with `[websocket] enabled = true` (their paths in
  `paths`, e.g. `["/socket.io/", "/ws"]`): the handshake is judged like any request, the
  frames are not inspected. Without it, a handshake reaches the app as a plain request.
- **Uploads.** Raise `max_body_bytes` (default 10 MiB) to your largest legitimate body;
  bigger bodies are refused with 413 even in detect mode.
- **Long requests.** `upstream_timeout_secs` (default 30) must exceed your slowest
  endpoint (reports, exports).
- Keep the app reachable directly from the TLS terminator for the rollback (below);
  firewall it to the gateway only once you enforce.

**Config** (start from [deploy/docker/gateway.toml](../deploy/docker/gateway.toml) or
the example in section 1):

```toml
listen = "0.0.0.0:8080"
upstream = "http://app:3000"          # your application
mode = "detect"                       # log only
admin_listen = "127.0.0.1:9901"       # private; [admin] token_env for a token, UI at /
max_body_bytes = 10485760             # your largest legitimate upload
upstream_timeout_secs = 30            # above your slowest endpoint

[client_ip]
trusted_proxies = ["127.0.0.1"]       # the TLS terminator's address(es) only

[challenge]
secret = "<openssl rand -hex 32>"     # the same on every instance

[log]
decisions = "/var/log/pattern-guard/decisions.jsonl"

[persistence]
path = "/var/lib/pattern-guard/state.json"

# answer-side checks, logged only
[response_inspection]
enabled = true
action = "log"

[exploit_detection]
enabled = true
action = "log"

[sessions]
enabled = true
action = "log"

# [deception] stays off at first: it adds decoys to your pages (invisible, but it
# changes the HTML your app sends). Turn it on once the logs look clean.
```

Run `pattern-guard-gateway --config gateway.toml --check`, start it, then point the TLS
terminator at it (section 2).

**Check it works**

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://your.site/                      # 200, through the gateway
curl -s -o /dev/null -w '%{http_code}\n' "https://your.site/?q=1'%20OR%201=1--"   # still 200 (detect)
tail -n 1 /var/log/pattern-guard/decisions.jsonl | jq '.pattern_guard | {action, layer, enforced, reasons}'
curl -s 127.0.0.1:9901/metrics | grep -E 'pattern_guard_requests_total|would_mitigate'
```

The second request appears as `"action": "block", "enforced": false` (layer `waf`).

**Rollback** is one line in the TLS terminator: point it back at the app
(`reverse_proxy 127.0.0.1:3000`, `proxy_pass http://127.0.0.1:3000;`) and reload it.

**Every week**

- Review what would have been blocked, by layer, and the clients and routes behind it
  ([OPERATIONS.md](OPERATIONS.md): the `jq` commands, and "Fixing a false positive"):
  every would-be block of a real user is a false positive to fix (an exclusion, a
  trusted actor, a raised threshold) before anything is enforced.
- The false-block rate: would-be blocks of legitimate requests over all requests. The
  1.0 target is at most 0.05 %.
- Keep the decision log (rotate it, `logrotate` with `copytruncate`) and the metrics.

**Moving to prevent mode**, once a week of logs has no false positive left in a layer:
set `mode = "prevent"` with the answer-side layers still at `log`, then switch them to
`block` one at a time (`[exploit_detection]`, then `[sessions]`), a week apart, watching
the same review. Firewall the app to the gateway only at that point.
