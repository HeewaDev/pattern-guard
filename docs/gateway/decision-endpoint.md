# The decision endpoint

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
