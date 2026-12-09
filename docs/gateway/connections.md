# TLS, WebSockets and connections

## TLS, HTTP/2 and JA4

`[tls]` (off by default) makes `listen` an HTTPS listener: the gateway terminates TLS
itself (rustls with the ring provider; TLS 1.2 and 1.3, or 1.3 only with `min_version =
"1.3"`) and speaks HTTP/2 to clients that offer it (ALPN `h2`; `http2 = false` keeps
HTTP/1.1). `[tls]` doesn't change how the upstream is spoken to: HTTP/1.1, or HTTP/2 with
`upstream_http2` for an `https://` upstream that accepts it (see [Quick start](decisions.md#quick-start)).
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
[What detect mode still does](decisions.md#what-detect-mode-still-does)). `bad_request` is a request
the HTTP/1.1 parser refused (400, 414 or 431, answered before the gateway has a request
to inspect or log: a raw `<` in the target, a broken header line); `bad_body` a 400 for a
body whose HTTP/1.1 framing broke (a chunk size that isn't hex). A client gone mid-body
also gets that 400, unseen, and is not counted, nor is a clean close. Connections closed
by the write timeout are counted in the same metric, `reason="write_timeout"` (the
request was logged when its answer started), and so are those closed by the header
timeout with part of a head, `reason="header_timeout"`.

Volumetric L3/L4 floods must be absorbed upstream (ISP / CDN / cloud scrubbing). No
software on your server can absorb more traffic than its uplink carries.
