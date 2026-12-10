# Performance and limits

## Performance

`cargo run --release -p pattern-guard-gateway --example loadtest -- 64 10`
(`crates/gateway/examples/loadtest.rs`: 64 connections, every request fully inspected and
proxied in detect mode; load generator, gateway and upstream share the CPUs), at `b9c9032`
on 2026-12-10, three runs each:

| CPUs | Through the gateway | p50 | p99 | Bare upstream |
|---|---|---|---|---|
| 4 (Linux VM on an Apple M1 Max, arm64) | **28 400–29 200 req/s** | 2.2 ms | 3.3–4.0 ms | ~177 000 req/s |
| 10 (the M1 Max itself, macOS) | 34 500–34 900 req/s | 1.8 ms | 2.4–2.6 ms | ~84 000 req/s |

November 2026, before the 2026-11 fixes, on 4 vCPU of another machine: ~28 000 req/s, p50
2.2 ms, p99 3.4 ms. The CPUs differ, so read the two as the same order, not as proof that
nothing changed. The load test's traffic looks like a bot to the behavioural engine, so in
it every request is a logged "would block": closer to a gateway under attack than to a
normal day. Where the time goes, and what was measured and not adopted:
[standards.md](../architecture/standards.md) steps 1.4 and Phase 4.
WAF inspection alone cost ~17 µs for a typical request and 0.35–0.5 ms for an 8 KiB
value (`cargo bench -p pattern-guard-waf`), measured at the same time. Measured since: the
IIS 4/5 reading (2026-12-09), against the code before it in alternated runs, adds at most
1.3 % in any `inspect_bench` case and 0.9 % to a typical GET; at the 128 KiB body default
(`inspect_body_bytes`, 2026-12-09) the worst case, random text in one JSON string, costs
about 62 ms (`body_size_bench`: about 31 ms per 64 KiB).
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
they are truncated (see [Sensitive data](api-and-intel.md#sensitive-data-endpoint-labels-and-log-masking)).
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
