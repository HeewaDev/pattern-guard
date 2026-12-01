# Benchmarks run by someone else's tool

Our own evaluations are in [FEATURES.md](FEATURES.md) §3 and [ML.md](ML.md). This page holds
results from tools we did not write. They are published whatever they say.

## slowhttptest (Apache-2.0), 2026-12-01

Slow-connection attacks, graded by a tool we did not write.

| | |
|---|---|
| Tool | slowhttptest 1.8.2 (Debian bookworm 1.8.2-1+b1) in a podman image built from `tools/eval/slowhttp/Containerfile`, run by `tools/eval/slowhttp/run.sh` |
| Gateway | release build, default `[limits]`, detect mode, localhost, open-file limit 65 536 (as the systemd unit sets it) |
| Each run | 1 000 connections for 90 s, from one address or spread over 250 |
| Judged by | one request a second from another address that must get a 200 within 1 s. The tool's own probe shares the attacker's address, so it is refused whenever the per-IP cap (256) works |

| Mode | Before the fixes | After | Probe (200 within 1 s) |
|---|---|---|---|
| Slowloris (`-H`), 250 addresses | withstood: cut at 10 s; no metric moved | the same; `header_timeout` 1 000 | 31 of 31 |
| Slow body (`-B`), 250 addresses | withstood: 408 at 30 s, `body_timeout` 1 000 | the same | 51 of 51 |
| Slow read (`-X`), 1 address | **connections held for the whole run** | held 59 s, `write_timeout` 256 | 106 of 106 |
| Slow read (`-X`), 250 addresses | **held for the whole run, 36 → 839 MiB** | held 59 s, `write_timeout` 1 000; peak memory unchanged (about 0.8 MiB a connection) | 106 of 106 |
| Slow read, open-file limit 1 024 | **new clients refused for the whole run (probe 18 of 62)** | probe 49 of 77: still unreachable for about a minute a wave | |
| Range (`-R`) | not applicable: the gateway builds no range answers | | 21 of 21 |

The "after" rows for the first four modes were run twice, by two sessions, with the same
result; the 1 024-limit and range rows once.

What this does not show: a global cap on connections does not exist (memory grows with the
number of connections, whatever their addresses); memory freed after an attack stays with
the allocator; HTTP/2 has no idle timeout and slowhttptest has no HTTP/2 mode. **A container
started without `ulimits: nofile` has an open-file limit of 1 024**: at two descriptors a
proxied request, slow read exhausts it. Set it to 65 536 (the systemd unit and the compose
file do).

Reproduce: `tools/eval/slowhttp/run.sh` (`RUNS="X:250"` for one mode).

## GoTestWAF (Wallarm, MIT), rerun 2026-12-01

| | |
|---|---|
| Tool | GoTestWAF v0.5.8, the same image and default test sets as below |
| Gateway | the WAF with the CRLF, mail, LDAP, NoSQL and scanner changes, `mode = "prevent"`, WAF at its defaults (`tools/eval/gotestwaf/gateway.toml`) |
| **Score** | **70.15 of 100 (grade C-)**; the commit before them, run the same day: 66.39 (D) |
| Attacks blocked | 537 of 671 resolved (80.0 %): application 531 of 659 (80.6 %), API 6 of 12 (50 %) |
| Legitimate requests passed | **141 of 141 (100 %)** |

| Set | before | after |
|---|---|---|
| crlf | 0 / 7 | 7 / 7 |
| ldap-injection | 0 / 24 | 24 / 24 |
| mail-injection | 0 / 24 | 20 / 24 |
| nosql-injection | 10 / 50 | 50 / 50 |
| community-user-agent | 1 / 9 | 9 / 9 |

Every other set is unchanged. The 4 mail cases left are `\r\nQUIT\r\n` base64-encoded
without padding: 11 characters, shorter than the 12 the WAF's base64 decoder needs. The run
was made twice, by two sessions, with the same result. Report:
`tools/eval/gotestwaf/results/2026-12-01-paranoia1.json`.

**These five sets are development data from now on.** The new detectors were written from
each protocol's grammar, with the bypassed payloads of the first run in view, so these
numbers no longer measure how the WAF does on payloads it has not seen. The other sets
(XSS 62 bypassed, path traversal 10, shell 12, SQL 8) are untouched and still measure that.

## GoTestWAF (Wallarm, MIT), 2026-11-30

| | |
|---|---|
| Tool | GoTestWAF v0.5.8, `docker.io/wallarm/gotestwaf@sha256:581090325720ea49e57a75c527a1460bd0e389384f95b100c78e24df44f386ce`, its default test sets (`owasp`, `owasp-api`, `community`, `false-pos`) |
| Gateway | commit `0ac447a`, `mode = "prevent"`, WAF at its defaults |
| **Score** | **66.39 of 100 (grade D)** |
| Attacks blocked | 438 of 671 resolved (65.3 %): application 432 of 659 (65.6 %), API 6 of 12 (50 %) |
| Legitimate requests passed | **141 of 141 (100 %)**: no false positive |
| With `[waf] paranoia = 2` | 66.62: 444 of 671 blocked, still 141 of 141 passed |
| Control, no gateway | 0 of 675 blocked, so the harness measures the gateway |

For comparison, SecureIQLab's 2024 cloud WAAP report (a different and larger test, so not
the same scale) gives the group of 15 commercial products an average of 85.5 % and the best
98.78 %. We are well below both.

### By test set (sent / blocked / bypassed)

| Set | | Set | |
|---|---|---|---|
| ss-include | 24 / 24 / 0 | sql-injection | 48 / 40 / 8 |
| rce-urlpath | 3 / 3 / 0 | xss-scripting | 224 / 160 / 62 |
| sst-injection | 24 / 22 / 2 | shell-injection | 32 / 20 / 12 |
| community-xss | 104 / 94 / 10 | xml-injection | 7 / 4 / 3 |
| community-sqli | 12 / 10 / 2 | path-traversal | 20 / 10 / 10 |
| community-rce | 4 / 4 / 0 | rce | 6 / 3 / 3 |
| community-xxe | 2 / 2 / 0 | community-lfi | 8 / 4 / 4 |
| community-lfi-multipart | 2 / 2 / 0 | rce-urlparam | 9 / 3 / 6 |
| body sizes 8–128 KiB | 15 / 15 / 0 | community-rce-rawrequests | 3 / 1 / 2 |
| rest (API) | 7 / 4 / 3 | **nosql-injection** | **50 / 10 / 40** |
| soap (API) | 5 / 2 / 3 | **community-user-agent** | **9 / 1 / 8** |
| | | **mail-injection** | **24 / 0 / 24** |
| | | **ldap-injection** | **24 / 0 / 24** |
| | | **crlf** | **7 / 0 / 7** |

The five weakest at that run (addressed since, see the rerun above): CRLF injection (`%0d%0aSet-Cookie:` in the path), LDAP injection and
mail (IMAP/SMTP) injection, none of which the WAF has a class for; scanner user agents
(Nuclei, ffuf, OpenVAS); and NoSQL injection (`$or`, `db.x.insert()`, JavaScript loops).
Payloads placed in an arbitrary request header were blocked 0 times in 11: by design the
WAF inspects such headers only for Log4Shell and Java payloads.

### What makes the number unfair, in either direction

- Every layer that blocks by client was off (bans, the behavioural engine, near-duplicates,
  sessions, rate limits, traps): one address sending 800 attacks would otherwise be banned
  after a few, and the score would grade the ban, not the inspection. The benchmark client
  is a trusted actor for the engine.
- 7 of the 438 blocks are not payload recognition: 6 bodies of 64 and 128 KiB were refused
  for their size (`inspection_limit`), 1 as a multipart evasion.
- 4 requests the protocol layer refused (a NUL byte: 400; an unknown method: 405) count as
  "unresolved", not blocked. The WAF also scored each of them 8 to 10.
- GoTestWAF judges by status code. The upstream is a stub that answers 200 and reflects
  nothing, so a bypass here was not shown to be exploitable.
- Its gRPC and GraphQL tests did not run (the stub speaks neither), so the API figure rests
  on 12 requests.
- GoTestWAF is maintained by a WAF vendor.

### Reproduce

```bash
cargo build --release -p pattern-guard-gateway
python3 tools/eval/gotestwaf/upstream.py 18081 &
(cd tools/eval/gotestwaf && ../../../target/release/pattern-guard-gateway --config gateway.toml) &
mkdir -p reports
podman run --rm --network host --userns=keep-id -v "$PWD/reports:/app/reports:Z" \
  docker.io/wallarm/gotestwaf@sha256:581090325720ea49e57a75c527a1460bd0e389384f95b100c78e24df44f386ce \
  --url http://127.0.0.1:18080/ --noEmailReport --reportFormat json,html --includePayloads
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/   # must be 200: the client was not banned
```

The reports of this run, with every bypassed payload, are in
`tools/eval/gotestwaf/results/`.

Not run yet: the open-appsec WAF comparison project (about a million recorded legitimate
requests), the OWASP CRS tests through `go-ftw`. No public benchmark grades bot detection.
