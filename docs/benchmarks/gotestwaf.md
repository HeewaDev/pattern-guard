# GoTestWAF (Wallarm, MIT)

## GoTestWAF (Wallarm, MIT), 2026-12-10

| | |
|---|---|
| Tool | GoTestWAF v0.5.8 (commit `6381947`), the version and default test sets below, built from source for arm64: the pinned image is amd64-only, and its Go runtime crashes under emulation on the Mac this was run on |
| Gateway | `tools/eval/gotestwaf/gateway.toml` and `upstream.py` unchanged: `mode = "prevent"`, WAF at its defaults (paranoia 1) |
| **Score at `a0326b6`** | **70.57 of 100 (grade C-)**: application attacks 538 of 654 blocked (82.3 %), API attacks 6 of 12 (50 %), legitimate requests 141 of 141 passed |
| **Score with JavaScript calls through `.call`, `.apply` and `.bind`** | **96.60 of 100 (grade A)**: application attacks 565 of 654 (86.4 %), API attacks 12 of 12, legitimate requests 141 of 141 passed |

The six API misses of the first run were three payloads, each sent twice:
`confirm.call(null,1)`, `alert.call(%20, "XSS");` and `alert.apply(null, [1])`, once in a
JSON value (escaped as `\uXXXX`) and once in a SOAP element (as XML character references).
Both encodings were decoded. What the WAF did not read as a call was a function called
through `Function.prototype.call`, `apply` or `bind`, which JavaScript runs just like a
direct call. Four XSS indicators now accept `.call`, `.apply` or `.bind` between the
function's name and its parenthesis (`crates/waf/src/indicators/xss.rs`; test
`calls_through_call_apply_and_bind_count_as_calls`, with benign sentences about calls).
On our own data the change moves nothing: on both development halves of the open-appsec set,
legitimate and attack, 0 requests newly blocked and 0 no longer blocked; the 35 gates at the
same values; the hold-out lists at 9 830 of 10 173, as before.

In the second run three sets moved, all up: xss-scripting 157 → 184 of 217, the REST API set
4 → 7 of 7, the SOAP API set 2 → 5 of 5. Reports:
`tools/eval/gotestwaf/results/2026-12-10-a0326b6-paranoia1.json` and
`2026-12-10-paranoia1.json`.

**Read the 96.60 with two caveats.**

- The API half of the score is 12 requests: GoTestWAF's gRPC and GraphQL sets need an
  upstream that speaks them, and ours does not. Those 12 count as much as the 795 of the
  application half, so the six of them account for 25 of the 26 points gained. The
  application half's 86.4 % of attacks blocked is the fairer single figure.
- The fix was written with the misses in view, so xss-scripting and both API sets are
  development data from now on, like the five sets of 2026-12-01. The sets not worked on
  still let through: community XSS 13, shell injection 12, SQL injection 8, remote code
  execution in URL parameters 6, XML injection 3, remote code execution 3, community
  raw-request code execution 2, community SQL injection 2, template injection 2, path traversal 1.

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

No public benchmark grades bot detection.
