# Benchmarks run by someone else's tool

Our own evaluations are in [FEATURES.md](FEATURES.md) §3 and [ML.md](ML.md). This page holds
results from tools we did not write. They are published whatever they say.

## open-appsec WAF Comparison Project (open-appsec / Check Point, Apache-2.0), 2026-12-02

The first measure of false positives on real traffic, and the worst result on this page.

| | |
|---|---|
| Tool | the project's own client: `ghcr.io/openappsec/waf-comparison-project@sha256:920aed082096b6b8d854ae7ec00257534e299cb70e1341a8f91fd9106641d0ee`, without its PDF step, 32 workers |
| Data | `legitimate.zip` (sha256 `58faee18…d778`): 1 040 242 requests recorded while browsing 185 real sites, 692 sessions (Apache-2.0). `malicious.zip` (sha256 `131314e5…7b2b`): 73 924 requests, 36 962 payloads of MGM's WAF Payload Collection, each in a query and in a form body |
| Gateway | `mode = "prevent"`, WAF at its defaults, every per-client layer off (`tools/eval/openappsec/gateway.toml`). Paranoia 1: the code with the CRLF, mail, LDAP and scanner classes and the header fix. Paranoia 2: commit `2799270` |
| Judged by | the project: blocked = 403 (or its block text); requests without an answer are left out |

| | paranoia 1 (default) | `[waf] paranoia = 2` |
|---|---|---|
| **Legitimate requests blocked** | **32 033 of 1 012 258 (3.17 %)** | **419 008 (41.39 %)** |
| also refused with 414, 400 or 413 (the project counts them as passed) | 274 | 274 |
| recorded sessions with at least one block | 589 of 692 | 677 of 692 |
| **Attacks blocked** | **61 606 of 73 924 (83.34 %)** | 61 644 (83.39 %) |
| Balanced accuracy (the project's headline) | 90.09 | 71.00 |

On commit `2799270`, before the new classes, paranoia 1 blocked 32 027 legitimate requests:
the four new classes added 18 (`crlf_injection` 13, `mail_injection` 5) and reading every
header added none worth counting.

Attacks by category at paranoia 1: XSS 99.5 % (41 675 / 41 888), command execution 94.9 %,
XXE 94.3 %, SQL injection 90.2 %, Log4Shell 87.3 %, Shellshock 77.1 %, **path traversal
58.2 %** (16 468 / 28 314). 460 more were refused with 400 for a NUL byte, which the
project counts as missed. False positives by the project's site category: Videos 8.0 %,
Travel 4.8 %, Food 4.4 %, E-Commerce 3.4 %, down to Applications 0.6 %.

For context only, the project's own results file (the vendor's runs on the same data, not
ours) gives balanced accuracy: open-appsec 99.28, F5 NGINX App Protect 94.07, F5 BIG-IP
88.07, AWS managed rules 86.92, ModSecurity with CRS 4.20 86.81, Cloudflare 81.70, Azure
71.56. Ours: 90.09. Those products block between 0.06 % and 54 % of the legitimate set;
3.2 % is not good enough to enforce on a busy site.

### What the false positives are (paranoia 1, strongest finding)

| Cause | Requests |
|---|---|
| `command_injection` (`shell_chained_command`, `shell_command_sequence`, …), mostly in JSON: bot-manager sensor strings (`sensor_data`) and GraphQL queries (`query`) | 9 847 |
| `session_fixation` on a parameter named `sessionid`, `session_id`, `session-id` (foreign or no Referer) | 7 136 |
| `sql_injection` in cookies and sensor strings (`sql_numeric_breakout`, `quote_comment`, …) | 5 526 |
| `ssrf`: private addresses in telemetry (`entries[N].server_ip`), JSON-LD fields | 3 878 |
| `xss`: `javascript:` inside an analytics cookie | 2 033 |
| `java_injection`: one site's `FeatureContext` cookie read as a serialised object | 1 658 |
| `inspection_limit` (a body over 64 KiB) and other protocol findings | 881 |
| `path_traversal`: public `config.json`, `package.json`, `*.jsonp` | 711 |
| protocol layer: URL over 8 KiB (414), NUL byte (400) | 263 |

By place: JSON 13 846, parameter names 7 136, cookies 5 783, bodies 3 695, query 1 034,
path 463. A cookie that scores blocks every request of its session (one recorded session
lost 1 659 of 1 679 requests). At paranoia 2, 372 130 of the 419 272 refusals are
`shell_brace_expansion` on JSON-like values, 321 671 of them in cookies.

### What makes the number unfair, in either direction

- Every layer that acts by client was off, and 185 sites' traffic reached one gateway. No
  exclusions: a site would exclude third-party fields such as bot-sensor payloads per
  route. The project ran the other products at their defaults too.
- 27 984 legitimate requests got no answer and are left out (27 934 were recorded with a
  `Content-Length` but no body), as the project does for every product.
- The attacks sit in one parameter, in a query or a form; 38 % are path traversal.
- The project is run by a WAF vendor whose product tops its table.

**How this data is used from now on.** The recorded sites are split in two by name
(`tools/eval/openappsec/split.py`: 283 sites with 526 919 requests for development, 268
sites with 513 323 requests held out). The development half may be read and tuned on to
reduce these false positives; the hold-out half is only ever measured
(`HALF=holdout scripts/bench_openappsec.sh`), and later results on this page are judged by
it. The attack set stayed hold-out as a whole until 2026-12-09, when it was split in two
the same way, request by request (`tools/eval/openappsec/split_attacks.py`; see the last
results below).

### After the false-positive work of 2026-12-04

Tuned on the development half only; the hold-out half and the attack set were measured once,
afterwards, through the gateway (`[waf] paranoia = 1`, everything else as above).

| | before | after |
|---|---|---|
| Development half, legitimate requests blocked | 18 748 of 515 194 (3.64 %) | 4 635 (0.90 %), by `oa_replay` |
| **Hold-out half, legitimate requests blocked** | 13 285 of 497 064 (2.67 %), the whole set minus the development half | **2 538 of 497 064 (0.51 %)** |
| Attacks blocked | 61 606 of 73 924 (83.34 %) | 61 628 (83.37 %) |
| GoTestWAF | 70.15, 537 of 671, 141 of 141 legitimate passed | the same |
| Hold-out attack lists (SecLists, fuzzdb) | 9 795 of 10 173 (96.3 %) | 9 806 (96.4 %) |

What changed, each with an attack test that still blocks and a benign test of the recorded
shape:

- Shell: a command starts only where a shell's grammar starts one, its word and arguments
  are made of what a shell reads as such, and a bare or one- or two-letter command counts
  only where it would run (GraphQL documents, bot-sensor strings, stack traces, delimited
  beacons: command injection 5 919 to 751 on the development half).
- SQL: the JSON has-key operator needs a JSON document or path on its left, a numeric
  breakout a condition after `or` / `||`, a string breakout something that goes on as SQL
  (3 468 to 830).
- Session fixation is flagged on navigations, not on a page's script or subresource
  requests (3 874 to 137). Given up: an application that adopts a session id from a
  parameter and sets its cookie `SameSite=None`, attacked through a subresource.
- SSRF: an internal address and port alone (`10.1.2.3:443`, as browsers report in Network
  Error Logging) counts from paranoia 2; URL parser confusion needs a host after the user
  part, not JSON-LD around a URL (2 078 to 72).
- `javascript:void(0)` is no script call; a GraphQL variable `$where` is not Mongo's; a
  restricted file in a path is a whole name.

Left, on the development half: Java serialised objects in one site's cookie (1 659, real
serialisation streams), SQL indicators on analytics text and query languages in parameters
(830), shell indicators on bot-sensor strings (751), bodies over `inspect_body_bytes`
(about 345), HTML in rich-text fields. The stage-1 target of docs/ROADMAP.md is below 0.5 %
on the hold-out half: 0.51 % is not there yet (met on 2026-12-05, below).

### After `fb3b294` (2026-12-05)

One more narrowing on the development half (`quote_tautology`: `or` / `and` as whole words,
SQL operands around arithmetic), then the hold-out half and the attack set measured again
through the gateway (`[waf] paranoia = 1`, at `a218562`, the same WAF code):

| | 2026-12-04 | 2026-12-05 |
|---|---|---|
| Development half, legitimate requests blocked (`oa_replay`) | 4 635 (0.90 %) | 4 392 of 515 194 (0.85 %) |
| **Hold-out half, legitimate requests blocked** | 2 538 of 497 064 (0.51 %) | **2 360 of 497 064 (0.475 %)** |
| Attacks blocked | 61 628 of 73 924 (83.37 %) | 61 628 (83.37 %) |

The stage-1 target of [ROADMAP.md](ROADMAP.md), below 0.5 % on the hold-out half with the
attacks blocked no lower than 83 %, is met. Largest causes left on the hold-out half (decision
log, strongest finding): bodies over `inspect_body_bytes` (405), `shell_chained_command` (398),
`quote_comment` (263), `html_breakout` (203), `restricted_file` (185), `body_charset` (152).

Reproduce: `HALF=holdout PARANOIA=1 scripts/bench_openappsec.sh`.

### After the WAF work of 2026-12-09

File inclusion, command injection and XSS, each worked on the development data only
(PayloadsAllTheThings, the OWASP CRS regression tests and the development half of the
legitimate set), then measured once on data none of it was tuned on. All figures by
`oa_replay` at paranoia 1, `ba95067` (before) and `602e9d7` (after), on macOS:

| | Before | After |
|---|---|---|
| **Attacks blocked** (all 73 924, never tuned on) | 61 628 (83.37 %) | **63 208 (85.50 %)** |
| **Hold-out half, legitimate requests blocked** | 2 197 of 497 064 (0.442 %) | **2 171 (0.437 %)** |
| Development half, legitimate requests blocked | 4 252 of 515 194 (0.825 %) | 4 194 (0.814 %), none newly blocked |

On the attack set `oa_replay` gives the running gateway's own count before the change
(61 628, the bold figure of 2026-12-05), so the two agree there; the after figures have not
yet been taken through the running gateway (`scripts/bench_openappsec.sh` needs Linux for
its `--network host` container). The hold-out figure before is lower than 2026-12-05's
0.475 % because of the commits between `a218562` and `ba95067`.

Our own sets (`scripts/eval_gates.sh`, 35 of 35 gates): development file inclusion
66.05 % to 81.76 %, command injection 63.43 % to 76.85 %, XSS 58.39 % to 59.70 %, all
development attacks 83.43 % to 87.58 %; CRS 930 79.10 to 80.60, 931 29.73 to 43.24, 932
60.15 to 60.40, 933 46.79 to 49.24, 941 64.11 to 64.59, CRS negatives unchanged. The
hold-out lists (SecLists, fuzzdb) barely moved: 9 806 to 9 809 of 10 173 (command
injection 99.2 % to 99.3 %, file inclusion 84.0 % and XSS 89.3 % unchanged), so most of the
development gain is in shapes those lists don't hold. Inspection time (`inspect_bench`)
unchanged within 0.6 %.

Reproduce: `cargo run --release -p pattern-guard-redteam --bin oa_replay --
tools/eval/data/openappsec/datasets/Malicious` (and `datasets-holdout/Legitimate`, made by
`tools/eval/openappsec/split.py`).

### After the path traversal work of 2026-12-09

Java serialized objects read by their grammar, fewer false positives on inline SVG and page
markup, and path traversal rebuilt from the grammar of path resolution, each worked on the
development data only, then measured once on data none of it was tuned on. All figures by
`oa_replay` at paranoia 1, `602e9d7` (before, the section above) and `cec387c` (after), on
macOS:

| | Before | After |
|---|---|---|
| **Attacks blocked** (all 73 924, never tuned on) | 63 208 (85.50 %) | **65 238 (88.25 %)** |
| **Hold-out half, legitimate requests blocked** | 2 171 of 497 064 (0.437 %) | **2 109 (0.424 %)** |
| Development half, legitimate requests blocked | 4 194 of 515 194 (0.814 %) | 2 504 (0.486 %), none newly blocked |

Most of the development-half drop is one site's own Java session cookie (1 659 requests),
which the stream parser now reads as harmless. The 2 030 more attacks blocked come from the
three changes together, not measured one by one; path traversal, the set's largest miss
(58 % on 2026-12-02), is the one the work aimed at, with a generator that never saw the set. The stage-3 target of [ROADMAP.md](ROADMAP.md),
above 90 %, is 1.75 points away. Not yet taken through the running gateway
(`scripts/bench_openappsec.sh` needs Linux).

Our own sets (`scripts/eval_gates.sh`, 35 of 35 gates): CRS 930 80.60 to 82.09, all CRS
attacks 67.53 to 67.56, at paranoia level 1 76.85 to 76.90, CRS 944 (Java) 88.28
unchanged, CRS negatives unchanged; development XSS 59.70 % to 59.54 % (one Internet
Explorer data-binding line), file inclusion 81.76 % and traversal 99.93 % unchanged. The
hold-out lists: 9 809 to 9 826 of 10 173 (file inclusion 84.0 % to 85.5 %, XSS 89.3 % to
90.2 %, command injection 99.3 % unchanged). Inspection time (`inspect_bench`, the change's
own alternated runs): a 64 KiB random form body 17.2 to 18.6 ms, an 8 KiB value 592 to
603 µs.

**Then the body limit** (`inspect_body_bytes` 64 to 128 KiB for parameters, text file content
kept at 64 KiB by the new `inspect_file_bytes`; `7dad4f6`), same tool and settings:

| | Before | After |
|---|---|---|
| **Attacks blocked** (all 73 924, never tuned on) | 65 238 (88.25 %) | **65 238 (88.25 %)** |
| **Hold-out half, legitimate requests blocked** | 2 109 of 497 064 (0.424 %) | **1 854 (0.373 %)** |
| Development half, legitimate requests blocked | 2 504 (0.486 %) | 2 299 (0.446 %), none newly blocked |

The 205 development requests no longer blocked were all `inspection_limit` blocks of JSON and
form bodies between 64 and 128 KiB; 146 such blocks remain, for bodies over 128 KiB. One
128 KiB limit for files too would have blocked 32 uploads it never blocked before (binary
content read as text), hence the separate budget. All six gate metrics files are identical
(the evaluation tools use the library's own 64 KiB defaults).

**Then three detection changes, measured one at a time** (`12ab555` file targets, `9b0e4a0`
Log4j lookups and Shellshock, `81577c0` the shell analyser's false positives), same tool and
settings:

| | Before | File targets | Log4j, Shellshock | Shell analyser |
|---|---|---|---|---|
| **Attacks blocked** (all 73 924) | 65 238 (88.25 %) | 65 308 | 65 330 | **65 332 (88.38 %)** |
| **Hold-out half, legitimate requests blocked** | 1 854 (0.373 %) | 1 855 | 1 855 | **1 468 (0.295 %)** |
| Development half, legitimate requests blocked | 2 299 (0.446 %) | 2 299 | 2 299 | 1 692 (0.328 %), none newly blocked |

The file-target and Log4j work had generator tests go from 95 % and 75 % to about 100 %,
and moved the attack set by 92 attacks: its misses were elsewhere. Reading where they are
(totals per file of the set): path traversal 8 208 of the 8 594 attacks still missed, then
XSS 213, SQL injection 82, command injection 78. So the attack set was split like the
legitimate set (`tools/eval/openappsec/split_attacks.py`, request by request): a
development half of 37 049 attacks (32 722 blocked, 88.32 %) that may be read and tuned on,
and a hold-out half of 36 875 (32 610 blocked, **88.43 %**) that is only measured; the
stage-3 target is judged on the hold-out half from now on. On the development half, 3 034
of the 4 131 path traversal misses score nothing: their targets are plain (`etc/passwd`,
`boot.ini`) and the dots and separators are encoded the way old IIS and permissive
decoders read them (IIS's sloppy hex, 5- and 6-byte overlong UTF-8, `%u` forms), which the
decoder does not undo yet. 230 of them carry a NUL byte in the request target, which
the gateway refuses with 400 before the WAF and the benchmark counts as passed.

**Then the decoder** (`2ccbec0` to `a0326b6`: the IIS 4/5 decoder modelled, overlong UTF-8 of
five and six bytes, `%uF025` and `%uEFC8` as separators inside a path, look-alikes folded in
every reading of a path), worked on the development half only, same tool and settings:

| | Before (`4572015`) | After (`a0326b6`) |
|---|---|---|
| **Attacks blocked, hold-out half** (36 875, never read) | 32 610 (88.43 %) | **36 123 (97.96 %)** |
| Attacks blocked, development half (37 049) | 32 722 (88.32 %) | 36 253 (97.85 %) |
| **Hold-out half, legitimate requests blocked** | 1 468 of 497 064 (0.295 %) | **1 468 (0.295 %)** |
| Development half, legitimate requests blocked | 1 692 (0.328 %) | 1 692 (0.328 %), none newly blocked |

The gain carried over whole: the development half rose 9.5 points and the hold-out half 9.5.
The halves are one set split request by request, so this shows the change does not depend
on the requests it was tuned on, not that it reaches attacks written by another tool. That
is what the hold-out lists measure: 9 830 of 10 173 (9 826 after the path traversal work;
file inclusion 85.8 %). All 73 924 attacks: 72 376 blocked (97.91 %). Still passed on the
hold-out half: 752 attacks, 205 of them refused with 400 for a NUL byte in the request
target. The stage-3 attack target (above 90 %) is met on `oa_replay`; GoTestWAF (70.15,
above 80 needed) and the run through the gateway (`scripts/bench_openappsec.sh`, Linux) are
not rerun yet (GoTestWAF was, on 2026-12-10: [below](#gotestwaf-wallarm-mit-2026-12-10)).

**Then false positives, halved** (2026-12-10, two rounds), worked on the development half
only, same tool and settings:

| | Before (`a0326b6`) | Round 1 (`b95fe9b`) | Round 2 (`9ca332b`) |
|---|---|---|---|
| **Hold-out half, legitimate requests blocked** | 1 468 of 497 064 (0.295 %) | 1 055 (0.212 %) | **706 (0.142 %)** |
| Development half, legitimate requests blocked | 1 692 of 515 194 (0.328 %) | 991 (0.192 %) | 734 (0.142 %), none newly blocked |
| **Attacks blocked, hold-out half** (36 875, never read) | 36 123 (97.96 %) | 36 123 | **36 123 (97.96 %)** |
| Attacks blocked, development half (37 049) | 36 253 (97.85 %) | 36 253 | 36 253, none newly passed |

Round 1, three changes sharing no request (CHANGELOG): random text read as SQL (−364 on the
development half), session ids and CSP reports (−197), `config.json` / `package.json` in a
path (−140); it also holds the `.call` fix, which moved neither development half. Round 2:
random text read as shell, PHP, Perl or event handlers (−175); a content coding in the
charset slot, and restricted and OS-file names inside longer names or web URLs (−82). In
all the hold-out half fell 52 %, the development half 57 %: the milestone set that day,
half of 0.295 % (745 or fewer), is met. Dropped: reading a non-text body by its runs of
text (−167, but 2 newly blocked and payloads under 16 characters between binary bytes
unseen), and short server tags in uploads (no gain without an opening a crafted file uses).

`oa_replay` (`cargo run --release -p pattern-guard-redteam --bin oa_replay -- <dataset dir>`)
replays the recorded requests through the gateway's own WAF path offline, in about two
minutes; on the development half it gives the gateway's count exactly (18 748). It is our
tool: the figures in bold above come from the project's client through the running gateway.

Reproduce: `scripts/bench_openappsec.sh` (about an hour per paranoia level; needs 23 GB).
Summaries: `tools/eval/openappsec/results/`.

## OWASP CRS regression tests through go-ftw (OWASP CRS, Apache-2.0), 2026-12-10

| | |
|---|---|
| Tool | go-ftw v2.3.0, the CRS project's runner, at the version the pinned CRS commit's own CI uses, cloud mode; its macOS arm64 build on an M1 Max (2026-12-02: Linux x86-64) |
| Tests | CRS `tests/regression/tests` at `2de4afca`, request rules 913–944 at paranoia level 1: 2 989 run (2 325 attacks, 644 negatives, 20 status-only) |
| Gateway | `mode = "prevent"`, WAF at its defaults, every per-client layer off (`tools/eval/goftw/gateway.toml`) |
| **Passed** | **2 277 of 2 989 (76.2 %)** at `b9c9032`; 2 188 on 2026-12-02 |
| Attacks blocked (403) | 1 691 of 2 325 (72.7 %); 1 601 (68.9 %) on 2026-12-02 |
| Negatives let through | 571 of 644 (88.7 %); 572 on 2026-12-02 |
| Control, no gateway | 644 passed (the negatives only) |

| Family | Attacks blocked | Negatives let through |
|---|---|---|
| 913 scanner detection | 9 / 9 | 3 / 3 |
| 920 protocol enforcement | 41 / 148 | 135 / 140 |
| 921 protocol attack | 28 / 59 | 27 / 28 |
| 922 multipart | 27 / 27 | 17 / 20 |
| 930 LFI | 44 / 57 | 13 / 15 |
| 931 RFI | 6 / 14 | 2 / 2 |
| 932 RCE | 302 / 452 | 162 / 189 |
| 933 PHP | 145 / 276 | 89 / 90 |
| 934 generic | 74 / 124 | 15 / 19 |
| 941 XSS | 124 / 188 | 52 / 54 |
| 942 SQLi | 247 / 324 | 47 / 51 |
| 943 session fixation | 40 / 43 | 5 / 5 |
| 944 Java | 604 / 604 | **4 / 28** |

**Found by the 2026-12-02 run:** the gateway left out of WAF inspection any request header whose
value held a byte outside visible ASCII, so one such byte hid a whole `Cookie` or
`User-Agent` (CRS test 941110-8). Fixed; the test passes now.

What makes the number unfair: the CRS tests are development data for this WAF (an outside
runner, not unseen data). go-ftw's cloud mode as shipped checks only the 29 stages that
declare a status and would pass 2 982 of 2 989 unchecked; we give every other stage the
status cloud mode expects through go-ftw's platform overrides, and go-ftw still judges. A
CRS negative only asserts that one CRS rule stays silent: it is not guaranteed benign (24
of the 28 Java negatives). Refusals other than 403 count as failures (33 attacks, 5
negatives: the HTTP parser's 400 for a raw `<` or `{` in the target, `[protocol]` for
`%00`). The upstream is a stub: no response-side tests.

Reproduce: `scripts/bench_goftw.sh`.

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
