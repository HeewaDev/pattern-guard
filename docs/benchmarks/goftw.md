# OWASP CRS regression tests through go-ftw (OWASP CRS, Apache-2.0), 2026-12-10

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
