# slowhttptest (Apache-2.0), 2026-12-01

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
