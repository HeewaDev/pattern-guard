# Benchmarks run by someone else's tool

Our own evaluations are in [FEATURES.md](FEATURES.md) §3 and [ML.md](ML.md). These pages hold
results from tools and data we did not write. They are published whatever they say; each
page has the full history, what makes the number unfair in either direction, and the
command that reproduces it.

| Tool | Latest result | Page |
|---|---|---|
| open-appsec WAF Comparison Project: about a million legitimate requests recorded on 185 real sites, and 73 924 attacks | Through the running gateway, the project's own client, 2026-12-05: **0.475 %** of the legitimate hold-out half blocked, 83.37 % of the attacks. Our offline replay (`oa_replay`), 2026-12-10: **0.142 %** of the legitimate hold-out half blocked, 97.96 % of the hold-out attacks | [open-appsec](benchmarks/openappsec.md) |
| GoTestWAF (Wallarm) | 2026-12-10: **96.60 of 100 (A)**; 70.57 earlier that day, before a fix written from its misses | [GoTestWAF](benchmarks/gotestwaf.md) |
| OWASP CRS regression tests through go-ftw | 2026-12-10: **2 277 of 2 989 passed (76.2 %)**; attacks 72.7 % blocked, negatives 88.7 % let through | [go-ftw](benchmarks/goftw.md) |
| slowhttptest | 2026-12-01: slowloris and slow body withstood; slow read cut after 59 s since the fixes; a probe from another address answered within 1 s throughout | [slowhttptest](benchmarks/slowhttp.md) |
