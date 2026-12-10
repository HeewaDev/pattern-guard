# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **The open-appsec attack set has a development and a hold-out half**
  (`tools/eval/openappsec/split_attacks.py`, request by request by a hash: 37 049 and
  36 875). Path traversal was 95 % of the attacks still missed, while our own development
  list of path traversal is caught at 99.93 %, so it no longer showed the gap. The development half
  may be read and tuned on; the hold-out half is only measured, and the stage-3 target is
  judged on it. At the split both halves stood at 88.3 % and 88.4 %.
- **What `[waf] inspect_body_bytes` costs, measured** (`cargo bench -p pattern-guard-waf
  --bench body_size_bench`, 64 to 512 KiB): the worst case, random text in one JSON string,
  takes about 31 ms per 64 KiB on an M1 Max, linear in the size (a form 18 ms, prose
  4.5 ms); the heap stays under 3 MiB. A gateway test checks that a payload padded past
  the limit is blocked at every size from 64 to 512 KiB.
- **No file over 500 lines** (`scripts/check_file_lines.sh`, run in CI): the files over the
  limit when the rule came in are listed with their size in
  `scripts/file-lines-allowlist.txt` and may only shrink; the target layout of each crate
  is in [docs/architecture/layout.md](docs/architecture/layout.md). Sixty files were over it
  that morning; by the evening the list is empty. The last two were `proxy::handle`, now glue
  over `proxy/pipeline/` (`decide`: the layers' evidence, then one raise per layer in
  tie-break order), `enforce.rs` and `settle.rs`, with the same tests, byte-identical gate
  metrics and the same decisions on the development half of real traffic; and the gateway
  reference, now the folder [docs/gateway/](docs/gateway/README.md) (`docs/GATEWAY.md`
  points there).
- **Refusals before inspection show in the metrics:** `pattern_guard_requests_rejected_total`
  gains `reason="bad_request"` (a request the HTTP/1.1 parser refuses with 400, 414 or 431:
  a raw `<` or `>` in the target, a broken header line) and `reason="bad_body"` (a 400 for
  a body whose HTTP/1.1 framing broke). Which requests are refused is unchanged, and they
  are still not in the decision log, because there is no parsed request. A client gone
  mid-body is not counted. Tested by us only.
- **HTTP/2 keep-alive pings (`[tls]`):** an HTTP/2 connection without a new request for
  `limits.header_read_timeout_secs` is pinged, and closed if the answer doesn't come within
  `limits.write_timeout_secs` (no pings with 0). A live browser keeps its idle connection;
  a client that is gone, or stuck in an unfinished header block, is closed. No new key.
  Tested by us only, with our own clients on localhost: not with a real browser, and not on
  a slow link, where a ping queued behind a large backlog could arrive late.
- **Two more benchmarks by tools and data we did not write** (`docs/BENCHMARKS.md`). The
  open-appsec WAF Comparison Project, judged by its own code on its 1 040 242 recorded
  legitimate requests and 73 924 attacks: at the default paranoia the WAF blocks **3.17 %
  of the legitimate requests** (bot-sensor strings and GraphQL queries in JSON, parameters
  named `sessionid`, private addresses in telemetry, analytics cookies) and 83.3 % of the
  attacks (path traversal 58 %), balanced accuracy 90.09; at paranoia 2 it blocks 41.4 % of
  the legitimate requests. GoTestWAF's 141 legitimate requests had shown none of this. The
  OWASP CRS regression tests through go-ftw v2.3.0: 2 188 of 2 989 passed. Reproduce with
  `scripts/bench_openappsec.sh` and `scripts/bench_goftw.sh`.
- **Slow-read protection** (`limits.write_timeout_secs`, gateway, default 60, 0 = never): a
  client that takes none of the bytes waiting for it for that long is disconnected
  (`pattern_guard_requests_rejected_total{reason="write_timeout"}`). It is about progress,
  not a deadline, like nginx's `send_timeout`: a slow download that keeps moving is never
  cut, and an idle keep-alive connection or WebSocket tunnel is never waiting on a write.
  slowhttptest -X, 1 000 connections from 250 addresses on localhost: held for the whole
  90 s run before, 59 s after (memory while held unchanged, about 0.8 MiB each). Not yet
  measured on live traffic.
- **Slowloris shows in the metrics:** `pattern_guard_requests_rejected_total{reason=
  "header_timeout"}` counts connections the header timeout closed with part of a head.
  Idle keep-alive connections and connections that never sent a byte are closed by the same
  timeout and not counted. slowhttptest -H from 250 addresses: 0 before, 1 000 after.
- **Slow-connection benchmark** (`tools/eval/slowhttp/run.sh`, `docs/BENCHMARKS.md`):
  slowhttptest 1.8.2 against the release gateway at default limits, with memory, file
  descriptors and availability from another address sampled.
- **WAF: CRLF, mail and LDAP injection and scanner classes**, for the five weakest sets of
  the GoTestWAF run. Four new `AttackClass` names (logged and used as metric labels; none
  renamed):
  - `crlf_injection`: a line break (CR, LF, or a character servers writing headers as
    Latin-1 truncate to one) followed by a header only a server sends, a status or request
    line, or `Location:` / `Refresh:` / `Content-Type:` with a value of its form
    (`/x%0d%0aSet-Cookie:a=1`).
  - `mail_injection`: SMTP, IMAP and POP3 commands (`RCPT TO:<…>`, `A1 FETCH 1:*`) or mail
    headers (`Bcc: …`) appended after a line break.
  - `ldap_injection`: an LDAP filter breakout (`admin)(|(uid=*`), a filter glued to a value,
    assertions on password attributes. A complete, valid filter, as directory admin
    consoles send it, is logged, not blocked (as in OWASP CRS 921200).
  - `scanner`: a scanner's own name in the User-Agent (sqlmap, Nuclei, ffuf, OpenVAS, Nessus,
    Nikto, … after CRS 913100) and an interactsh / Burp Collaborator callback host in any
    value. HTTP libraries (curl, Wget, python-requests, okhttp, Dart, Go, Apache HttpClient)
    are not scanners.
  Lines and filters are recognised by their protocol's grammar; in bodies and JSON strings
  a protocol line counts only in an injection's shape, so e-mails, pasted headers and
  documentation stay below `block_score`. A security team's own scanner, or an application
  that takes LDAP filters on purpose, needs a `[[waf.exclusions]]` entry with
  `classes = ["scanner"]` or `["ldap_injection"]`.
- **WAF: NoSQL injection in JavaScript syntax**: query operators as unquoted or
  single-quoted keys (`{ $ne: 1 }`), Mongo shell writes (`db.x.insert({…})`,
  `db.dropDatabase()`) and loops that wait on the clock. Analytics keys (`$set`) and JSON
  Schema's `$ref` are not operators.
- GoTestWAF rerun: 66.39 → 70.15 of 100 (grade D → C-), 438 → 537 of 671 attacks blocked,
  141 of 141 legitimate requests passed before and after. Its crlf, LDAP, mail, NoSQL and
  scanner user-agent sets are development data from now on. On the live deployment's own
  traffic (7 772 allowed requests: 18 user agents, 481 paths, 19 query values) the new
  rules block nothing. WAF inspection is 2 to 8 % slower (`inspect_bench`).
- **Layers that only watch in prevent mode** (`detect_layers`, gateway): with
  `mode = "prevent"`, the listed layers decide as before and nothing they decide is
  enforced, so prevent mode can be earned layer by layer (live findings A-1 to A-3: enforce
  the WAF and keep the behavioural engine watching). A decision only a watched layer would
  make is forwarded and logged as detect mode logs it (`"enforced": false`,
  `"mode": "detect"`, counted in `pattern_guard_would_mitigate_total`). Next to an enforced
  decision it is noted: `detect_layers: behaviour would block`. Watched blocks ban no one:
  they count, apart from enforced blocks, towards the ban they would make
  (`would ban for <n>s`), and nothing reaches `/bans` or `[crowdsec] push`. A watched
  `data_leak` passes the answer on. `trap`, `reputation`, `exploit`, `session`, `crawler`
  and `api` can't be listed; the error says why. Ignored in detect mode, reloadable. No log
  field, layer or metric is new. Tested by us only (unit and end-to-end), not yet on live
  traffic.
- **A first benchmark by someone else's tool** (`docs/BENCHMARKS.md`): GoTestWAF v0.5.8
  scores the WAF 66.39 of 100 (grade D): 438 of 671 attacks blocked, 141 of 141
  legitimate requests passed. Weakest: CRLF, LDAP and mail injection (no class for them),
  scanner user agents, NoSQL. The setup and the reports are in `tools/eval/gotestwaf/`.
- **Live findings** (`docs/LIVE-FINDINGS.md`): every review of a real deployment, with
  counts and each wrong decision's cause and status. The first review (a production API in
  detect mode, 22 hours, 14 357 requests) found 5 wrong would-be decisions out of 112, all
  from the behavioural engine on clients that are not browsers (a supplier's webhook, a
  mobile app). They are open.
- **Client kinds per route** (`[clients]`, gateway): `default` (`browser`, `app` or
  `server`) and `[[clients.routes]]` with `path` / `path_regex`, `methods` and `kind`, in
  file order, at most 256, reloaded with the config. An `app` or `server` entry must match
  the raw and the canonical path, so no encoding moves a request onto it. On an `app` or
  `server` route the behavioural engine's unsure verdict (`Challenge`) is never served (an
  app or a server can't solve the proof-of-work) and never blocks: the request is
  forwarded and logged with the reason `unsure:not-challenged (<kind> route)` (action
  `allow`, layer `behaviour`), counted as `pattern_guard_requests_total{action="warn"}`.
  Without `[clients]` every route is a browser route. Answers live finding A-3.
- **Quiet-API evaluation** (`cargo run --release -p pattern-guard-eval --bin
  quiet_api_eval`, simulator `tools/eval/src/sim/quiet_api.rs`): a second simulated site,
  built from that deployment, so the simulator can show this class of fault. A mobile app
  whose installs share one user agent, supplier webhooks that only `POST`, staff browsers
  and a health probe, a request every ~6 s with quiet nights, first alone and then with a
  secrets scanner, credential stuffing and a slow scraper. Per seed and client class it
  reports the requests delayed, challenged and blocked, and why legitimate ones were
  stopped. Tested by us only, current engine, seeds 1–5: 58.7 % of webhooks stopped
  (every first contact, 40 of 42 challenged with the live reasons, 20 at exactly the live
  risk 0.937), 0.45 %
  of app requests (5.07 % between 00:00 and 06:00, 0.08 % between 12:00 and 18:00; 1.18 %
  with stuffing that uses the app's user agent), no browser or probe request; 99.6 % of
  attack requests. It stops ~105 legitimate requests a day where the live log had 5 in
  22 hours, so its rates still need calibrating on live traffic ([ML.md](docs/ML.md)
  section 5). Not gated. `realworld_eval`'s output and every gate are unchanged.

### Changed

- **False positives on recorded real traffic halved, second round** (WAF): the hold-out half
  1 055 → 706 of 497 064 legitimate requests blocked (0.212 % → 0.142 %; 1 468, 0.295 %,
  before the first round), development half 991 → 734, none newly blocked; attacks
  unchanged (hold-out 36 123 of 36 875, 97.96 %), the 35 gates at the same values.
  - **Random text read as shell, PHP, Perl or event handlers** (`noise.rs`, shared by
    every analyser now; `inspect/score/noise.rs`, `markup/events.rs`): in random text,
    `$(`, backticks, `;`-chains, `<?`, `@{[` and `on…=` count only beside a word of their
    language: a command an injection runs (a system path, a probe such as `id`, a
    dangerous command, a downloader), a PHP keyword, function or superglobal, a Perl call,
    an event handler browsers run. A payload padded with noise keeps its words and still
    blocks. `quote_tautology`'s word form needs an operand after `or`. Development half
    −175.
  - **A content coding in the charset slot** (`text/plain; charset=gzip+enc`) is no
    charset: the body is read as servers read it by default. Two different charsets in one
    Content-Type are now flagged (servers that take the first and the last disagree).
    **Restricted and OS-file names**: a dot-name continued inside a longer name
    (`x.ideas.js`) and a site's own `/sys/` directory are not restricted files; an OS-file
    name glued to the end of a longer name (`/img/browserconfig.xml`, in a value without
    `..`) or in the path of an `http(s)` URL without a climb, query or `%` is not that file.
    Development half −82.
- **False positives on recorded real traffic down by 28 % on the hold-out half** (WAF):
  1 468 → 1 055 of 497 064 legitimate requests blocked (0.295 % → 0.212 %); development half
  1 692 → 991 (0.328 % → 0.192 %), none newly blocked. Attacks blocked unchanged on both
  halves (hold-out 36 123 of 36 875, 97.96 %), the 35 gates at the same values. Three
  changes, which share no request, each with attack tests that still block:
  - **Random text** (`sql/noise.rs`): bot-manager sensor strings, random tokens and
    compressed bodies sent as text spell SQL punctuation after a quote by chance (`"#`,
    `'*y[q#`). In a value of 128 bytes or more whose 64-character stretches mostly hold 9 or
    more different symbols, a quote's breakout counts only if what follows carries SQL (a
    SQL word, a comparison of literals, `'|col--`) or it closes a plain value (under 256
    characters, at most 4 kinds of symbol: a login, an email address), and the indicators
    that read only punctuation count only beside such a breakout. Development half −364.
  - **Session-id parameters** (`inspect/session.rs`): not counted when the browser marks
    the request `Sec-Fetch-Site` `same-origin` or `same-site`; a generic name (`sessionid`,
    `session_id`) in a frame another site embeds (payment, chat and fraud-check widgets)
    scores 5, logged, unless a cookie of that name comes with it; `;jsessionid=` path
    parameters are read, with another site's Referer. A Referer whose host only ended like
    the Host (`othershop.example` for `shop.example`) counted as this site: a bypass, now
    closed. **CSP violation reports** (`inspect/reports.rs`): in a body that is such a
    report and nothing else, an internal address counts 4 at paranoia 1. Development half
    −197.
  - **`config.json` and `package.json` in a path** (`lexicon.rs`): data files that pages
    fetch, restricted only at the web root, behind a climb or after a drive letter
    (`/c:\inetpub\config.json`); every other name of the CRS list counts in any
    directory. Development half −140.

  The hold-out half fell less than the development half (28 % against 41 %): part of what
  was fixed is particular to the development half's sites
  ([docs/benchmarks](docs/benchmarks/openappsec.md#after-the-path-traversal-work-of-2026-12-09)).
- **JavaScript calls through `.call`, `.apply` and `.bind` count as calls** (WAF). Four XSS
  indicators (`js_string_breakout`, `js_exec_call`, `js_statement_breakout`,
  `js_call_value`) let `alert.call(null, 1)`, `confirm.apply(null, [1])` or
  `prompt.bind(null)(1)` through, though JavaScript runs them as `alert(1)`. Found by
  GoTestWAF, whose six API misses were all of this shape: 70.57 → 96.60 of 100 (grade C- →
  A), application attacks 82.3 % → 86.4 %, API 6 → 12 of 12, legitimate requests 141 of 141
  passed before and after ([docs/benchmarks](docs/benchmarks/gotestwaf.md#gotestwaf-wallarm-mit-2026-12-10)).
  The fix was written from those misses, so the sets it came from are development data now.
  Nothing moved on our own data: both development halves of the open-appsec set 0 newly
  blocked and 0 no longer blocked, the 35 gates at the same values, the hold-out lists at
  9 830 of 10 173. Test: `calls_through_call_apply_and_bind_count_as_calls`.
- **Path traversal spelled the way old IIS decoders read it** (WAF). On the development
  half of the open-appsec attack set, 3 034 of the 4 131 path traversals let through scored
  nothing: their dots and separators were written for the IIS 4/5 decoder, which a strict
  decoder does not read that way. That decoder is now modelled (`crates/waf/src/decode/iis.rs`),
  not a list of its spellings: any letter is a hex digit worth its offset from `a` plus ten,
  low byte kept (`%c0%qf` is an overlong `/`), and a C0 or C1 lead takes any next byte
  (`%c1%1c` is `\`). This reading is made only where it can make a path, and only the
  traversal indicators and the OS-file lists read it, so a `%` before letters in text
  (`100%sure`, `%username%`) reads as before. Also: overlong UTF-8 of five and six bytes is
  read as the ASCII it encodes; `%uF025` and `%uEFC8` count as separators only where they
  join two parts of a path; look-alike dots and slashes are folded in every reading of a
  path. **The attack set's hold-out half: 88.43 % to 97.96 %** (32 610 to 36 123 of
  36 875), development half 88.32 % to 97.85 %, all 73 924 attacks 97.91 %. Legitimate
  requests: hold-out half 1 468 (0.295 %) and development half 1 692, unchanged, none newly
  blocked. A new test builds 4 000 climbs from that decoder's arithmetic: 53.8 % to 99.7 %
  blocked. Text with the same bytes is never blocked (Latin-1 `À` and `ø`, Symbol-font
  `%uF025`, `100%sure`, hex dumps). Development file inclusion 81.89 % to 83.75 %, all
  development attacks 87.90 % (88.48 % at paranoia 2), all CRS attacks 67.61 % (gates
  raised); the hold-out lists 9 830 of 10 173. Cost against the code before it, alternated
  runs: a typical `GET` +0.9 %, no case over +1.3 % (`inspect_bench`). Still let through:
  path traversals with a NUL byte in the request target, which the gateway refuses with 400
  before the WAF (255 on the development half; the benchmark counts them as passed).
- **Fewer false positives from the shell analyser** (WAF, behaviour change): a short command
  inside random text counts with arguments only if they name a system path; a command counts
  as a subshell's whole only when nothing else is in it; a two-letter command in the chain
  pattern only as the shell grammar reads it; a redirection written apart from its target
  only to a file with a directory or an extension; only a valid variable name before `=`
  makes an assignment; a command word alone after an assignment only if it is a probe. A
  substitution glued to the address or host a value starts with now counts. On the hold-out
  half of the open-appsec legitimate set 1 468 requests are blocked (0.295 %; 1 855 before),
  attacks 65 332 of 73 924 (65 330 before). Development half 2 299 to 1 692 blocked (command
  injection 764 to 140), none newly blocked. A new test builds command injection from the
  grammar of a spliced command line: 93.8 % to 97.0 % of 6 000 injections blocked (backticks
  51.7 % to 89.5 %), its generated look-alikes 140 to 22 of 3 000. CRS 932 60.40 % and
  development command injection 76.85 % unchanged; CRS negatives at paranoia 2 17.00 % to
  16.78 % (gate tightened). Typical requests within 3 % (`inspect_bench`). Left: random bot-sensor strings
  that happen to read as a command line (about 50 on the development half).
- **Log4j lookups are resolved as Log4j resolves them** (WAF): a bounded resolver
  (`crates/waf/src/lookup/`: depth 16, 4 096 lookups, 128 K characters) reads nested names,
  `:-` defaults, `lower`, `upper` and `date`, the `$${` escape and a padding of empty server
  properties (`${j${sys:sun.cpu.isalist}ndi:`); it replaces a one-level pattern. A Shellshock
  function import counts wherever a variable's value starts (a path segment, after `X=`,
  `env x='() {`). New tests from both grammars: Log4Shell 75.2 % to 100 % of 6 000,
  Shellshock 69.4 % to 100 % of 2 982, none of their look-alikes blocked. On the open-appsec
  attack set 65 308 to 65 330 blocked; hold-out legitimate half 1 855, unchanged; gates
  unchanged (the development lists' lookups were all caught already). Inspection time within
  3 % (alternated runs); text without a lookup Log4j would change skips the resolver.
- **File reads and inclusions whose target no list names** (WAF, behaviour change): a climb
  of two levels or more to a root directory (`../../etc/`), a hidden file or a
  configuration, key, log or backup file counts; so do a whole value that is a `file:` URL or
  a path through a drive's share, a `data:` URI whose content is PHP, a URL cut off with `?`,
  `??` or `#` in a file parameter, and a path from a root directory without its `/`
  (`etc/shadow`). On the open-appsec attack set 65 238 to 65 308 blocked; hold-out legitimate
  half 1 854 to 1 855. The test of file targets built from their grammar went from 95.1 % to
  99.9 % of climbs, 50.8 % to 100 % of absolute paths and 53.3 % to 100 % of remote
  inclusions; the gain on the outside set is small because its misses are encodings, not
  targets (see the attack set's halves above). CRS 931 43.24 % to 45.95 % (gate raised),
  development file inclusion 81.76 % to 81.89 % (gate raised); development half of the legitimate set
  unchanged, none newly blocked.
- **Bodies of parameters are inspected up to 128 KiB, file content on a budget of its
  own** (behaviour change). `[waf] inspect_body_bytes` now defaults to 131 072 (was
  65 536), the size ModSecurity's `SecRequestBodyNoFilesLimit` gives non-file data and the
  inspection limit of Azure Application Gateway's and Cloudflare Enterprise's WAFs; a body
  of parameters over it still gets `inspection_limit` (`flag_oversize`). New key
  `inspect_file_bytes` (default 65 536) bounds text file content (a body that is a file,
  or a multipart body's text files together), which is never flagged; binary files are
  still searched whole for server code. Both apply on reload. Raising one limit for both
  would have blocked uploads: on the development half, all 32 requests it newly blocked
  were file content (binary read as text). Measured by `oa_replay`: development half
  2 504 to 2 299 requests blocked, none newly blocked; **hold-out half 2 109 to 1 854
  (0.424 % to 0.373 %)**; attack set unchanged at 88.25 %. Cost: the worst case, random
  text in one JSON string, about 31 ms per 64 KiB, so about 62 ms per request at the
  default (`body_size_bench`); smaller requests unchanged. Set `inspect_body_bytes =
  65536` to keep the old limit.
- **More path traversal caught on data it was never tuned on** (WAF). On the open-appsec
  attack set 88.25 % of the 73 924 attacks are blocked at paranoia 1 (85.50 % before); on
  the hold-out half of its legitimate set 0.424 % of requests are blocked (0.437 % before);
  the hold-out attack lists 9 826 of 10 173 (9 809 before). These figures, by `oa_replay`
  and `eval_gates.sh`, include the Java and markup changes below
  ([benchmarks](docs/benchmarks/openappsec.md#after-the-path-traversal-work-of-2026-12-09)).
  - A path is read as a file API reads it: `\` as `/`, a run of separators as one
    (`/./etc/./passwd`, `\etc\passwd`, `/etc//passwd`).
  - Tomcat's `..;/` is a climb, also disguised; a climb that a filter stripping `../` once
    leaves behind counts (`....//`, `..././`); an OS file named in the URL path counts as a
    climb's target there; a file's NTFS stream (`index.php::$DATA`) is a path attack.
  - A new test builds path traversal from the grammar of path resolution (encodings,
    separators, filter bypasses, depth, targets, where it stands) rather than from lists:
    of 29 955 generated climbs that must block, 91.0 % were blocked before and 29 940
    (99.95 %) now; none of its benign look-alikes is blocked.
  Development data: CRS 930 80.60 % to 82.09 % (gate raised), file inclusion 81.76 % and
  traversal 99.93 % unchanged; development half of the legitimate set 2 504 requests
  blocked before and after, none newly blocked. Cost, alternated runs on one machine:
  a 64 KiB random form body 17.2 to 18.6 ms, an 8 KiB shell- or URL-like value 592 to
  603 µs (`inspect_bench`).
- **A Java serialized object is scored by the classes it names** (WAF, behaviour change).
  `java_serialized_object` scored 8 for any value with the signature of one (AC ED 00 05 in
  base64 or hex): one site's own session cookie made it the largest false-positive cause
  on the development half of the open-appsec legitimate set (1 659 of 4 194 blocked
  requests). Each stream is now decoded and parsed by the Java Object Serialization Stream
  Protocol's grammar (`crates/waf/src/java_serial.rs`): a class of a known gadget chain
  (Commons Collections, BeanComparator, TemplatesImpl, JNDI lookups, RMI references and
  others) or any dynamic proxy is `java_serialized_gadget`, 9, a block; a stream that
  parses whole and names only ordinary classes scores nothing at paranoia 1; a stream that
  cannot be read whole scores 8, as before. At paranoia 2 any serialized object scores 8,
  unparsed. Bounded in streams, size, depth, classes and handles. New fuzz target
  `waf_java_stream` in the nightly run. Development half 4 194 to 2 535 requests blocked,
  none newly blocked; CRS 944 88.28 %, unchanged. Not handled yet: gzip-wrapped streams
  and raw binary bodies with the magic. Tested by us only.
- **Fewer false positives on inline SVG and page markup** (WAF): `<svg><use
  xlink:href="#icon"/>`, `<font color="#f00">` and `<a href="#">` no longer score as SQL
  injection (`"#` read as a quote and a MySQL comment) or as a navigating attribute; a
  path and a fragment in an attribute's value end no query; a `<meta>` or `<link>` is a
  dangerous tag only when it sets something of the page (`http-equiv`, `charset`, a
  referrer policy, `rel="stylesheet"` or `import`), not for a description or a canonical
  link. A script URI counts as code wherever its script makes a call or an assignment
  (`javascript://%0aalert(1)`). Development half 4 194 to 4 163 blocked on its own, none
  newly blocked; development XSS 59.70 % to 59.54 % (one Internet Explorer data-binding
  line that only the SQL reading caught); CRS 941 64.59 %, unchanged.
- **More file inclusion, command injection and XSS caught, with fewer false positives**
  (WAF). On the open-appsec attack set, which none of this work was tuned on, 85.50 % of
  the 73 924 attacks are blocked at paranoia 1 (83.37 % before); on the hold-out half of its
  legitimate set 0.437 % of requests are blocked (0.442 % before), both by `oa_replay`
  ([benchmarks](docs/benchmarks/openappsec.md#after-the-waf-work-of-2026-12-09)).
  - File inclusion: a traversal's depth counts through doubled separators and `./` steps
    (`/..//..//`, `/./.././../`); a lone overlong lead byte before a dot or slash
    (`..%c0%2f`) is read as a lenient decoder reads it; every PHP stream wrapper an include
    opens (`zip://`, `php://output`, `ssh2.exec://`, …); a whole value that Java opens as a
    jar entry or a `url:`-prefixed file (`java_url_wrapper`).
  - Command injection: a value that is one command line after a separator, or after one
    field-like word (`127.0.0.1%0aid`, `example.com&sleep 5`, `| dir`); a command's own
    arguments after a value's leading separator (`; net view`, `; sleep 5`); `dir` with a
    drive path and `reg` with a registry key.
  - XSS: a new reader of a value's markup as a browser's tokenizer reads it
    (`crates/waf/src/markup.rs`) finds event handlers the patterns missed (glued to a quoted
    value, after a `>` inside one, namespaced), an SVG animation that writes a handler, a
    `<base href>` to another host, a meta refresh to a URL, a frame of an HTML, SVG or XML
    document from a `data:` URI (base64 ones decoded), globals reached by a computed name
    (`top[…](1)`), and a value that ends a script statement and comments out the rest.
  - **Behaviour change:** in a request body (JSON, form, multipart, XML), a quote that
    ends an attribute of the value's own tag (`<p><img src="a.png"><br>`) is no longer
    `html_breakout` or `attribute_breakout_handler`; only a quote standing in text, outside
    every tag, is. Rich text with an image or video was blocked as XSS. URLs, cookies and
    headers are unchanged. Given up in bodies: a breakout quote hidden inside a tag of the
    attacker's own, followed by a tag with no script, handler or script URI.
  Development data (gated): file inclusion 66.05 % to 81.76 %, command injection 63.43 % to
  76.85 %, XSS 58.39 % to 59.70 %; development half of the legitimate set 4 252 to 4 194
  requests blocked, none newly blocked. The hold-out attack lists barely moved (9 806 to
  9 809 of 10 173). Tested by us only, apart from the open-appsec figures.
- **Far fewer false positives on recorded browsing** (WAF): on the hold-out half of the
  open-appsec legitimate set, 0.475 % of requests are blocked at paranoia 1 (2.67 % before),
  with the attack set, GoTestWAF and the hold-out attack lists unchanged or slightly up
  ([benchmarks](docs/benchmarks/openappsec.md#after-the-false-positive-work-of-2026-12-04)). Shell
  commands are read by a shell's grammar; SQL breakouts must go on as SQL; session fixation
  is flagged on navigations only; `javascript:void(0)`, a GraphQL `$where` variable, JSON-LD
  around a URL and a file name ending in a restricted one no longer count.
  **Behaviour change:** a bare internal address with a port (`10.1.2.3:443`, no scheme, no
  path) is `ssrf_internal_address` from `paranoia = 2`, no longer at 1.
- **`quote_tautology` reads `or` / `and` as words** (WAF): a closed string followed by
  `"order-…`, `'android-…` or `'oreal|…` is no longer `' or …`, and arithmetic after the
  logic operator counts between literals, numbers or quoted words (`' or ''-'`,
  `'||'inj'||'`) or with the operator last (`' or xyz-`), not between the bare fields of a
  delimited beacon (`"||cart|…`, `"||-|1700000000000|…`). Development half of the
  open-appsec legitimate set, `oa_replay`: 4 635 to 4 392 requests blocked (SQL injection
  830 to 571), none newly blocked. Given up: three OWASP CRS tests of paranoia-2 rules that
  matched for a wrong reason (`'2021-04-11'` read as a subtraction, `'5'orig…` as `or`,
  `' or-- -`). Tested by us only.
- **`javascript:void(0);` closed by its own quote runs nothing** (WAF): a click tracker's
  `"destination":"javascript:void(0);"` (a JSON string) or `href='javascript:void(0);'`
  ends at the quote that opened it, so `js_uri_call` no longer fires there, nor on
  `void('0')`. Script after the URI, or a quote that didn't open it (`void(0);'<b>…'`),
  still blocks. Development half of the open-appsec legitimate set, `oa_replay`: 4 392 to
  4 363 requests blocked (XSS 385 to 356), none newly blocked. Tested by us only.
- **A NUL in a JSON string counts where it cuts a path short** (WAF): `null_byte` (7) in a
  JSON value or key now needs a file name or path before the first NUL (`shell.php\0.jpg`,
  `../x\0`: at most 4 096 bytes, a `.`, `/` or `\`, no control characters, `<>"|;` or
  backtick), not binary data sent as a JSON string or a bot-manager sensor string with a
  `%00` by chance. Query, form, cookie and path values are unchanged. Development half of
  the open-appsec legitimate set, `oa_replay`: 4 363 to 4 300 requests blocked (path
  traversal 260 to 196), none newly blocked. Tested by us only.
- **An SVG of shapes alone is no dangerous tag** (WAF): `<svg` no longer counts as
  `dangerous_tag` when every tag in the value is an SVG drawing element (`path`, `rect`,
  `polygon`, `text`, `g`, gradients, clips, masks…) and nothing in it is an event handler,
  a loading attribute (`href`, `src`, `xlink:href`…), a CSS `url(` outside the document
  or another loading CSS function, a possible CSS escape, `expression(`, `@import` or a
  script URI: an icon in a data URI, a logo, an uploaded drawing. `a`, `image`, `use`,
  `foreignObject`, `script`, `style` and the animation elements keep it, as does any other
  dangerous tag beside the SVG. Development half of the open-appsec legitimate set,
  `oa_replay`: 4 300 to 4 263 requests blocked (XSS 356 to 319), none newly blocked.
  OWASP CRS negative test 933100-64 (an empty SVG) scores 0 instead of 4. Tested by us
  only.
- **A NUL inside binary data is no truncated path** (WAF): `null_byte` no longer counts
  when control characters come before the first NUL (a gzip body read as a form field's
  name, a cookie of raw bytes): no file an attacker wants has a control character in its
  name. A NUL after text, a name or a path counts in every location as before
  (`test1%00`, `/etc/passwd%00`). Development half of the open-appsec legitimate set,
  `oa_replay`: 4 263 to 4 252 requests blocked (path traversal 196 to 185), none newly
  blocked. Tested by us only.
- New indicators from the CRS SQL injection and RCE work (shell names split by quotes or
  built by expansions, Windows and PowerShell commands, Shellshock, fork bombs, SQL dialect
  and JSON operators), XML attribute values and text inspected as values, and
  `php_smarty_tag`. CRS regression tests: 60.9 % to 67.2 % of attacks.
- `oa_replay` (tools/redteam): the open-appsec legitimate requests through the gateway's WAF
  path offline. `proxy::payload` holds that path (no behaviour change).
- **A low open-file limit is warned about at start** (gateway): below 4 096 the start-up
  lines say how many requests at once exhaust it (a container without `ulimits: nofile`
  has 1 024). `deploy/docker/compose.yml` now sets 65 536, as the systemd unit did (live
  finding A-7).
- With `[response_inspection]`, the part of an answer read for inspection must arrive
  within `upstream_timeout_secs`, as the head must. What has arrived by then is scanned and
  passed on, and the rest streams. Before, an answer the upstream stalled in held its share
  of `limits.max_buffered_response_bytes`, and its client got nothing, for as long as the
  stall (tested by us only).
- `pattern_guard_requests_rejected_total` also counts connections closed by a limit
  (`write_timeout`, `header_timeout`). No existing name or label changed.
- **Gateway bans:** blocks that are not enforced (detect mode, `detect_layers`) are counted
  in a window of their own. After a reload from detect to prevent mode, the first real ban
  needs `threshold` enforced blocks.
- **Detect mode notes the ban it would make** (`[bans]`, live finding A-5). Before, the
  repeat-offender count ran only in prevent mode, so a detect-mode log showed a scanner's
  hundred would-be blocks and no ban, and a would-be ban of a real user could not be seen
  either. Now the `threshold`-th would-be block within `window_secs` carries the reason
  `would ban for <n>s`, with the same escalation, and further blocks count towards nothing
  while that ban would have lasted. Nothing is banned: no entry in `/bans`, nothing pushed
  to CrowdSec, and no effect on a real ban after a switch to prevent mode. Trap and decoy
  hits are unchanged (they record their ban in detect mode, as before).
- **The behavioural engine's unsure verdict no longer becomes a block when the challenge
  is disabled** (`[challenge] enabled = false`). Before, the gateway turned every
  challenge into a block; the engine's `Challenge` now becomes a delay on a browser route
  (the engine's `delay_secs`, at most `delay_max_secs`, reason `unsure:delayed (challenge
  disabled)`) and a logged forward on an app or server route. Deployments with the
  challenge disabled will see fewer `behaviour` blocks (and would-be blocks in detect mode)
  and more delays; a bot whose evidence is only shared (fresh rotating addresses) now gets
  through after the delay instead of being blocked. A challenge an operator configured (a
  `challenge` rule, `access.challenge`, `[geo]`, a rate limit, an operation, reputation, a
  fake crawler, `[bola]`) still becomes a block, and every block, the engine's own
  included, is unchanged. With the challenge enabled, browser routes behave as before. No
  config change is needed; no log field, layer value or metric was added.
- **Behavioural engine: routes that other servers call** (`Event::server_to_server()`). A
  webhook's or a payment callback's caller never reads a page first, so on a route marked
  this way a write before any read (`cold_write`) is not counted; everything else is judged
  as usual. Live finding A-1: a supplier's first webhook scored 0.937, 0.821 after
  `evidence_half`, and 0.095 (allowed) once the route is declared
  (`crates/engine/tests/live_findings.rs`). `Event` gains the public field
  `server_to_server`: code that builds an `Event` as a struct literal must add it;
  `Event::new` is unchanged.
- **Behavioural engine: thin evidence counts for little** (`[guard.adaptive] evidence_half`,
  default 10). The features pooled over a client key (fingerprint or user agent) or a
  network are taken together: when they add up to a rise in risk, their contributions are
  multiplied by `n / (n + evidence_half)`, `n` being the pool's recent size; when they add
  up to a fall they are left alone. So no request scores higher than before. On a quiet site such a pool is often one request, and the engine read a
  new-address share of 1.0 or a failure ratio of 0.4 as it would on busy traffic: live
  finding A-2, a mobile-app user challenged at 0.958 after one 401, now 0.442 and
  forwarded (`crates/engine/tests/live_findings.rs`). The feature vector and the model are
  unchanged. `realworld_eval` (seed 7), before → after: legitimate requests stopped
  0.435 % → 0.428 % (24 → 24 blocked), detection 98.64 % → 98.61 %, per attack type
  93.50 % → 93.30 %. `quiet_api_eval` (seeds 1–5), with the webhook routes declared: legitimate
  requests stopped 0.83 % → 0.09 % (webhooks 58.7 % → 0, app 0.45 % → 0.12 %), attack requests
  stopped 99.61 % → 99.58 %. **Behaviour change:** a lone first-contact write on a quiet site (a
  password manager's login) is delayed, not challenged; among many first contacts with the
  same client key it is still challenged. `evidence_half = 0` restores the old weighting.
- **README** rewritten around what the product is for and how far it can be trusted: three
  levels of evidence (live, tested by us, independently verified), the live results and
  their faults, protection listed by threat, and what it does not do.
- **Honeypot traps** (`[traps]`): a hit that a browser made for a page or a link
  previewer fetched is logged, not banned, as for `[deception]` decoys
  (`policy::browser::made_for_a_page`: Fetch Metadata, `Origin`, an image / stylesheet
  `Accept`, a `Referer` from another host, Safari / iOS before 16.4, previewer user agents).
  Before, an `<img src=/wp-login.php>` in a comment banned every viewer's IP. Such a hit
  is forwarded, with the reason `trap-log:<prefix> (<why>)` (action allow) in the decision
  log; scanners and scripts are banned as before. A scanner that sends the same signs
  walks past the trap. No config change.
- **Decision-log values are masked by default** (`[log] mask = true`): card numbers,
  IBANs, e-mail addresses, secrets, national ids and phone numbers in `http.url`,
  `http.http_user_agent`, WAF `sample` / `location` and `reasons` (and on the console
  line) appear as `4111********1111`, `j***@example.com`, `********`. A masked URL value is
  percent-encoded again, so `http.url` keeps the parameters and segments the client sent.
  Field names and meanings are unchanged; a SIEM rule that matched such raw values needs
  `mask = false`.
- **Gateway library API**: `Learned::inventory` is an `Arc<Inventory>` (the response
  classifier labels routes after the response); method calls are unchanged.

- **Engine API** (`pattern-guard`): `Guard::config()` and `Guard::model()` return
  `Arc<Config>` / `Arc<Model>` instead of references, because a reload can replace them
  while the guard is in use. Field access (`guard.model().description`) is unchanged;
  code that kept the reference must keep the `Arc`.
- **Gateway library API**: `run(cfg, config_path)` takes the path the config was loaded
  from (`None`: no reload on `SIGHUP`).
- **Gateway library API: state split** (`pattern_guard_gateway::state`). `State` is now
  `{ compiled, learned, runtime }`: `State::compiled()` returns the config snapshot
  (`Compiled`: the `GatewayConfig`, rules, limit and operation definitions, lists, the
  `Challenger`, …), `learned` holds the `Guard`, `IntelStore`, rate buckets, operation and
  login caches, ban counts and the inventory, and `runtime` the HTTP client, metrics,
  decision log, connection counts and the WAF. `policy::rate_limit::RateLimiter` is split into
  `Limits` + `Buckets`, `Operations::check` takes an `OperationCaches`, `Bans` takes an
  `Offenders`, and `proxy::client_ip` / `proxy::handle` take the `Compiled` snapshot.
  Migration: `state.intel` → `state.learned.intel`, `state.metrics` →
  `state.runtime.metrics`, `state.cfg` → `state.compiled().cfg`. Behaviour and the decision
  log are unchanged.
- **Project layout**: a virtual workspace with one crate per product area and
  feature folders inside each: `crates/engine` (`pattern-guard`: `ml/`, `rules/`,
  `util/`), `crates/waf` (`pattern-guard-waf`, new crate, re-exported as
  `pattern_guard::waf`), `crates/cli` (`pattern-guard-cli`, binary `pattern-guard`),
  `crates/gateway` (`proxy/`, `challenge/`, `intel/`, `observability/`), `tools/eval`
  (simulator and benchmarks), `config/` (example and demo configs). Public Rust paths
  are unchanged; commands now take `-p <crate>` (see README).
- **WAF cost**: the extra analysis makes inspection ~17–20 µs per typical request (was
  ~9 µs); the gateway load test went from ~30 000 to ~26 000–28 000 req/s on the same 4 shared
  vCPUs. The indicator RegexSet now uses a 16 MiB lazy-DFA cache, without which it fell
  back to the regex crate's slow engine.

### Added

- **Fuzz target `gateway_request`**: raw requests (hyper's parser included) to a gateway
  in the same process with most layers on, in front of a stub application; a request that
  panics inside the gateway fails it. In the nightly and weekly fuzz runs.

- **`[waf] detection_paranoia`**: a higher paranoia level tried on real traffic, log only.
  When `paranoia` finds nothing to block, the WAF inspects again at the higher level and
  notes what it alone would block (`waf at paranoia 2 would block: …`, metric
  `pattern_guard_waf_detection_only_total`), the decision unchanged.

- **`pattern-guard replay --export FILE`**: every request it would stop that isn't
  labelled abusive (on a site's own access log: every one) as a JSON line, with the layer,
  the decision, the bot score and reasons, and for a WAF finding its class, location,
  indicators, sample and the `[[waf.exclusions]]` entry that leaves it out.

- **Internal errors fail closed, visibly**: a request whose handling panics (a bug) now
  gets 503 instead of a dropped connection, counted in
  `pattern_guard_internal_errors_total` (alert rule `PatternGuardInternalErrors`).
  DEPLOYMENT.md shows how to fail open instead by routing around the gateway, for the
  inline and the `auth_request` setups (both tested with nginx 1.27).

- **Documentation site**: `docs/` as an mdBook (`book.toml`, `docs/SUMMARY.md`), built by
  `scripts/build_docs.sh` into `target/book` with search; links that leave `docs/` point
  at GitHub, and a link inside the site that leads nowhere fails the build. CI
  (`docs.yml`) builds it and keeps the site as an artifact; it isn't published yet.

- **Automated browsers fail the challenge** (`[challenge] reject_automation`, on by
  default): the challenge page reports `navigator.webdriver`, and a solution from a browser
  that sets it (Chrome's automation mode, the default of Selenium and Puppeteer) is
  refused (`pattern_guard_challenges_automation_total`). Tools that hide the flag still
  pass: a speed bump for default automation, not a guarantee. Turn it off, or allow-list
  them, for your own browser tests behind the gateway.

- **OpenAPI enforcement** (`[api] enforce = "log" | "block"`, `enforce_paths`,
  `enforce_params`; off by default): under the paths the spec covers, a request whose
  method and path no operation documents (typed path parameters included), or that carries
  a query parameter or body field its operation doesn't declare (mass assignment), is
  noted or answered 400 under the **new layer value `api`** (no ban). Metric
  `pattern_guard_api_violations_total{kind}`.

- **Verified crawlers** (`[verified_bots]`, off by default): search engines' and AI
  crawlers recognised by the IP ranges their operators publish (Google, Bing, Apple,
  OpenAI, DuckDuckGo; `[[verified_bots.custom]]` for others, JSON or plain lists), fetched
  daily in the background. A verified crawler isn't challenged, delayed or blocked by the
  behavioural engine (noted in the reasons); a crawler's User-Agent from outside its ranges
  gets `fake_action` (`challenge` by default) under the **new layer value `crawler`**
  (`pattern_guard.layer`, `blocked_total{layer}`), which doesn't count towards bans.
  Nothing is judged before a provider's list is loaded. Metrics
  `pattern_guard_crawlers_total{result}`, `pattern_guard_crawler_lists_total{result}`.

- **Helm chart** (`deploy/helm/pattern-guard`): the gateway between an Ingress and the
  application's Service. Hardened pod (UID 10001, read-only root, no capabilities,
  seccomp), the config as a ConfigMap whose checksum restarts the pods, probes on the
  admin `/healthz`, the admin token from a Secret, an admin Service for Prometheus,
  optional state volume, NetworkPolicy (admin port only from listed peers) and
  ServiceMonitor. CI (`deploy.yml`): `helm lint`, rendering with every option,
  kubeconform, and `promtool check rules` for the alert rules.

- **Incidents** in the console: the latest mitigations grouped by client and time (a
  15-minute quiet spell ends one), with severity (high: banned, 5+ blocks or two attack
  kinds; medium: any block), layers, attack kinds, paths and outcome; an incident opens
  its client's events.

- **HTTPS and HTTP/2 to the upstream**: `upstream = "https://…"`, verified against the
  system's trusted CAs and `upstream_ca_file` (a PEM bundle; no switch to skip
  verification); `upstream_http2 = true` offers HTTP/2 through ALPN (not with
  `[websocket]`). Both read at start. An application on a hosting or serverless platform
  can now sit behind the gateway (`preserve_host = false`). New dependency
  `hyper-rustls`.
- **`X-Forwarded-Host`**: with `preserve_host = false` the gateway sends the host the
  client asked for (replacing a client-sent one).

- **JWT keys from the identity provider** (`[identity] jwks_url`, `jwks_refresh_secs`):
  the gateway fetches the provider's JWKS at start and keeps it fresh (every
  `jwks_refresh_secs`, a minute after a failure, after a reload that changes the URL, and
  when a token names an unknown key, at most every 10 s), keeping the last keys when a
  fetch fails; requests never wait for it and reloads keep the keys. HTTPS with the
  system's trusted CAs (new dependency `rustls-native-certs`; the Docker image installs
  `ca-certificates`), `http://` only to loopback. Metrics
  `pattern_guard_jwks_refreshes_total{result}` and `pattern_guard_jwks_keys`.

- **WAF exclusions** (`[[waf.exclusions]]`: `name`, `paths`, `methods`, `locations`,
  `indicators`, `classes`; `[waf] exclusion_packages = ["wordpress"]`): indicators or
  attack classes the WAF leaves out at some locations of some paths, applied as each value
  is scored, so the value keeps everything else it matches (`Inspector::inspect_excluding`,
  `pattern_guard::waf::Exclusion` in the WAF crate; `Inspection::excluded` says which
  fired). Paths: `*` patterns match the whole path, others are prefixes; both the raw and
  the canonical path must match. Locations as logged, `args:` for query or body, `*`
  wildcards. The decision log notes `waf exclusion: <name>`. The `wordpress` package
  follows the OWASP CRS WordPress plugin (Apache-2.0). The console's event drawer gives a
  finding's exclusion ready to paste. Nothing changes without them.

- **Admin port token and web UI.** `[admin] token_env` / `token` (at least 24 characters):
  every admin endpoint but `/healthz` and the UI's files then needs `Authorization: Bearer`
  (`metrics_public` leaves `/metrics` open for Prometheus); kept as its SHA-256, compared
  in constant time, re-read on reload. With or without a token, cross-site browser requests
  (`Sec-Fetch-Site`, `Origin`) are refused (CSRF on `POST /bans/unban`), and browser requests
  must name the port by an IP address, `localhost` or one of `[admin] hosts` (DNS rebinding);
  admin answers carry `no-store`, `nosniff`, `DENY` framing and `no-referrer`. A warning at
  start when the admin port listens beyond loopback without a token. New endpoints
  `/summary` and `/events` (the latest 500 blocks, challenges and delays as decision-log
  lines, in memory) and `/analytics?range=` (below).
- **Admin console** at `/` on the admin port: overview (requests, mitigated, served,
  decision time; traffic stacked by action; mitigations by layer; WAF classes; top clients,
  countries, paths and user agents; status classes) for 30 min to 7 days, security events
  with filters and a details drawer, bot-score distribution, bans, API inventory, system;
  light and dark, phone width. A React app (`ui/`: React 19, Tailwind 4, shadcn/ui,
  Recharts) built into the binary (`crates/gateway/src/admin/ui/dist`, committed; CI checks
  the build matches the source, licences and that no HTML is written from strings), served
  under a Content-Security-Policy with self-only scripts and connections.
- **Traffic analytics** (`observability/analytics.rs`, admin `/analytics`): every request
  counted per minute (24 h) and per hour (7 days) by action, mitigating layer, status class,
  WAF class, bot-score and decision-time histograms, with space-saving top lists of
  clients, countries, path templates and user agents (lower-bound counts); bounded (about
  6 MB), per-thread stripes for the current minute (no measurable cost in the load test).

- **Push the gateway's bans to CrowdSec** (`[crowdsec] push`, `machine_id`, `password_env`
  / `password`; off by default): in prevent mode every ban of the gateway's own goes to
  the local API as an alert with a ban decision (scenario `pattern-guard/ban`, origin
  `pattern-guard`, the ban's start and remaining time), so CrowdSec's other bouncers
  enforce it and gateways sharing a local API share their bans. Machine login with
  re-login on a refused token; batches of 500 every `poll_secs`; failed pushes retried from
  a bounded queue (10 000). Metrics `pattern_guard_crowdsec_bans_pushed_total` and
  `pattern_guard_crowdsec_push_failures_total`; alert rule `PatternGuardCrowdSecPushFailing`.
  Tested against CrowdSec v1.6.4.

- **Grafana dashboard and Prometheus alert rules** (`deploy/grafana/`, `deploy/prometheus/`):
  a dashboard of 17 panels over the gateway's metrics (requests and blocks by action and
  layer, WAF classes, challenges, the agent defence, API security, health, plumbing) with a
  `job` variable; 10 alert rules (checked with `promtool check rules`); a minimal scrape
  config.

- **Decision endpoint for nginx `auth_request` and Envoy `ext_authz`** (`[authz]`, off by
  default): on its own listener (`listen`, 127.0.0.1:9100), a check names the original
  request (`X-Original-URI` / `X-Original-Method`, or its own path minus `path_prefix`);
  the gateway judges it like any request and answers 200 (with `X-Pattern-Guard-Request-Id`,
  `-Action`, `-Bot-Score`, `-Risk`), `challenge_status` (401) or `block_status` (403);
  detect mode always 200. Nothing is forwarded: no body, no response-side checks, no
  outcomes for the behavioural engine. `pattern_guard_gateway::serve_authz` for embedding.

- **TLS termination, HTTP/2 and JA4 fingerprints** (`[tls]`, off by default): `listen`
  serves HTTPS (rustls with the ring provider; TLS 1.2 and 1.3, `min_version`), HTTP/2 to
  clients through ALPN (`http2`), certificate chain and key reloaded with the config. The
  ClientHello is read before the handshake and fingerprinted as JA4 (FoxIO's JA4, BSD
  3-Clause): with `ja4` (default) it is the behavioural engine's client fingerprint
  (unless `client_ip.fingerprint_header` is set) and decision-log lines carry it as
  `tls.ja4`. An HTTP/2 request's `:authority` becomes its `Host`. New metric
  `pattern_guard_tls_handshake_failures_total`. New dependencies: rustls, tokio-rustls,
  rustls-pki-types (Apache-2.0 / ISC / MIT; `cargo deny` passes).

- **WAF paranoia levels** (`[waf] paranoia`, default 1; `InspectLimits::with_paranoia`,
  `Inspector::inspect_value_with`). At 2 the strict indicators count: what OWASP CRS flags
  at its default level but real users also send (PHP variable calls and ini directives,
  `[php]` tags, shell parameter / brace / tilde expansion, process substitution,
  here-strings, a command line as a whole value, any SQL function call, any call of a CRS
  high-risk PHP function, `onxyz=` outside a tag, DOM properties, `<style>@import`, Node.js
  code, endless loops). CRS PL1 attack tests: 72.8 % at 1, 80.2 % at 2; benign corpus: 1
  and 11 of 17 719 blocked (all 11 code lines from documentation). `waf_eval` and
  `crs_eval` take `--paranoia N`; the CI gates measure level 2 too (`waf_dev_p2`,
  `crs_pl1_p2`).

- **WebSocket passthrough** (`[websocket]`, off by default): an `Upgrade: websocket`
  handshake is judged like any request (WAF on its URL, headers and cookies, behaviour,
  bans, sessions); allowed and answered 101 by the app, the client's connection and the
  gateway's to the app are joined (frames not inspected). `paths` (prefixes, empty: any),
  `max_tunnels` (10 000; more get 503). Metrics `pattern_guard_websocket_tunnels` and
  `pattern_guard_websocket_upgrades_total{result}`. Off, a handshake reaches the app as a
  plain request, as before.

- **`pattern-guard replay` reports per layer**: the WAF now runs on each log line too
  (method, path and query, User-Agent; `--no-waf` replays the engine alone), and the
  report says what the behavioural engine, the WAF and either would stop, false positives
  and detection per layer for labelled logs, and the WAF's blocks by class and location
  (legitimate records first): an early false-positive estimate from a site's access logs.

- **BOLA thresholds follow the data a route returns**: a `[bola]` endpoint whose route the
  API inventory labelled with phone numbers, IBANs, secrets, national ids or card numbers
  (`[api] classify_one_in`) uses the stricter thresholds of `sensitivity = "high"`; an
  e-mail address alone doesn't change them, and a configured `sensitivity` wins
  (`policy::bola::classification_label`, `Bola::check_labelled`).

- **Session-sequence scoring** (`[sessions]`, off by default, `action = "log"` when on):
  per client IP and per account (the verified user, else a keyed hash of the
  `Authorization` or `X-Api-Key` value), the stages of an attack: recon (`robots.txt`, API
  docs, `.git`, decoys and traps, the third distinct 404), probes (WAF findings, protocol
  violations, BOLA signals), mutation (a suspicious near-duplicate, WAF blocks in two
  attack classes or three blocks) and exploit (`[exploit_detection]`, another user's
  object read on a 2xx answer). `block_after` (3) stages reached in order within
  `window_secs` (600) decide, once per window: `action = "block"` (prevent mode) blocks
  the request, bans the IP through `[bans]` and, with `block_accounts`, blocks the account
  from every address for `bans.ban_secs`. New layer `session` (does not count towards
  repeat-offender bans); new metrics `pattern_guard_sessions_decided_total` and
  `pattern_guard_session_account_blocks_total`. Bounded: `max_sessions` (100 000) of
  ~150 bytes, hashed keys only.
- **Exploit-success detection** (`[exploit_detection]`, off by default, `action = "log"`
  when on; needs `[response_inspection]`): an answer that shows an exploit the WAF missed
  worked. Exploit output (`/etc/passwd` lines, a process environment, `win.ini`, the
  output of `id` or `uname -a`) to a request that names the file or carries
  command-injection traces; and a probe (a WAF score of at least `probe_score` that wasn't
  blocked, a challenge passed with a clearance, a client with a WAF block within the
  near-duplicate window) answered with `extra_records` more records than the route's
  clean answers ever had (a tautology listing the table), `size_factor` times the bytes,
  a first server error or `slow_secs` more delay (a time-based injection); SQL or NoSQL
  traces in a value at any score, or a value of another type than its parameter's usual
  one (the API inventory's learned types: text for an integer `id`), make a weak probe
  (twice the margin for records). The
  answers to probes and to requests that asked for a file are read whatever their type.
  Path templates learn
  from their last 16 clean answers only (`min_samples` before comparing; probes never
  teach). `action = "block"` (prevent mode) replaces the answer with the generic 500 page
  and bans the client through `[bans]`. New layer `exploit`; new metrics
  `pattern_guard_exploit_successes_total{kind}` and
  `pattern_guard_exploit_answers_replaced_total`. Bounded: `max_routes` (10 000) routes
  of ~200 bytes.
- **Red-team warm-up** (`redteam --warmup N`): `N` benign shop requests from 64 customers
  through the gateway before the attacker starts, so routes have clean answers to compare
  with, as in a shop with customers. Off by default. The harness config enables
  `[exploit_detection]` and `[sessions]` with `action = "block"`.
- **Block response modes** (`[block_response]`): how an enforced block is answered in
  prevent mode becomes a policy choice. `standard` (default, unchanged: per-layer
  statuses), `uniform` (one 403 status, body, header set and body length for every
  block), `tarpit` (the uniform answer dripped out over `tarpit_secs`, at most
  `tarpit_max` at once, then uniform at once), `fake_success` (a plausible 200: an empty
  HTML page, `[]` or `{}`), `shadow` (forwarded to a sandbox `shadow_upstream`;
  `fake_success` without one, when it fails, when its whole answer doesn't arrive within
  `shadow_timeout_secs` (5 s) or is larger than 512 KiB, beyond `shadow_max` (64) at once,
  and on `[[logins]]` / `[[operations]]` routes; its answer is read whole before it goes
  out, with `Cache-Control: no-store` and without its caching headers; unless
  `shadow_forward_credentials = true`, the client's `Cookie`, `Authorization`,
  `shadow_strip_headers` (common token headers by default) and `[[operations]]` /
  `[[logins]]` header and query identities are kept from the sandbox, and its
  `Set-Cookie` from the client). `standard_layers` keeps the standard
  answer for some layers (e.g. `rate_limit`'s 429 for API clients). Challenges, delays and
  detect mode are unchanged. **Decision log (public contract, additive):**
  `pattern_guard.response_mode` on enforced blocks; `layer` and `http.status` keep the real
  layer and decided status, and the behavioural engine learns from the decided status in
  every mode. New metrics `pattern_guard_block_responses_total{mode}`,
  `pattern_guard_tarpit_active` and `pattern_guard_shadow_active`.
- **Deception** (`[deception]`, opt-in): decoys in HTML pages and robots.txt that people never
  see and attackers reading the page source do: a hidden link to an admin-looking route, an
  HTML comment with a fake internal API endpoint and API key, a honeypot field in
  same-origin POST forms (it names a form that doesn't exist, so browsers never submit it),
  and `Disallow:` lines in every robots.txt group (a minimal robots.txt when the app has
  none). Values, and some of their shape (path layout, key prefix and length, comment
  wording and place, attribute order), are derived per deployment with HMAC from
  `deception.secret` or the challenge key; they can't be listed, but a tool that knows the
  markup they use can still spot them. A touch is a decoy route (by whole path segments),
  the key used as a value of its own (a header such as `X-Api-Key` or `Authorization:
  Bearer`, also comma-joined, Basic credentials, a query, form, multipart text or JSON value
  anywhere in the document, a path segment, the whole body; never inside a longer text
  such as an uploaded HAR file or an editor's HTML, never in `Cookie`, `Referer` or
  `Origin`), or a filled field; on `waf.exclude_paths` and `skip_waf` routes the key is
  looked for in request headers only, and `waf.exclude_params` names are never looked at.
  A touch a browser makes for a page, or a link previewer for a posted link
  (`policy::browser::made_for_a_page`: Fetch Metadata with `Sec-Fetch-Site` other than
  `none`, `Sec-Fetch-User: ?1`, a subresource `Sec-Fetch-Dest` or a prefetch; `Origin`, an
  image / stylesheet `Accept`, a `Referer` from another host or a Safari / iOS user agent
  before 16.4 from browsers without it; the user agents of Slack, Teams / Skype, Office,
  Discord, Telegram, WhatsApp, LinkedIn, Facebook / iMessage, Twitter / X, Gmail's image
  proxy and Google-Safety), which a third party can cause, is only logged (reason
  `trap-log:decoy:<kind> (<why>)`, action allow). Any other touch is a trap hit, layer
  `trap`, reason `trap:decoy:<kind>`: the IP is banned (also recorded in detect mode), and
  for as long the account is banned when a `[[operations]]` / `[[logins]]` identity names
  it (a header token always; a cookie or cached Basic / Digest / Negotiate / NTLM
  credentials only when the key came in a request header the client's own code set, which
  no page on another site can add without a preflight), the /24 (IPv6 /64) is challenged
  and, opt-in, the
  `client_ip.fingerprint_header` value from a trusted proxy too (reasons
  `gateway:decoy: …`, layer `reputation`). Injection skips compressed, partial, large
  (`max_body_bytes`, default 512 KiB) or slow (1 s) responses, downloads and
  `Cache-Control: no-transform` responses, non-UTF-8 pages, raw-text elements and
  comments, client-hydrated apps, and forms posting elsewhere, leaves the link out of
  pages with speculation rules (eager prefetching would follow it) and marks it
  `data-astro-prefetch="false"` in Astro pages; it fixes `Content-Length` and weakens a
  strong `ETag`. robots.txt groups whose `User-agent` lines are separated by blank or
  comment lines (RFC 9309) are kept whole. With `[persistence]`, the marks are saved
  and restored with the bans (hashes only), and a generated challenge key is saved
  whenever the decoys derive from it (also with challenges off), so they stay the same
  across restarts. New metrics `pattern_guard_decoys_injected_total{response}` and
  `pattern_guard_decoy_touches_total{decoy,result}` (`banned` / `logged`); new library API
  `Operations::credential_accounts`, `policy::browser::made_for_a_page`,
  `Challenger::derive` and `Marks::export` / `Marks::restore`. Red-team harness: new `agent` and `agent-rotating` scenarios (an
  attacker that reads robots.txt, links, comments and forms like an autonomous agent and
  solves proof-of-work), an orders operation keyed by the customer's token, and decoys on in
  its `gateway.toml`.
- **Sensitive-data classification per endpoint, and masking in the decision log**
  (gateway). The JSON of 1 in `[api] classify_one_in` responses (new key, default 10, 0 =
  off) is copied as it passes (at most `response_inspection.max_bytes`, 64 responses at a
  time) and walked on a background thread, so forwarding waits for nothing. Recognisers
  (`hardening/classify.rs`, sharing the private-key and AWS-key patterns of `leaks.rs`):
  card numbers (Luhn, real scheme prefix and length, plus a card-like field name such as
  `card_number` or `primaryAccountNumber`, or grouped digits; never under an id-like name),
  IBANs (country length, mod 97, whatever the field name), national ids and phone numbers
  (field name needed), secrets (JWTs, AWS, GitHub, GitLab, Slack, Stripe, Google and
  Telegram bot keys, private keys; passwords (also `pass`, `user_pass`), card codes and
  entropy-checked tokens under credential names) and e-mail addresses. Each route is labelled with every class
  found: `/inventory` routes gain `data` (`classified`, `classes`, `sensitivity`), the
  draft OpenAPI `x-pattern-guard.data`; persisted with the inventory; new metrics
  `pattern_guard_responses_classified_total` and
  `pattern_guard_sensitive_responses_total{class}`; library accessor
  `Inventory::sensitivity(route)` / `sensitivity_of(method, path, spec)` returning
  `hardening::classify::Class` (`Inventory::route_of(method, path, spec)` gives the key; pass
  `Compiled::api_spec`). New key `[log] mask` (default on): `http.url` query
  values and path segments, WAF `sample` and `location`, `reasons`,
  `http.http_user_agent` and the console line are masked before they are cut
  (`4111********1111`, `j***@example.com`, `password=********`); field names and the rest
  of each line are unchanged. A card number or IBAN is masked whatever its name says
  (`order_id`, `/accounts/<iban>`), a random `key=` value and a token after a credential
  segment (`/reset/`, `/invite/`, `/share/`, `/hooks/`, `/download/`), one-time codes
  (`otp=`, `/verify/<digits>`) and `;jsessionid=` too; a masked URL value is
  percent-encoded again; an e-mail address is masked with a conservative local part
  (letters, digits, `. _ + -`), so an appended `@x.io` can't erase an SSRF target or a
  redirect host from the log; a serialised object in WAF evidence keeps its stream header
  and first class name only when it decodes to a class descriptor (Java, Ruby Marshal, a
  PHP class name; .NET its header), never a serialised string or a token; the digits at the
  end of a WAF sample cut at `pattern_guard::waf::SAMPLE_BYTES` (new public constant, 160)
  are masked whatever they are.
- **API discovery against the OpenAPI spec** (gateway). The inventory now records, per
  `METHOD /template` (API version segments such as `v1` kept; generated segments such as
  `/s/V1StGXR8_Z5jdHi6B-myT` or `/s/9DbyByTvJ0` become `{token}`, and once a parent has 64
  distinct literal children in confirmed routes, the root 256, its other children become
  `{param}`; a documented request is templated from its operation, its raw path matched
  first, so documented literals stay and documented parameters never keep a value), the parameters (query,
  form, multipart and JSON body fields; names that are values, including generated tokens
  and short ids such as `abc123`, become placeholders) with counts per inferred type
  (integer, number, boolean, uuid, email, date, date-time, string, null, object, array;
  values are never kept), the kinds of credentials requests carry, and how often the
  application itself served it. Only **evidence** of an endpoint shapes it: a clean request
  (allowed, no WAF finding, no behavioural flag) that isn't a well-known scanner probe,
  answered with a 2xx or 304, or a 3xx the spec documents for the operation; never an
  `OPTIONS` preflight. A route is **confirmed** when the spec documents it or evidence came
  from `[api] confirm_clients` distinct clients (new key, default 3, 1–16; IPv6 by /48) or on
  as many days; a route with evidence that isn't confirmed is on probation (10 000, least
  recently seen out), and a request that is no evidence adds no route and refreshes none, so
  scanners against an application that answers 200 or 401 to every path raise no shadow
  alerts, can't fill the inventory and can't push a waiting route out. Only confirmed routes
  learn parameters, raise alerts, are exported and persisted (10 000, least recently seen
  out). New `[api]` section: `spec` (OpenAPI 3.0 / 3.1 or Swagger 2.0, JSON or YAML, read
  again on reload; local `$ref`s), `zombie_after_days` (30), `learn_requests` (100),
  `confirm_clients` (3). Alerts never block: **shadow** (confirmed, not in the spec),
  **zombie** (documented, unused for `zombie_after_days`; a use is evidence for the
  operation, from any client or from the allow list or an `allow` rule) and **change** (a parameter
  the operation doesn't declare, or a new one after the learning period). Each is counted
  in the new metric `pattern_guard_api_alerts_total{kind}` and written to the decision log
  as a line of the new kind `event_type: "api"` with a `pattern_guard.api` object (`kind`,
  `route`, `method`, `template`, and `param`, `in`, `type`, `spec_path`, `unused_days`,
  `last_used` where they apply; no URL or values; masked with `[log] mask`), at most 60
  lines a minute. New gauge `pattern_guard_api_routes` (confirmed routes). `/inventory`
  gains `confirmed`, `auth`, `params`, `stats.served`, per-route `spec` status and top-level
  `confirmed`, `probation` and `spec` (existing fields unchanged); new admin endpoint
  `/inventory/openapi.json` exports a draft OpenAPI 3.0.3 document of the confirmed routes.
  The confirmed routes are persisted in their own versioned file
  `<persistence.path>.inventory` (format 2, at most ~30 MB), with every cap applied again on
  load, the collapser taught in the order routes were first seen and the order of recent use
  kept. Spec matching runs outside the inventory's lock, once per distinct path, in time
  linear in its length (at most 512 bytes). New dependency `yaml-rust2` (MIT OR Apache-2.0,
  MSRV 1.85, no `unsafe` needed by us; alias expansion and anchored copies bounded in values
  and in bytes of text). New simulator
  `cargo run --release -p pattern-guard-redteam --bin discovery`: the draft documents all
  but 4 of 19 562 routes answered with evidence (20 of 24 templates; the rest are used by
  one client on one day, or only by a flood the behavioural engine flags), and a draft
  exported halfway 100 % of the routes first seen afterwards.
- **Verified user identity** (`[identity]`, gateway): the JWT your application issues
  (an `Authorization: Bearer` header or a cookie) is verified at the gateway: HS256 with a
  secret (≥ 32 bytes, from an environment variable or the config), RS256 and ES256 with
  public keys from PEM or JWKS files (re-read on reload). The key decides the algorithm,
  so `alg: none`, unknown algorithms and key confusion (an HS256 token signed with the RSA
  public key) fail; `exp` is required, `nbf`, `iss` and `aud` are checked with
  `leeway_secs`; encoding is strict (base64url, ≤ 8 KiB, no duplicate claims, one token
  per request). Only a verified token gives an identity: anything else is handled by its
  IP as before. The user is a 64-bit SHA-256 hash of issuer and `user_claim` (`sub`),
  logged as the new decision-log field `pattern_guard.user`; tokens and claims are never
  stored or logged. `[bola]` also gets the claim's hash bound to its issuer, only when
  every token comes from one issuer (`issuer` set, or the keys from one place).
  Verifications are cached per token (16 384). New metric
  `pattern_guard_identity_tokens_total{result="verified|invalid|expired|claims"}`.
  `engine_actor = true` makes the behavioural engine's actor `user:<hash>`. New
  dependency: `ring` 0.17 (RS256 / ES256 verification; Apache-2.0 AND ISC).
- **BOLA detection** (`[bola]`, gateway, detect first): verified users (`[identity]`)
  touching objects that aren't theirs on configured endpoints (`[[bola.endpoints]]`,
  route templates such as `/api/orders/{id}`). Ownership is learned from the ids in each
  user's own 2xx JSON answers (lists, the last id of the `Location` of a `201 Created`, a
  `PUT` create at the object's URL, and answers that name the user as owner), never an id
  the request named itself (path, query, top-level body), read as they stream out within
  the JSON caps and
  `max_response_bytes`, each within its resource: the endpoint's is the segment before
  the parameter and the parameter's name (`/api/orders/{order}` → `order`), an id's is
  its key (`order_id`), the key around it (`"orders": [{"id": …}]`, `recentOrders`) or the
  route it came from, so a product catalog never vouches for orders; an endpoint with
  other parameters (`/t/{tenant}/invoices/{id}`) scopes its objects by them. Answers to
  someone else's object (whatever the method), to a flagged request or to one another
  layer blocks teach nothing; one answer adds at most half of `max_ids_per_user`. Ids are
  read as applications parse them (leading zeros stripped before the length cap, `;`
  matrix parameters dropped, `5.0` is 5; an over-long value is an opaque object). Signals per user and endpoint within `window_secs` (900), counting
  only objects that aren't the user's own: `unowned` (5 objects neither theirs nor
  shared), `distinct` (50), `sequential` (5 unowned numeric ids within a block of 16,
  among the last 32; at most 16), `not_found` (10 answers 403 / 404, at least half),
  `pollution` (the object named twice with different values, every value of a repeated
  query or body field, empty pairs skipped, keys matched in any case, `;` separating,
  PHP's `order.id`); `unowned` and `distinct` rise to `factor` × the endpoint's normal
  level, learned from clean windows only (no signal, no refused request), moving at most
  one bucket (×2) an hour and at most to 8 × the configured threshold; objects that three
  other users got are shared. An endpoint must name its resource (`/{id}` is refused). Per-endpoint thresholds, `sensitivity = "high"` (halves them) and
  `action`. The section's `action` is `log` by default (`challenge` / `block` apply in
  prevent mode) and independent of `mode`; a `bola` block never counts towards an IP
  ban. Users and objects are 64-bit SHA-256 hashes in capped LRUs (Bloom filters for
  owned ids); answers being read hold at most 64 MiB together; with `[persistence]` the
  owned objects and baselines are saved to `<path>.bola` (streamed both ways, a file
  larger than the limits can need is refused). New decision-log field
  `pattern_guard.bola` (a flagged request is an `alert`), new metrics
  `pattern_guard_bola_flagged_requests_total`, `pattern_guard_bola_signals_total{signal}`,
  `pattern_guard_bola_learned_ids_total`, `pattern_guard_bola_users`,
  `pattern_guard_bola_unread_responses_total`. **New layer value `bola`** in
  `pattern_guard.layer` and `pattern_guard_blocked_total{layer}` (additive: when `[bola]`
  challenges or blocks).
- **Red-team harness**: the demo shop issues HS256 JWTs and serves order lists (paged),
  creates and wishlists; the harness reports when `[bola]` first flagged the attacker,
  and `redteam --benign-bola` measures its false signals on benign customers.
- **Origin authentication** (`[origin_auth]`): a secret header (default `x-origin-auth`,
  secret from `secret_env` or `secret`: at least 32 visible ASCII characters, 8 or more of
  them different) on every request the gateway forwards, so the application can refuse
  requests that went around the gateway. A client's copy is replaced; the header is
  removed from responses. `TRACE` and `TRACK` requests never carry it (an upstream echoes
  them in the body, Apache by default, and `[protocol]` refuses them only in prevent mode).
  With `[response_inspection]` on, a copy of the secret in a buffered text response (a
  debug page that echoes request headers) is overwritten with `*` and logged as
  `data_leak:origin_auth_secret`. Header names the gateway, hyper, proxies or frameworks
  use are refused (`content-*`, `x-forwarded-*`, `expect`, `accept-encoding`, …). Off by
  default. It applies on a reload; a missing (or non-Unicode) `secret_env` variable stops
  start-up or refuses the reload. `Debug` of the config shows the secret as `<redacted>`.
- **Near-duplicate payload detection** (`[waf.near_duplicate]`, on by default): the
  gateway remembers MinHash fingerprints (character 3-grams of the WAF's normalised value)
  of the values the WAF blocked, per client. A later value from that client that is a
  near-duplicate (Jaccard ≥ `similarity`, 0.5) and that the WAF still scores at least
  `min_score` (4) in the same class is blocked (layer `waf`, reason `waf:near_duplicate at
  <location> (…)`); `ban_after` (5) distinct other near-duplicates within `window_secs`
  (600) ban the client through `[bans]`. A person who edits the trigger out of a falsely
  blocked value is never blocked, and re-sending the same value counts once. Detect mode
  logs only. Path and header values never count towards a ban, nor does a typing edit of
  the client's previous value in the same parameter (text added or removed at the end,
  one character inserted or deleted: a search box that sends every keystroke). Bounded:
  `max_clients` (10 000) × `remember` (8) fingerprints of 128 bytes, plus the last value
  (≤ 256 bytes) of four parameters per client (not cookies), in memory only. New metric
  `pattern_guard_near_duplicates_total{result="block|count|ban"}`. WAF API:
  `Inspector::inspect_observed` and `ValueView` (every inspected value with its normalised
  form and score); `Bans::ban_offender`.
- **Hot reload of the gateway config** on `SIGHUP` (`systemctl reload`, the systemd unit
  now sets `ExecReload`), or with `pattern_guard_gateway::reload` / `reload_from_path`.
  The whole config, the engine config and its model are validated and compiled before
  anything changes; an invalid one is refused with one line naming the section, and the
  running config stays. A request is judged on the config current when its body has
  arrived and keeps it to the end; connections stay open, and learned state is kept: baselines, reputation, bans, the
  inventory, clearances (while `challenge.secret` is unchanged), and the buckets, budgets
  and counters of rate limits, operations and logins that are still configured (by name).
  CrowdSec and feed tasks restart only when their config changed. Keys that need a restart
  (`listen`, `admin_listen`, `log.decisions`, `limits.decision_log_queue_bytes`,
  `limits.max_bans`, `limits.max_intel_entries_per_source`, `guard.time_source`,
  `guard.max_actors`, `[guard.adaptive]`) keep their running values with a warning. New
  metric `pattern_guard_config_reloads_total{result="ok|error"}`.
- **Engine**: `Guard::reload(Config)` replaces the config and model of a running guard and
  keeps what it learned, and returns a `ReloadReport`. `Model::check_layout` tells whether a
  model names exactly this version's features; a reload refuses to switch to a model that
  doesn't, but keeps accepting one with the running model's layout (an older model the
  guard started with), with a warning on the first such reload.
- **Red-team harness** (`tools/redteam`, unpublished crate `pattern-guard-redteam`, binary
  `redteam`): a seeded, offline attacker against a deliberately vulnerable demo shop
  (simulated SQL injection, reflected XSS, path traversal, command injection, BOLA, login
  brute force; no real shell, database or file), once through the gateway in prevent mode
  and once directly. It mutates blocked payloads (encodings, case, comments, whitespace,
  quoting, globbing, separators, parameter pollution, body format and location), paces
  itself, honours `Retry-After` and can solve proof-of-work. Scenarios: one IP, scanner,
  residential-proxy rotation, proof-of-work solver. Reports requests and time to the first
  bypass and the first ban, and vulnerabilities found with vs. without the gateway, as
  Markdown and JSON. Other attackers (an LLM agent, a browser) plug in through the
  `Strategy` trait or JSON lines (`--attacker-cmd`). CI: `redteam.yml`, not gating. First
  results in docs/FEATURES.md 3.7.
- **Evaluation gates in CI** (`.github/workflows/eval.yml`): on pushes to `main` and pull
  requests touching the WAF, the engine or `tools/eval`, the pinned evaluation data is
  fetched (cached) and `scripts/eval_gates.sh` checks `waf_eval` (development lists per
  class, benign false blocks per file), `crs_eval` (per attack category, PL1) and
  `realworld_eval` (legitimate requests blocked and stopped, detection) against
  `tools/eval/gates.toml`. The hold-out lists are measured in the job summary, never gated.
  The three binaries gain `--metrics FILE` (JSON; printed output unchanged); new
  `check_gates` binary. `waf_eval` now rejects unknown options instead of reading them as
  benign files.
- **Weekly 24 h fuzz run** (`.github/workflows/fuzz-long.yml`): the five fuzz targets in
  parallel for 4.8 h each, then corpus minimisation. The nightly and weekly runs keep the
  corpus in the Actions cache, so coverage builds up from run to run.
- **Graceful shutdown** of the gateway: SIGTERM or SIGINT closes the listeners (traffic and
  admin; new connections are refused), lets requests in progress finish for up to the new
  `limits.shutdown_grace_secs` (default 7, 0 = at once; reloadable), closes idle
  keep-alive connections at once and the rest at the deadline, then writes the queued
  decision-log lines (after the grace period, at least 1 s). Ctrl-C used to drop
  everything, including requests half-way through. The default leaves room inside
  Docker's 10 s stop timeout; the compose file sets `stop_grace_period: 15s`, the systemd
  unit `TimeoutStopSec=20`. `pattern_guard_gateway::run_until(cfg, config_path, listener,
  admin, stop)` runs the gateway (with SIGHUP reload when `config_path` is set) until a
  future completes.
- **Engine snapshots**: `Guard::snapshot()` copies what the behavioural engine has learned
  (clock, actor / client / subnet / route tables, rule windows, cooldowns) and
  `Guard::restore(snapshot)` puts it back, so learned baselines can survive a restart. The
  `Snapshot` (new module `pattern_guard::snapshot`) is serde-serialisable
  (`to_json` / `from_json`); the engine does no I/O. It carries a format version and a
  layout fingerprint (feature names and key hashing); a mismatch, another `time_source`,
  or an event clock more than 60 s ahead of the system clock is refused with the new
  `Error::SnapshotVersion` / `SnapshotLayout` / `SnapshotIncompatible`, malformed input
  with `SnapshotInvalid`. `restore` re-applies every cap and clamps restored times to the
  snapshot's clock (cooldowns to `cooldown_secs`). A golden format-1 file fails the tests
  when the shape changes without a `FORMAT_VERSION` bump. The copy takes the state lock
  1 024 entries at a time. Floats are stored as their bits, so a restored guard decides
  exactly as the original would have. `util::stats` types are serde-serialisable;
  `TimeSource` is `Serialize`.
- **Persistence of learned state** in the gateway, new section `[persistence]`: `path`
  (unset = off, relative to the config file; restart-only) and `interval_secs` (300;
  0 = only at a graceful shutdown; reloadable). `path` holds every live reputation entry
  (gateway bans, CrowdSec, Suricata, Wazuh) with its expiry, and the challenge key only
  when it was generated, so clearance cookies survive a restart and later reloads (a
  configured `challenge.secret` is never written); `<path>.engine` holds the engine
  snapshot, so a bad engine file costs only the behaviour. Saved in the background and
  after the graceful shutdown (which first waits for a reload in progress and stops the
  CrowdSec and feed tasks), atomically (temp file, fsync, rename; the temp file is
  removed on failure) with mode 0600; streamed back before serving and before the first
  CrowdSec pull. A restored entry never gets more time than it had left at the save,
  capped by its source (`bans.max_ban_secs`, the feed's `block_secs`, a year for
  CrowdSec); only sources the config produces are restored; a gateway ban must name one
  host and expire; reasons are cut at 512 bytes; caps are re-applied. A corrupt or
  incompatible file gives one warning, is kept as `<file>.bad`, and only its part starts
  empty. A `path` whose name is taken by a directory is a startup (and `--check`) error.
  New metrics `pattern_guard_state_saves_total{result}`,
  `pattern_guard_state_save_seconds`, `pattern_guard_state_save_bytes`,
  `pattern_guard_state_last_save_timestamp_seconds`. The Docker image and compose file
  keep `/var/lib/pattern-guard` on a volume (persistence on in the image's config); the
  systemd unit sets `StateDirectory=pattern-guard`. Measured at the default caps (100 000
  actors, 100 000 bans, 500 000 CrowdSec entries): 211 MB (138 MB engine, 74 MB
  reputation), saved in 0.4–0.9 s, loaded in 1–2 s.
- **Business-operation protection** (`[[operations]]`): per-account budgets keyed by a
  header, cookie, query, form or JSON field (hashed, never stored), allowed source IPs
  (e.g. payment callbacks), and replay / race-condition protection for unique values
  such as transaction ids (held while in flight, kept only after a 2xx answer). New
  decision layer `operation`; answers 429 + Retry-After, 409 or 403.
- **Login protection** (`[[logins]]`): failed logins per account from any IP
  (distributed brute force) and distinct failing accounts per IP (credential stuffing).
- **Deployment**: `Dockerfile` (non-root, ~125 MB), `deploy/docker/compose.yml` demo,
  hardened `deploy/systemd/pattern-guard-gateway.service`.
- **WAF 2.0** (`crates/waf`), measured on the OWASP CRS regression tests (attack
  categories 930–944: 11.8 % → 53.4 % blocked) with 0 of 19 215 benign values blocked
  throughout:
  - OWASP CRS word lists (OS files, restricted files, Unix shell, PHP functions, Java
    classes) matched with Aho-Corasick (`lexicon.rs`, lists vendored under Apache-2.0);
  - PHP code injection, including PHP2Shell-style code in multipart fields;
  - Java attacks: serialized objects, gadget classes, Spring4Shell; base64-hidden
    payloads; Java payloads in any request header;
  - shell-command analyser for Unix and Windows command injection (`shell.rs`);
  - URL analyser for SSRF and remote file inclusion (`ssrf.rs`);
  - server-side JavaScript, Perl and expression-language injection, prototype
    pollution;
  - session fixation;
  - SQL tokenizer: string / numeric breakout, whole-value SQL expressions, database
    functions, PostgreSQL casts, JSON operators (`sql.rs`);
  - XSS evasions: look-alike brackets, HTML5 entities, split `javascript:`, JS globals,
    JSFuck, namespaced tags, UTF-7;
  - multipart bodies parsed part by part with upload checks and multipart-evasion
    detection (`multipart.rs`); `exclude_params` now covers multipart fields;
  - new attack classes: `remote_file_inclusion`, `code_injection`,
    `prototype_pollution`, `session_fixation`, `malicious_upload`, `protocol_violation`
    (17 in total);
  - `cargo bench -p pattern-guard-waf` inspection benchmark;
  - `crs_eval`: `SHOW_NEG=<category>` lists blocked negative tests, `DUMP=1` prints every
    test's score for build-to-build diffs.
- **Feature tracker**: enterprise protection target per threat (docs/FEATURES.md §4).
- **Gatekeeper features** in the gateway (new `policy/` and `hardening/` modules):
  - custom firewall rules (`[[rules]]`);
  - per-route rate limits with 429 and Retry-After (`[[rate_limits]]`);
  - escalating automatic bans and honeypot traps (`[bans]`, `[traps]`, plus `/bans` and
    `/bans/unban` admin endpoints);
  - HTTP protocol enforcement (`[protocol]`);
  - security headers (`[response_headers]`);
  - data-leak blocking on responses (`[response_inspection]`);
  - country access control from an IP-to-country CSV (`[geo]`).
- **`pattern-guard-gateway`** (new crate in `gateway/`): a reverse proxy that enforces
  Pattern-Guard decisions in front of any HTTP app.
  - Detect (shadow) and prevent modes.
  - Allow, deny and challenge IP lists, with client-IP resolution behind trusted proxies.
  - Proof-of-work bot challenge with an HMAC-signed, IP-bound clearance cookie.
  - CrowdSec bouncer (community blocklist + local decisions).
  - Suricata EVE and Wazuh alert feeds turned into temporary blocks.
  - Per-IP connection cap and header-read timeout.
  - Async EVE/ECS-style decision log, Prometheus `/metrics`, `/healthz`, and an
    `/inventory` API discovery endpoint.
  - `x-pattern-guard-bot-score`, `-risk` and `-request-id` headers forwarded to the app.
- **`waf` module**: payload inspection with server-like decoding and weighted indicators
  for 9 attack classes. Corpus test plus a `waf_eval` example for public payload lists.
- `normalize` module is now public (route templates).
- docs/FEATURES.md (gap tracker vs open-appsec and Imperva), docs/GATEWAY.md.
- The workspace now has two members. CI runs fmt, clippy, tests and bench compilation for
  both.

### Security

- **A header with one byte outside visible ASCII was not inspected by the WAF** (gateway).
  Header values were read as visible ASCII, and a value that isn't was left out of the
  WAF's input altogether, so `Cookie: a=<script>alert(1)</script>; b=é` and a
  `${jndi:…}` user agent followed by `é` passed. Every header is now inspected whatever
  bytes it holds (bytes that are not UTF-8 are read as U+FFFD), and a `Content-Type` with
  such a byte still decides how the body is read. Found by the OWASP CRS regression tests
  run through go-ftw (test 941110-8); present since the gateway's first version. If you
  run an earlier build in prevent mode, treat header-borne attacks as uninspected.

- **WAF: script URIs in link attributes, XInclude fetches.** `script_uri_attribute` (7): a
  `javascript:` / `vbscript:` / `livescript:` URI as `href`, `src`, `action`, `formaction`,
  `data`, `background` (`<a href="vbscript:MsgBox 1">` scored 3: VBScript calls take no
  parentheses). `xinclude_href` (3): an `xi:include` element with an `href`, with
  `xinclude` (5).

- **WAF: wrapped commands and PHP calls (CRS PL1 71.4 % → 72.4 %).** A dangerous command run
  through another (`time sh -c whoami`, `watch -n 1 sh -i`, `nohup bash -i`, `sudo -u root
  bash -c id`) adds `shell_wrapped_command` (the shell analyser now looks through `time`,
  `watch`, `nice`, `nohup`, `timeout`, `sudo`, `xargs`, `busybox`, … and their flags); prose
  with the same words has no shell arguments. `php_high_risk_call` (7): `system`, `exec`,
  `passthru`, `shell_exec`, `popen`, `proc_open`, `assert`, `create_function`, … called with
  a string, variable or number or with nothing, comments allowed before the parenthesis
  (`exec/*x*/('id')`); `php_short_echo`: `<?=` before an expression. PHP function names
  from the CRS list are also found with a comment before their parenthesis, and called with
  PHP's argument syntax (a string, variable or number, or `()` followed by code:
  `posix_getpwuid('foo', 25)`, `get_defined_functions()[0]`) add `php_function_call_args`
  (2); prose (`use base64_decode() to`) and identifiers (`array_map(fn, xs)`) don't.

- **WAF accuracy (CRS PL1 64.6 % → 71.4 %, all levels 54.6 % → 59.3 %, blocked negatives
  unchanged, benign corpus unchanged).** File names in upload headers (`X-Filename`,
  `X_Filename`, `X.Filename`, `X-File-Name`) get the checks of a multipart file name
  (server scripts, restricted and config files, PHP session files). Cookie names are
  inspected like query parameter names (`java.lang.Runtime=…`). Configuration of AI coding
  assistants in the URL path (`/.cursor/mcp.json`, `/.claude/`, `/.continue/`, …; new list
  `data/ai-assistant-files.data`) is a restricted file. A value that starts by chaining a
  command (`;ps`, `&& id`, `;perf --version`) adds `shell_leading_separator`, when the
  command is on its own or has a shell's arguments. Narrower, fixing false positives:
  restricted file names in uploads must end at a boundary (`abc.botox.jpg` is no `.boto`),
  `php` extensions are `php` plus digits (`safe.phpinfo` is no script), and a Markdown table
  row (`| id | name |`) is no pipeline into `id`.

- **WAF: two red-team bypasses closed.** A column comparison after a number with SQL
  comments for spaces (`1/**/OR/**/hidden=1` scored 2, `1 OR hidden=1` 7): the
  column-breakout check reads `/*…*/` as a space (a MySQL versioned comment keeps its
  content). A bare command in backticks glued to the argument before it
  (`` 127.0.0.1`id` ``, 4 like Markdown inline code): new indicator
  `backtick_command_glued` (7), for a letter, a digit or `=` right before the backtick;
  Markdown's space before inline code and MySQL's `` users.`id` `` stay at 4.

- **WAF panic on a crafted URL host** (medium, found by the 24 h fuzz run): a host with a
  `0x` part holding a non-ASCII character, such as an invalid byte decoded to U+FFFD
  (`ftp://0xet x\xff/`), made the SSRF analysis cut the hex digits through the character
  and panic. The request's task died instead of being judged. A `0x` part that isn't hex
  digits is now no number, as it was meant to be. Both crash inputs are regression tests
  (`crates/waf/tests/fuzz_crashes.rs`) and fuzz seeds.
- **Multipart delimiters** (medium, since multipart parsing was added): `--boundary` was
  taken as a delimiter anywhere, so the WAF and the application's parser disagreed on
  where parts begin and end. `x--boundary--` in a value made the WAF stop while Go, PHP,
  Werkzeug and busboy read the next part; `\r\n--boundaryx\r\nx: <payload>` in a value
  read as a header block (headers are not inspected as values); and a part after the
  closing delimiter, which PHP parses, was ignored. Each scored 0. A delimiter is now
  matched as RFC 2046 defines it: at the start of the body or of a line, followed by
  `--` or by transport padding and a line break. Parts after the closing delimiter are
  inspected and add the anomaly `multipart_part_after_close` (5). A delimiter line that
  a bare LF precedes in a body whose lines end in CRLF is the anomaly
  `multipart_bare_lf_delimiter` (7): Go reads it as content and PHP as a new part, so one
  of them sees a header block or a field that the other reads as a value or file content.
- **WAF padding bypass** (high): each value was cut at 8 KiB and the gateway inspected only
  the first `inspect_body_bytes` (64 KiB) of a body, but forwarded all of it, and nothing
  recorded that part went unread. A payload behind 9 000 junk characters in a form or
  JSON field, or behind 64 KiB of padding in the body, scored 0. Multipart bodies past 256
  parts were cut the same way. Now:
  - values longer than 8 KiB are inspected in 8 KiB windows that share at least 1 KiB (a
    window starts at a word where one starts in the 256 bytes before that), up to
    `Inspector::max_value_len` (64 KiB, or `inspect_body_bytes` if larger in the gateway);
  - the gateway hands the inspector the whole body. Limits apply to the bytes received:
    invalid UTF-8 (read as U+FFFD, 3 bytes) and UTF-16 text that decodes to longer text
    don't count twice;
  - a body longer than `inspect_body_bytes` is inspected up to that size. If it is
    **parameters**, the request gets an `inspection_limit` finding (7, class `protocol`),
    which blocks in prevent mode. Parameters are a form, JSON, XML or multipart body by
    its declared type, and any body whose content reads as JSON or as a form, whatever
    the type: the client picks the header, and Go's `json.NewDecoder(r.Body)`, PHP's
    `json_decode(file_get_contents('php://input'))` and Flask's `get_json(force=True)`
    don't look at it (a padded JSON body sent as `image/png` used to pass). A small body
    that reads as a form under another type is inspected as a form;
  - a body that is a **file** (binary content, plain text or CSV under any type but form,
    JSON or XML, including none: `curl -T`) is not flagged; its first
    `inspect_body_bytes` are inspected, and binary content is searched whole for server
    code. A form body is a form whatever it holds: frameworks read `&q=` out of binary or
    CSV-looking padding too, so `curl --data-binary @file` without a type (it sends
    `application/x-www-form-urlencoded`) is flagged past the limit; send the file's own
    type, or `-T`;
  - multipart bodies are parsed whole and part by part (nothing is kept from a part once
    it has been inspected): fields after a large file are inspected; fields, part names
    and file names count against `inspect_body_bytes` (past it, `inspection_limit`), file
    content doesn't; a part's header block is read up to 8 KiB (longer: `inspection_limit`);
    at most 256 fields and 1 024 parts in all (more: `inspection_limit`), so an upload of a
    few hundred photos is parsed whole. Every binary file (multipart or raw) is searched
    whole for server code. Text files are inspected up to 64 KiB each while together they
    stay within a budget of `inspect_body_bytes` of their own, so a body of many large
    text files costs no more than a body of parameters; later text files are not
    inspected and not flagged;
  - a part with an empty file name (`filename=""`) is a field: Go and ASP.NET Core give it
    to the application as an ordinary value. A file with a stray NUL byte is still text
    (one leading NUL used to make it binary, so only server code was looked for);
  - a value longer than `max_value_len` gets the finding at its own location, so
    `exclude_params` can scope it; a body over the limit gets it at `body`;
  - a WAF block for `inspection_limit` alone doesn't count towards a ban: a client whose
    bodies are too large to inspect is refused each time, not banned;
  - new key `[waf] flag_oversize` (default `true`). **Migration:** if your application
    accepts bodies of parameters larger than 64 KiB (bulk JSON APIs, large rich-text
    posts, base64 images in JSON), raise `inspect_body_bytes` for them, exempt the route
    with a `skip_waf` rule (`exclude_params` can't: the rest of the body may hold any
    parameter), or set `flag_oversize = false` to keep the old behaviour (only the first
    `inspect_body_bytes` inspected, the rest unseen);
  - `inspect_body_bytes` and `flag_oversize` change on a reload like every `[waf]` key.
  New library type `InspectLimits` (`#[non_exhaustive]`: start from `default()` and use the
  `with_*` methods), fields `Inspector::max_body_len` and `Inspector::flag_oversize`, and
  `Inspector::inspect_with(&request, InspectLimits)` for callers that share one inspector
  while their caps differ or change (the gateway does); `max_value_len` now defaults to
  64 KiB (was 8 KiB).

- **Dependencies** (found by the new `cargo-deny` CI job): `lru` 0.12.5 → 0.19.1
  (RUSTSEC-2026-0002, an unsound `IterMut`, and RUSTSEC-2026-0253, a use-after-free if a
  key's `Drop` panics during `pop()`; Pattern-Guard's keys are integers, strings and IP
  addresses, whose `Drop` never panics) and `crossbeam-epoch` 0.9.18 → 0.9.21
  (RUSTSEC-2026-0204; only used by the benchmark library).

WAF bypasses found in an internal security review (regression tests in
`crates/waf/tests/bypass_regressions.rs`):

- **Unknown content types**: a body with a content type outside form / JSON / multipart /
  XML / `text/*` was not inspected at all, so one header switched the WAF off for the
  body. It is now inspected (walked as JSON when it is JSON); binary bodies are searched
  for embedded server code.
- **Charsets**: UTF-16 / UTF-32 bodies (declared, with a byte-order mark, or detected by
  RFC 4627 null bytes) are transcoded before inspection; they used to be read as UTF-8
  garbage. A charset that hides content (EBCDIC such as `ibm037`, UTF-7, unknown labels)
  scores 7 (`body_charset`, class `protocol`).
- **SQL injection** from a numeric context into a comparison on a column (`1 OR
  username='admin'`, `0 OR id IN (SELECT …)`, `1 OR name IS NOT NULL`) scored 0; it now
  scores 7 (`sql_column_breakout`).
- **Overlong UTF-8** percent-encoding (`%c0%ae`, `%e0%80%af`) is folded to the ASCII it
  encodes, so `../` traversal hidden that way is seen.
- **Headers**: `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`,
  `Forwarded` and `Origin` get full inspection (they were checked for JNDI only). In these
  headers and in `Referer`, SSRF / RFI indicators no longer apply, so a development
  `http://localhost:3000` origin or referer is no longer logged as SSRF.
- **Uploads**: with both `filename` and `filename*`, both names are checked.
- **WAF CPU exhaustion** (critical): on random-looking values (e.g. 8 KiB of random
  punctuation) the combined indicator automaton fell back to a slow engine (~200 ms per
  value), and there was no limit on values per request: one ~430 KB request cost ~7 s of
  CPU and a few of them stalled the gateway. Long, diverse values (and the rest of a request
  that has spent 2 ms in the automaton) are now matched one regex at a time, with identical
  results; identical decoding variants are scanned once; at most 8 192 values are inspected
  per request, more is flagged `inspection_limit` (7). Worst case now ~35–45 ms; a typical
  request got faster (~15.5 µs).
- **Large and deep JSON**: the walk stopped silently after 1 000 items per level and at depth
  32, so a payload in item 1 001 or behind 1 000 keys was never seen. JSON is now walked to the
  request's value budget (a key or string inspected clean is not inspected again in that
  request, so bulk payloads stay cheap); deeper than 64 levels is flagged `json_too_deep` (7).
- **WAF panic**: a shell-like value with a multi-byte character after `-` (`;cat -é`, in a
  query, form field, cookie or User-Agent) panicked the connection's task.
- Multipart header parameters: an O(n²) scan on quoted values full of `;` is now linear.
- **Disguised path traversal**: look-alike dots and slashes (`%uff0e`, `%u2215`, `／`) and
  hex notation (`0x2e0x2e0x2f`) are folded to `../`, and a traversal that only appears once
  the dots are decoded (`%2e`, double encoding, overlong UTF-8, entities, look-alikes) scores
  `disguised_traversal` (5): browsers and HTTP libraries never encode `.`. Plain relative
  paths (`../img/logo.png`, a browser's `..%2Fimg`) are unchanged.
- **OS file paths as a whole value** (`/etc/passwd`, `.ssh/id_rsa`, `c:\boot.ini`,
  `file:///etc/hosts`): a parameter that is nothing but the path of a known OS file adds
  `lfi_path_value` (4) to the CRS file-list hit, enough to block. The same path inside a
  sentence is not affected. LFI hold-out (never tuned on): 34.7 % → 84.0 %.
- **SQL injection**: fragments that are attacks as a whole value (`OR x=x`, `AND deleted = 0)`,
  `ORDER BY 3--`, `HAVING 1=1`), time-based probes without a call (`select pg_sleep`,
  `WAITFOR DELAY '`), MySQL scientific-notation evasion (`1.e(ascii)`), a value that is a
  system catalog name, and look-alike quotes (`’`, `′`, `ʼ`, folded to `'`). Development SQLi
  90.7 → 95.0 %, CRS 942 42.8 → 45.7 %, hold-out SQLi 72.9 → 75.0 %; benign unchanged.
- **PHP filter chains** (`convert.iconv.UTF8.CSISO2022KR|convert.base64-decode…`, the
  2022 RCE technique) score 7 (`php_filter_chain`).
- **RFI parameter names** are compared case-insensitively (`_CONF[path]=https://…`,
  `mosConfig_absolute_path=…`).
- **Command substitution in a header** (``User-Agent: Mozilla/5.0`id` ``) adds
  `header_command_substitution` (4): it used to score 4 in total.
- **False positives found by the pinned benign corpus** (`scripts/fetch_eval_data.sh`):
  real User-Agents with the Indonesian locale (`(Linux; U; Android 4.4.2; id; …)`, UC Browser,
  BlackBerry) looked like a chained `id` command and were blocked; language tags alone in a
  User-Agent comment are now ignored (`$(id)` and other attacks still block). A single-quoted
  `charset='utf-8'` was flagged as an unknown charset.
- Cost of the bypass fixes above: a typical request took ~19 µs instead of ~17.5 µs before
  the CPU fix brought it to ~15.5 µs (`inspect_bench`).

WAF bypasses found by the red-team harness (`tools/redteam`; regression tests in
`crates/waf/tests/bypass_regressions.rs`):

- **Content-type confusion**: a JSON body sent as `text/plain` (or `text/html`, XML) was
  inspected as one value, so `{"id":"1 OR 1<=>1"}` got through although the same value
  blocks as a query, form or JSON field; a form body sent as JSON or text, and JSON sent as
  a form, were read the wrong way too. A body is now read by its shape as well as its
  declared type: one that starts like a JSON object or array and parses is walked as JSON
  whatever the type, and one that starts like a form (`name=…`) is also read as form fields.
  Input caps unchanged.
- **Shell wildcard evasion**: wildcards in place of the letters of a command or file
  (``127.0.0.1`/u?r/b?n/i?` ``, `;/???/??t /???/p??s??`, `/bin/c?t /e*c/pa*wd`) scored 0.
  In command position (the start of a value, after a separator, inside backticks or `$(`), a
  wildcard path that resolves to a command in a standard `bin` directory adds
  `shell_glob_command` (4), and a wildcard argument that resolves to a sensitive file
  `shell_glob_file` (4). Wildcards that only extend or replace a whole name (`*.log`,
  `py*`, `/**/`, `.gitignore` lines), question marks in prose and URLs don't count.
- Measured: CRS attacks 54.32 → 54.56 % (932 remote code execution 34.93 → 36.07 %,
  PL1 64.51 → 64.55 %), CRS negatives unchanged, `waf_eval` development and benign
  unchanged (1 of 17 719); hold-out unchanged (96.2 %). Red team: the rotating and
  proof-of-work scenarios no longer find a vulnerability (were 1 of 6 each).

Gateway issues found in the same review:

- **Behavioural engine: shared evidence can challenge, not block.** Evidence innocent
  clients share (a network's or user agent's failures and new arrivals) or that every first
  contact has (`actor_new`, `cold_write`) no longer blocks on its own: such a request gets
  `Challenge` (reason `shared_evidence_only`), and a cooldown earned that way challenges
  too. An attacker copying a popular browser's user agent no longer gets its users blocked
  and banned, and a password manager's or app's first login is challenged, not blocked.
  `realworld_eval` (seeds 7–9): legitimate requests blocked 0.13–0.17 % → 0.03–0.06 %;
  stopped, detection and every attack's blocked-or-challenged rate unchanged.
  `Decision::Challenge` can now appear without `challenge_below`.
- **Engine and log replay** (behaviour unchanged, `realworld_eval` identical):
  - `pattern-guard replay` / `train` no longer panic on hostile access-log lines (out-of-range,
    NaN or huge timestamps, non-ASCII time zones are parse errors); in the combined format
    the Basic-auth user name can no longer set the event time, nor an escaped `\"` the
    status; `logs::ReplayOrder` skips unconfirmed far-future and badly out-of-order
    records, so one injected line can no longer freeze the replay clock (3 580 of 7 201
    benign requests were stopped after one).
  - The client and actor tables are keyed by 64-bit hashes: 300 KB user agents could take
    ~14 GiB, now ~43 MiB for 50 000 clients.
  - Request preparation runs before the engine's lock, now held ~0.8 µs per call whatever
    the request size: one client sending 400 KB user agents used to cut other traffic from
    ~197 000 to 23 requests/s (3 threads); now ~655 000.
- **Challenged form POSTs**: a browser that met a challenge on a `POST` (e.g. a login form
  under `[[logins]]` with the default `challenge`) got a JSON 403 and was stuck. It now gets
  the proof-of-work page; a same-origin URL-encoded form is sent again once solved
  (`verify?…&j=1` returns 204 + the cookie), other browser POSTs return to their form page.
  Cross-site POSTs are never re-sent, which would defeat SameSite cookies and Origin-based
  CSRF checks. API clients still get JSON.
- **Client identity**: the `X-Forwarded-For` sent upstream is rebuilt from the resolved
  client (`<client>` for a direct client, `<client>, <trusted hops>, <peer>` behind trusted
  proxies), so entries a client forged no longer reach the application; a non-XFF
  `client_ip.header` (e.g. `CF-Connecting-IP`) is set to the client. The client IP is
  resolved from every line of `client_ip.header`, not only the first.
- **Operations and logins**: `form:` / `json:` identifiers are read whatever the declared
  Content-Type (charsets and UTF-16, multipart forms, JSON sniffing, form/JSON
  cross-matching), so switching the Content-Type no longer evades login lockout, budgets or
  replay protection. The body is read once per request in one streaming pass without
  building a JSON tree (a 10 MiB body cost ~160 MiB per field).
- **Budgets spent for a victim**: a per-account token is given back when the request is not
  forwarded or the application answers 401 / 403, so anyone who knows a public identifier can
  no longer exhaust another account's budget with requests that are blocked or refused.
- **Encoded paths walked around policies**: rules, rate limits, operations, logins, traps,
  restricted extensions and `waf.exclude_paths` matched the raw path, while applications
  decode it. `/%61dmin`, `/ADMIN`, `//admin`, `/x/../admin`, `/dump%2Esql` and
  `/health/..;/app` evaded a rule or reached an exemption. Paths are now matched raw and
  canonical (`policy/path.rs`): protections apply when either form matches (ignoring
  case), exemptions only when both match. Query-string rules match the raw and the decoded
  query the same way.

### Changed

- **Gateway limits** (security review H5, H1, H2, M4):
  - new `[limits]` keys: `body_read_timeout_secs` (30) and `body_min_bytes_per_sec` (1024):
    a body that stops keeping up gets 408; `max_buffered_body_bytes` (256 MiB): a global
    budget for buffered bodies, over it 503 + `Retry-After`; `max_requests_in_flight_per_ip`
    (256, per resolved client IP, also behind trusted proxies): over it 429; `max_bans`
    (100 000) and `max_intel_entries_per_source` (500 000): the reputation store is capped
    per source and evicts the entry closest to expiry; IPv6 bans sharing a /64 are merged;
    `decision_log_queue_bytes` (16 MiB).
  - a `Content-Length` over `max_body_bytes` is refused before reading; broken or abandoned
    bodies get 400 instead of 413; all gateway refusals send `Connection: close`.
  - decision-log values a client controls are truncated (field names unchanged); at most 16
    WAF findings per line, `pattern_guard.waf_omitted` counts the rest.
  - rate-limit buckets are keyed by a keyed 64-bit hash; requests refused by `[protocol]` are
    not recorded in the inventory, templates are cut at 512 bytes, `/inventory` is serialised
    outside its lock; `/bans` lists merged bans as `prefix/64`, soonest-expiring first.
  - metrics: `pattern_guard_requests_rejected_total{reason}`,
    `pattern_guard_buffered_body_bytes`, `pattern_guard_decision_log_dropped_total`,
    `pattern_guard_intel_evicted_total`.
  - measured: 40 stalled 10 MiB uploads +405 MiB growing → capped by the budget; 2 M bans
    +937 MiB → 100 000 entries (+47 MiB); 1 000 huge API keys +297 → +6 MiB; a 300 KB Host
    with a stalled log writer +301 → +11 MiB; a 31 KB cookie's log line 247 KB → 3.5 KB.
- `pattern_guard::features::Prepared` gains `actor`, `client`, `ip`, `write`, `read` and
  `Prepared::new`; `FeatureEngine::observe_request` / `observe_response` take `&Prepared`
  instead of `&Event`. `normalize::is_probe_path` scans the first 2 KiB of a path. Log
  timestamps must lie between 1970 and 9999.

### Fixed

- **With `[tls]`, a connection that never starts a request is counted** in
  `requests_rejected_total{reason="header_timeout"}` also when rustls had buffered the
  client's first bytes with its handshake (common with HTTP/2): the connection was closed
  as it should be, but not counted. The plain-TCP path is unchanged. The body budget test
  no longer fails when the refused upload's unsent rest meets the gateway's reset; it now
  also checks that the upstream got only the body sent after the budget was released.
- **A WebSocket tunnel now counts towards `limits.max_connections_per_ip`** for its whole
  life, as the docs said. Before, its slot was given back when the connection was handed
  to the tunnel, so one address could open tunnels up to `max_tunnels`.
- **With `[tls]`, a connection must start its first request within
  `limits.header_read_timeout_secs`** after the handshake. Before, a client that sent
  nothing, or half the HTTP/2 preface, kept its connection until it closed it, over
  HTTP/1.1 and HTTP/2 alike. Half a preface is counted as `reason="header_timeout"`.

- **Answers read for inspection have a memory budget** (gateway): `[response_inspection]`
  and `[exploit_detection]` (up to `max_bytes` each) and `[deception]` pages and
  robots.txt (up to `max_body_bytes`) read answers before passing them on, with no cap in
  total, so that memory grew with the number of answers in progress (computed, not
  measured: about 8 GiB at a 65 536-descriptor limit). New
  `limits.max_buffered_response_bytes` (default 256 MiB, 0 = unlimited, never below one
  answer's cap, reloadable): bytes are reserved as they are read and given back once
  handed to the connection. An answer that would go over it is passed on unread, the part
  already read first: no leak check, origin-secret redaction, body-based exploit check or
  decoys; status, latency and `Content-Length` are still judged. New metric
  `pattern_guard_unread_responses_total{reader="inspection"|"deception"}`. No log field
  or layer changed. Tested by us only (unit and end-to-end), not on live traffic.

- **Docs: detect mode is documented as it behaves.** It enforces no layer's decision, but
  it is not a pass-through. Before any layer runs it still refuses bodies over
  `max_body_bytes` (413), slow bodies (408), the body budget (503), broken framing (400)
  and `[limits]` (429, dropped connections). It still rewrites headers
  (`[response_headers]`, `forward_scores`), records trap and decoy bans, and lets
  `[deception]` inject decoys. New GATEWAY.md section "What detect mode still does"; the
  README, DEPLOYMENT.md, the `Mode::Detect` doc comment and the example config no longer
  say it blocks nothing or never interferes. Found on a live deployment: an upload larger
  than `max_body_bytes` would get a 413 in detect mode.
- Docs: `[challenge] enabled = false` lists every challenge that becomes a block (a
  `[[logins]]` lockout then answers 429, fake crawlers, CrowdSec `captcha`, `[bola]`).
  Also documented: `[response_inspection] action` defaults to `block`, `[bola] enabled`,
  and trap and decoy bans are made even with `[bans] enabled = false`.
- Docs: GATEWAY.md lists all 17 `pattern_guard.layer` values (`challenge_list` was
  missing); HTTP/2 to an `https://` upstream is described where the docs said HTTP/1.1
  only; FEATURES.md and ROADMAP.md statuses match the code.

- **Nightly fuzzing never ran**: the prebuilt cargo-fuzz in CI is a musl build, which
  builds for `x86_64-unknown-linux-musl` by default, a target nightly has no standard
  library for. `fuzz.yml` now passes `--target x86_64-unknown-linux-gnu`.
- **The `config` fuzz target didn't build** after the gateway state split (it named the old
  `RateLimiter`). It now fuzzes `Compiled::compile`, which also runs `validate()` as a
  reload does, and the stable CI job type-checks `fuzz/` on every push.
- **WAF**: every `Inspector::new()` leaked the five indicator patterns it builds from the
  shared command and MongoDB-operator lists (~1.3 KB, `Box::leak`). They are owned now.
  LeakSanitizer reported it on the first input of every WAF fuzz target. Detection is
  unchanged (`waf_eval` and `crs_eval` output identical).
- **Gateway**: a request to `/.pattern-guard/verify` whose `r=` value had a non-ASCII byte
  right after `%` made the connection's task panic (the decoder sliced a string inside a
  UTF-8 character). The gateway's two percent-decoders are now one byte-based
  `util::form_decode`.
- `pattern-guard-gateway` now takes the workspace version (was `0.1.0`).

## [0.3.0] - Unreleased

The engine is rebuilt around an adaptive, explainable ML model. Tested against
realistic mixed traffic (`examples/realworld_eval.rs`): legitimate requests stopped
went from 11.9% to ~0.3%, attack requests stopped from 52% to ~98.5%. See docs/ML.md.

### Breaking

- New `Decision::Challenge` variant (only produced when `challenge_below` is set);
  exhaustive `match`es need an extra arm.
- `Event` has new public fields `ip`, `user_agent`, `fingerprint` (use the builders
  `with_ip` / `with_user_agent` / `with_fingerprint`). Struct-literal construction breaks.
- Rule thresholds (`burst_max_events`, `repetition_max_count`, `hopping_max_targets`,
  `weight_max_total`) are now `Option`s and **opt-in**: unset means the rule is off
  instead of using defaults. Configs that set them explicitly behave as before.
- Default `mode = "hybrid"`: the adaptive engine runs in addition to your rules. Set
  `mode = "rules"` for the 0.2 behaviour.
- Default `time_source = "event"`: windows use `Event::timestamp` (monotonised) instead
  of the process clock, so logs can be replayed. Set `time_source = "system"` for 0.2
  behaviour.
- `max_actors` now defaults to 100 000 (was unbounded).
- `risk_combine = "weighted_sum"` is now a probabilistic OR (`1 − Π(1 − r)`), so extra
  evidence can only raise risk (0.2 averaged, which could lower it).
- `repetition_max_count` counts the *current* (action, target) instead of the maximum
  over all targets.
- Config bands and thresholds are validated at load (`Error::ConfigInvalid`).
- `Tracker` is no longer constructible from outside the crate.

### Added

- Adaptive engine (`features.rs`): streaming, constant-memory features per actor,
  subnet, client fingerprint and route; learned per-route baselines with asymmetric
  adaptation against baseline poisoning; route surges only count together with
  actor/client evidence.
- Explainable model (`model.rs`): logistic regression stored as TOML; built-in model;
  `Guard::with_model`, `[guard].model`.
- `Guard::assess` → `Assessment { decision, risk, bot_score (1–99), model_risk,
  rules_risk, reasons, features }`.
- `Guard::observe_response(&event, status)` — failure ratios feed the model.
- `Guard::new(Config)`, `Guard::from_toml_str`, `Config::from_toml_str`, `Config::default`.
- Cooldown after repeated blocks (`cooldown_secs`, `cooldown_after_blocks`), trusted
  actors (`trusted = true`), `challenge_below`, `[guard.adaptive]` settings.
- Route templating (`/product/123?x` → `/product/{n}`) and scanner probe-path list.
- CLI: `pattern-guard replay` (JSONL / nginx combined, accuracy report with labels) and
  `pattern-guard train` (scenario balancing, mimicry augmentation).
- `logs` module for parsing JSONL and combined access logs.
- Traffic simulator, `examples/gen_traffic.rs`, `examples/realworld_eval.rs`.
- docs/ML.md.

### Fixed

- Two requests ~`interval_secs` apart were blocked (interval rule now needs ≥ 5 gaps).
- Replaying logs collapsed all events into one instant and blocked light users.
- Each check copied and scanned the whole window: 156 µs per check after 1 000 flood
  events, 5.6 ms after 20 000. Now O(1) amortised and memory per actor is bounded.
- Unbounded memory growth by default.

## [0.2.0] - 2026-05-18

### Breaking

- `GuardConfig::actors` is now `HashMap<String, ActorOverride>` instead of
  `HashMap<String, GuardConfig>`. Per-actor entries no longer pull in serde
  defaults for unset fields; they inherit from `[guard]` correctly.
- `GuardConfig::risk_combine` and `EffectiveConfig::risk_combine` are now the
  typed enum `RiskCombine { Max, WeightedSum }` instead of `String`. Invalid
  values in TOML are rejected at parse time. The existing `"max"` and
  `"weighted_sum"` literals continue to deserialize.
- `Tracker::new` now takes `(max_window_secs: u64, max_actors: Option<NonZeroUsize>)`.
  Library callers who constructed `Tracker` directly will need to update.
- CLI: unknown flags now error instead of being silently skipped.

### Added

- `[guard].max_actors` (optional `NonZeroUsize`): caps the number of distinct
  actors retained in memory with LRU eviction. Omit for unbounded behaviour
  (the 0.1.0 default).
- CLI accepts the command after flags without requiring `--`, e.g.
  `pattern-guard --config guard.toml my_script.sh`.
- New tests covering interval-risk regularity vs irregularity, weighted-sum
  averaging, per-actor inheritance, invalid `risk_combine` rejection,
  `max_actors` parsing, LRU eviction, CLI argument parsing.
- Compile-time `Send + Sync` assertion on `Guard`, `Event`, `Decision`.
- Criterion benchmark (`benches/check_bench.rs`).
- Integration test for the CLI binary (`tests/cli_integration.rs`).

### Changed

- Tracker windowing now uses a monotonic `Instant` stamped at `record()` time
  instead of the caller-supplied `Event::timestamp` (`SystemTime`). Wall-clock
  jumps (NTP, leap seconds) no longer affect eviction. `Event::timestamp`
  remains `SystemTime` on the public API.
- Per-actor LRU insert path reduced from three hashmap lookups to one
  (`get_or_insert_mut`).
- `EffectiveConfig` is now `Copy`.

### Removed

- `unsafe impl Send for Guard` / `unsafe impl Sync for Guard`. The compiler's
  auto-trait derivation already provides both; the manual `unsafe impl` was
  redundant and unsafe-by-name without justification.
- `anyhow` dependency (was unused).

### Fixed

- Per-actor overrides correctly inherit unset fields from `[guard]`. In 0.1.0,
  the `unwrap_or(self)` pattern only applied when an actor had no entry at all;
  any defined entry silently filled missing fields with `serde` defaults
  (e.g. `window_secs = 300`) instead of the parent values.

### Migration notes

For users upgrading from 0.1.0:

- **Library users:** if you constructed `GuardConfig` or `Tracker` by hand,
  the type signatures changed; see the Breaking section. The recommended path
  (`Guard::from_config_path(...)` → `guard.check_with_risk(&event)`) is
  unchanged.
- **TOML config files:** no changes required. Existing `risk_combine = "max"`
  and `risk_combine = "weighted_sum"` continue to work. Per-actor overrides
  may now produce slightly different effective configs because unset fields
  inherit from `[guard]` rather than serde defaults — this is the bug fix
  above.
- **CLI users:** if any wrapper scripts passed unknown flags expecting them to
  be silently skipped, those now exit with an error message.

## [0.1.0] - 2026-02-01

Initial public release.
