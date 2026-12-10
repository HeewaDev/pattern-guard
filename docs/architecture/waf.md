# WAF internals (`crates/waf`, crate `pattern-guard-waf`)

The WAF decides whether *a value inside a request* is an attack payload. It is
synchronous and stateless per request. An `Inspector` is built once (compiling its regex
indicators, 152 in `indicators/` on 2026-12-10, and its Aho-Corasick automata) and shared
across threads.

Detection results and their history are in [../FEATURES.md](../FEATURES.md) and
[../RESEARCH.md](../RESEARCH.md). Tuning from the operator's side is in
[../gateway/waf.md](../gateway/waf.md#waf-tuning).

## Public API

| Item | Purpose |
|---|---|
| `Inspector::new()` | Compile all indicators. Expensive: do it once |
| `Inspector::inspect(&HttpRequest) -> Inspection` | Walk a whole request and return one `Finding` per suspicious value |
| `Inspector::inspect_with(&HttpRequest, InspectLimits) -> Inspection` | The same within caps given per call, so one inspector serves callers whose caps differ or change (the gateway takes them from `[waf]` on every request, so they reload) |
| `Inspector::inspect_observed(&HttpRequest, InspectLimits, &mut dyn FnMut(&ValueView))` | `inspect_with`, and calls the closure for every inspected value with its normalised form and its top class and score, even below `min_score` (the gateway's near-duplicate detection) |
| `Inspector::inspect_excluding(&HttpRequest, InspectLimits, &[&Exclusion], Option<observer>)` | Leaves out what the `Exclusion`s (locations, indicator names, classes; `exclusion.rs`) exclude, where each indicator is added to a value's score (`Scan::excluded`), so the value keeps its other indicators; non-value findings are dropped when all their indicators are excluded. `Inspection::excluded` lists the exclusions that left something out |
| `Inspector::inspect_value(location, raw, form) -> Option<Finding>` | Score a single value (`form = true`: `+` means space) |
| `Inspector.min_score` (3.0) | Findings below it are dropped |
| `Inspector.max_value_len` (64 KiB), `.max_body_len` (64 KiB), `.max_file_len` (64 KiB), `.flag_oversize` (true); `Inspector::limits()` | The caps `inspect` uses (see [Input caps](#performance)). Past one, the request gets an `inspection_limit` finding unless `flag_oversize` is off |
| `InspectLimits` (`#[non_exhaustive]`) | The same caps as a value, and the paranoia level: `InspectLimits::default().with_max_body_len(n)` (also `with_max_value_len`, `with_max_file_len`, `with_flag_oversize`, `with_paranoia`); fields can be read and assigned. The gateway passes `inspect_body_bytes` (128 KiB by default) as `max_body_len` |
| `HttpRequest { path_and_query, headers, content_type, body }` | What the inspector needs. Borrowed; pass the whole body, the inspector keeps to `max_body_len` itself |
| `Finding { class, score, location, indicators, sample }` | `score` is 0–10; `sample` is the decoded value, truncated to 160 bytes |
| `Inspection::{max_score, top}` | Helpers |
| `AttackClass` + `as_str()` | 21 classes. The names are logged and used as metric labels |
| `Exclusion`, `glob` | What `inspect_excluding` leaves out (`exclusion.rs`) |
| `decode(raw, form)` | The normaliser on its own |
| `body_text(body, content_type)`, `form_fields(body, content_type)` | A body as text, the way the application reads it; its form fields (URL-encoded or multipart), decoded once |

Suggested thresholds: log at ≥ 4, block at ≥ 7. These are the gateway defaults, `waf.log_score` and `waf.block_score`.

## Module map

| Path | Responsibility |
|---|---|
| `inspect/` | `Inspector` (`mod.rs`). `request.rs` walks a request's parts, `body/` reads a body by its shape (form, JSON, XML, multipart, files), `value.rs` cuts a value into windows, `score/` scores one window (`variants.rs`: the decodings and the readings of a path; `matches.rs`: the indicators; `analysers.rs`: the word lists and analysers; `context.rs`: what a location changes), `inert/` clears look-alikes, `session.rs` finds session fixation, `limits.rs` and `scan.rs` hold one request's budget and state |
| `decode/` | Server-like decoding. `escapes.rs`: `%XX` ×≤4 with overlong UTF-8 of two to six bytes folded to ASCII, `%uXXXX`, HTML entities, `\uXXXX` / `\xHH`. `iis.rs`: URL escapes as the IIS 4/5 decoder read them, for the readings of a path only (see [the per-value pipeline](#the-per-value-pipeline-inspect_value_filtered)). `encodings.rs`: base64 variants, UTF-7. `lookalikes.rs`: look-alike brackets folded to HTML, look-alike dots, slashes and `0x2e` folded to a path. `path.rs`: a value as a file API opens it (`\` as `/`, `..;/`, repeated slashes; `%uF025` and `%uEFC8` as separators where they join two parts), and the climb a filter that strips `../` leaves |
| `body.rs` | A body as text: byte-order marks, the declared charset, UTF-16 / UTF-32 transcoding (also undeclared, by RFC 4627 null-byte detection), `body_charset` for charsets that hide content (EBCDIC, UTF-7, unknown) and for two different charsets; a content coding in the charset slot (`charset=gzip+enc`) is no charset in any lookup, so the body is read as the default charset, unflagged |
| `indicators/` | `AttackClass` and the weighted regex indicators (`Indicator { class, name, weight, pattern, paranoia }`), one file per family (`sql.rs`, `xss.rs`, `traversal.rs`, `shell.rs`, `php.rs`, `java.rs`, …; `strict.rs` holds the paranoia-2 ones); 152 on 2026-12-10 |
| `lexicon/` | OWASP CRS phrase lists with Aho-Corasick, each with a scope (`Values`, `Path`, `Call`) |
| `sql/` | SQL tokenizer and structural scoring: breakouts, whole-value expressions, function calls |
| `shell/` | Shell-command analyser: undoes evasions, splits commands, scores command words by position (Unix and Windows), resolves wildcard command and file paths |
| `ssrf/` | URL analyser: host normalisation, internal / metadata / obfuscated targets, remote file inclusion |
| `multipart/` | RFC 7578 parser with limits and anomaly detection; upload file-name and content checks |
| `lookup/` | Log4j lookups resolved as Log4j 2 resolves them (nested to any depth, `:-` defaults, `lower` / `upper` / `date`, the `$${` escape), each JNDI lookup kept as `${jndi:<name>}` for the JNDI indicators; bounded in depth, count and characters read |
| `java_serial/` | Java serialized objects (`rO0AB…`, `aced0005…`) decoded and parsed by the grammar of the serialization protocol: a gadget-chain class or a dynamic proxy scores `java_serialized_gadget` (9), an application's own objects pass, an unreadable stream keeps the signature's weight |
| `markup/` | A value read the way a browser's HTML tokenizer reads it (tags, attributes, text): SVG animations that write handlers, breakouts from an attribute or a tag |
| `crlf.rs`, `ldap.rs`, `xml.rs`, `scanner.rs` | Line breaks that start protocol lines (HTTP response splitting, SMTP / IMAP / POP3 commands); LDAP filter injection by the RFC 4515 grammar; an XML document's attribute values and text; security scanners that name themselves in `User-Agent` (CRS 913100) |
| `exclusion.rs` | `Exclusion`: indicator names or classes left out at some locations, applied where each indicator is added to a value's score |
| `data/crs/*.data` | CRS lists, vendored unchanged (Apache-2.0, pinned commit in `data/crs/README.md`), compiled in with `include_str!` |

## Walking a request (`Inspector::inspect`)

| Source | Location string | `form` | Notes |
|---|---|---|---|
| Path | `path` | no | Some indicators are exempt in the path (`dom_sink`, `js_cookie_domain`, `generic_event_handler`); no shell or SSRF analysis |
| Query name / value | `query-name`, `query:<name>` | yes | Names are collected for session-fixation detection |
| `User-Agent`, `Referer`, `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL` | `header:<name>` | no | Full analysis |
| `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `X-Client-IP`, `Forwarded`, `Origin` | `header:<name>` | no | Full analysis: applications log and reflect them (second-order SQLi, stored XSS) |
| | | | `Referer`, `Origin` and the client-address headers carry the client's own, often internal, addresses: no SSRF / RFI analysis or indicators there |
| `Cookie` | `cookie:<name>` per pair | yes | |
| Every other header | `header:<name>` | no | **Only** JNDI / Java indicators (`jndi_only`), so arbitrary headers can't cause false positives |
| Form body | `body-name`, `body:<name>` | yes | `application/x-www-form-urlencoded`, or any other non-multipart body that starts like a form (`name=…`; then also inspected as one value). Every non-multipart body is first decoded to text by `body.rs` |
| JSON body | `json.<path>`, `json.<path>-key`, `json.items[2]` | no | A JSON content type, or **any** non-multipart body that starts with `{` / `[` and parses (JSON sent as `text/plain` or as a form: the client picks the type, and frameworks sniff it). Walked recursively to the request's value budget; deeper than 64 levels gives `json_too_deep` (7). Invalid JSON is inspected as text |
| Multipart body | `body:<field>`, `filename:<field>`, `json.<field>…`, `multipart` | no | See [Multipart](#multipart) |
| XML, `text/*` | `body` | no | The whole (truncated) body as one value, unless it is JSON (above); a form-shaped one is read as fields too |
| No or an unknown content type | `json…` or `body` | no | Inspected anyway (frameworks often parse bodies whatever the declared type): walked as JSON if it starts with `{` / `[` and parses, otherwise one value (and form fields when it starts like a form). Binary content (a raw upload) is only searched for embedded server code (`upload_embedded_php`: 8) |

## The per-value pipeline (`inspect_value_filtered`)

```
raw ─► cut at max_value_len (64 KiB as received; longer → inspection_limit)
    ─► Java serialized streams in it decoded and parsed once, whole (java_serial/)
    ─► 8 KiB windows sharing ≥ 1 KiB, each (inspect/score/):
     ─► decode: URL ×≤4 (overlong UTF-8 folded) · %uXXXX · HTML entities · JS escapes · lowercase · collapse whitespace
     │
     ├─ variants:  [comments removed] [comments → space] [Log4j lookups resolved (lookup/)] [decoded]
     │             + UTF-7 decoding (if it decodes) + look-alike brackets folded (＜ « ‹ ¼ → <)
     │             + look-alike dots / slashes and hex folded (．．∕ 0x2e0x2e0x2f → ../)
     │             + base64 decodings (whole value and fragments, 4 alignments) + data: URI documents
     │             + check: javascript:/vbscript: split by tabs or newlines → js_uri_split (7)
     ├─ readings of a path (for the traversal indicators and the OS-file lists only):
     │             decoded with look-alike dots / slashes folded · as the IIS 4/5 decoder read it
     │             (decode/iis.rs) · that reading folded; each, and the decoded value, also as a
     │             file API opens it and as a `../`-stripping filter leaves it (decode/path.rs)
     │
     ├─ RegexSet      over every variant           (header values: JNDI / Java only)
     ├─ markup        tags and attributes as a browser's tokenizer reads them (markup/)
     ├─ Lexicons      over decoded, comment-free and base64 variants
     ├─ SQL           over decoded                  (it and every analyser below: not for headers limited to JNDI)
     ├─ Shell         over lowercased, newlines kept (not in the path)
     ├─ CRLF / mail   over the value with case kept and the base64 decodings
     ├─ LDAP          over decoded and base64 decodings (not in headers)
     ├─ URL/SSRF      over decoded, with the parameter name (not in the path, Referer, Origin, client-address headers)
     ├─ scanner       User-Agent naming a security scanner (7)
     ├─ extras        NUL byte (7, not for raw bodies) · disguised traversal (5: `../` only after decoding
     │                the dots, which no client encodes) or encoded traversal (3) · stripped traversal (5)
     │                · /*! (4) · /* */ (2) · command substitution in a header (+4)
     │
     ▼
per class: Σ weights of DISTINCT indicator names ─► strongest class ─► cap at 10 ─► ≥ min_score → Finding
```

**The IIS 4/5 reading** (`decode/iis.rs`, 2026-12-09). The classic Unicode and
double-decode traversals (`..%c0%af..`, `%c0%qf`) were built for the IIS 4/5 decoder, and
permissive decoders since have copied it: it read any letter as a hex digit (`g` is 16,
`%1u` is `.`), took a two-byte lead (C0, C1) before any byte as one character (`%c1%1c` is
`\`), and IIS 5 decoded a second time. A value is read that way only where it could differ from
the strict decoding (an escape only that decoder reads, or an escaped overlong lead), and
the reading is kept only when it makes more dots and separators than the strict one, in no
more than a path's length (4 096 bytes). In text a percent sign before letters
(`100%sure`, `%username%`) would read as another byte, so this reading goes to the
traversal indicators and the OS-file lists only, never to the other analysers.

Scoring rules:

- An indicator counts **once per value**, however many variants it matches in.
- Classes are not added together. A value yields **one** finding, for its strongest class.
- At request level, the gateway blocks on the highest finding score (≥ `block_score`).
- Weights encode confidence. A weight of 7 or more blocks on its own, so it is reserved for
  patterns that only appear in attacks. Weak signals (2–4) must combine with others to block. That is
  how "O'Brien" and a sentence starting with "rm -rf" stay below the threshold.

## Analysers

| Analyser | Class(es) | What it recognises | Indicator names |
|---|---|---|---|
| Regex indicators | all | Signatures per class: tags and event handlers, traversal sequences, template syntax, JNDI lookups, XXE entities, Mongo operators, PHP tags and wrappers, Java serialisation, Node / Perl / EL code, prototype pollution. In **random text** (`noise.rs`, below) the ones made of punctuation that random text spells by chance count only beside a word of their language (`inspect/score/noise.rs`): `$(…)`, backticks and `;cmd` (`command_substitution`, `backtick_command*`, `shell_chain`) where they open a command line (a command an injection runs, as the shell analyser counts it there, with words of file and flag characters and at most 5 kinds of symbol: `$(id)`, `` x`ls -la` ``, not `` `rm ?l2b)-i%w$_aoo:` ``); a PHP tag or `$a(` (`php_open_tag`, `php_tag_with_code`, `php_short_echo`, `php_tag_with_execution`, `php_variable_function`) beside a superglobal or a dangerous function called, or a tag followed by a PHP keyword or function, a variable or a backtick command line; `perl_interpolation` where `@{[…]}` calls a Perl function, a code reference or a backtick command line; `tag_event_handler`, `generic_event_handler` and `attribute_breakout_handler` where an event handler browsers run is set (the HTML and DOM lists with legacy and SVG ones, `markup/events.rs`: `onpointerrawupdate`, `onbeforetoggle`, not `onabc`) | 152 (2026-12-10), e.g. `script_tag`, `jndi_lookup` (see `indicators/`) |
| Lexicons (CRS) | PathTraversal, CommandInjection, PhpInjection, JavaInjection | OS files (3, values; +4 `lfi_path_value` when the whole value is that path; glued to the end of a longer name that starts a path segment, `/img/browserconfig.xml`, it is that name where the value has no `..`; in a value not in the path of an http(s) URL with no climb, query or escape before it), restricted files (7, path only; `config.json` and `package.json`, data files pages fetch, only at the web root or behind a climb; the bare `/sys/` only behind a climb; a dot-name such as `.profile` continued inside a longer name, `x.profile_default.png`, is that name), Unix shell words (4), PHP functions followed by `(` (5), Java classes (7) | `lfi_os_file`, `restricted_file`, `unix_shell`, `php_function_call`, `java_class` |
| SQL tokenizer | SqlInjection | A quote breaking out of a string into SQL (7); numeric-context continuation (`1) or (1=1`), also into a comparison on a column (`1 or username='admin'`, `0 or id in (`, `1 or name is not null`: 7); the whole value is a SQL expression (3–4); database functions (3, dangerous ones 5). Values with three plain words in a row are prose. **Random text** (128 bytes or more, two in three 64-character stretches holding 9 or more different symbols: sensor strings, random tokens, binary bodies; `noise.rs`, used by every analyser that reads punctuation; the SQL rules in `sql/noise.rs`): a breakout counts only if it carries SQL (a SQL word, a comparison of literals, `'\|col--`) or closes a plain value (under 256 characters with at most 4 kinds of symbol: `admin'#`, an email address), and the indicators that read only punctuation (`quote_comment`, `quote_block_comment`, `sql_json_operator`, `/* */`, `quote_tautology` as `"\|\|x=`, or as `"or<` with nothing compared after the word) count only beside such a breakout | `sql_string_breakout`, `sql_numeric_breakout`, `sql_column_breakout`, `sql_expression`, `sql_known_function`, `sql_dangerous_function` |
| Shell | CommandInjection | Undoes quotes, `${IFS}`, `{a,b}`, `[x]` and empty expansions, splits on `; \n \| & ( ) { }`, scores command words by position and arguments; Windows `FOR` and `IF`. **Wildcard paths** in command position (start of the value, after a separator, inside backticks or `$(`) are resolved: `/u?r/b?n/i?` against the commands of the standard `bin` / `sbin` directories, `/e*c/pa*wd` against a short list of sensitive files. Only wildcards that stand for letters inside a name count (`u?r`, `??t`, `pa*wd`, `[a-z]`), not ones that extend or replace a whole name (`*.log`, `py*`, `/**/`), and not a lone trailing `?` after a command's path (a question). In **random text** (`noise.rs`), which spells names of one to three letters between separators by chance (`(ss)`, `;w>j\|`, `&ar;`), a command counts when an argument names a system directory or wildcards hide it, when its name has four letters or more or is a probe (`id`, `ls`, `pwd`), or when, with arguments or as a whole substitution (`$(sh)`), it is a dangerous command, a downloader, a Windows tool or a short reader (`cat`, `tac`, `od`, `nl`, `ps`, `dig`); there a command of two letters with arguments also counts on its own where its segment is a command line (`…;sh -c id;…`) | `shell_chained_command` (5), `shell_command_word`, `shell_command_args`, `shell_glob_command` (4), `shell_glob_file` (4), `windows_for_loop` (7), … |
| URL / SSRF | Ssrf, RemoteFileInclusion | Decimal, hex and octal IPv4, IPv4-mapped IPv6, Unicode look-alikes; internal ranges and names; cloud metadata; parser confusion (several `@`, or a space, `&` or `#` right before the `@`; backslashes in the authority); remote scripts on RFI-typical parameters. In a body that is a browser's CSP violation report and nothing else (`application/csp-report` or `application/reports+json`, standard fields only; `inspect/reports.rs`), an internal address or name counts 4 at paranoia 1 (logged): the address the page was stopped from reaching, not one the server is asked to fetch | `ssrf_cloud_metadata`, `ssrf_internal_address`, `ssrf_obfuscated_ip`, `url_parser_confusion`, `rfi_remote_script`, `rfi_known_parameter`, … |
| Session fixation | SessionFixation | A session-id parameter name (`jsessionid`, `phpsessid`, `sessionid`, …) without a Referer or with another site's (this host or a subdomain of it counts as this site), or as a path parameter (`;jsessionid=`) with another site's Referer: 8. Not counted when the browser marks the request `Sec-Fetch-Site` `same-origin` or `same-site`, or as a page script's fetch or a subresource. A generic name (`sessionid`, `session_id`, `session-id`) in a frame another site embeds (a payment or chat widget): 5, logged, unless a cookie of that name comes with it (`inspect/session.rs`) | `session_id_parameter_without_referer`, `…_foreign_referer` |
| Readings of a path (`decode/path.rs`, `decode/iis.rs`) | PathTraversal | The traversal indicators and the OS-file lists run again on the path a file API opens for each reading of the value (decoded, with look-alike dots and slashes folded, as the IIS 4/5 decoder read it, and that folded), and on the climb a filter that strips `../` once leaves (`....//`); a climb that only appears after decoding the dots is disguised | `disguised_traversal` (5), `stripped_traversal` (5), `lfi_path_value` (4), and the traversal indicators |
| Log4j lookups (`lookup/`) | JavaInjection | A JNDI lookup spelled out by other lookups (`${${lower:j}${::-n}di:…}`), resolved as Log4j 2 does; the JNDI indicators then read `${jndi:…}` | the JNDI indicators |
| Java serialization (`java_serial/`) | JavaInjection | A serialized object parsed by the protocol's grammar: gadget-chain classes or a dynamic proxy block, an application's own objects pass; at paranoia 2 any object counts | `java_serialized_gadget` (9), `java_serialized_object` |
| Markup (`markup/`) | CrossSiteScripting | Tags and attributes as a browser's tokenizer reads them: an SVG animation that writes an event handler, a handler glued to a quoted value, a breakout from an attribute or a tag outside rich text; in random text a handler counts only when it is one browsers run (`markup/events.rs`) | `svg_animated_handler`, `tag_event_handler`, … |
| CRLF (`crlf.rs`) | CrlfInjection, MailInjection | CR / LF followed by a header or status line of the attacker's (response splitting), or by SMTP / IMAP / POP3 commands or mail headers | `crlf_header_injection`, `mail_command_injection`, `mail_header_injection`, … |
| LDAP (`ldap.rs`) | LdapInjection | RFC 4515 filter grammar: a value that closes its item and adds components, glues a filter on, or probes the password attribute (not in headers) | `ldap_filter_breakout`, `ldap_glued_filter`, `ldap_password_attribute`, … |
| Scanners (`scanner.rs`) | Scanner | A security tool named in `User-Agent` (CRS 913100 list, whole words); HTTP client libraries are not scanners | `scanner_user_agent` (7) |

## Multipart

`multipart::parse` takes the whole body and yields its parts one at a time (the delimiter is found
with a substring searcher, so a multi-megabyte upload is cheap, and nothing is kept from a part once
it has been inspected). A delimiter is matched as RFC 2046 defines it: `--boundary` at the start of
the body or of a line, then `--` (closing) or transport padding and a line break; `--boundary` in
the middle of a line or followed by anything else is content, as Go, Werkzeug and busboy read it.
Parts after the closing delimiter are parsed too, because PHP parses them (it only looks for the
next `--boundary` line), and add `multipart_part_after_close` (5). In a body whose first delimiter line
ends in CRLF, a delimiter that a bare LF precedes adds `multipart_bare_lf_delimiter` (7): Go reads it as
content, PHP as a part, so the two would see different parts. It reads at most 256 fields and 1 024 parts in all (more → `inspection_limit`;
files don't count against the 256, so an upload of a few hundred photos parses whole) and each part's
header block up to 8 KiB (longer → `inspection_limit` and `multipart_header_too_large`; the content
after the real end of the headers is still found), so field and file names are bounded. It records
**structural anomalies** that parsers disagree on: duplicate `Content-Disposition`, invalid or
malformed header names, parameter evasions (quotes, encodings), part charsets, `_charset_` fields,
`Content-Transfer-Encoding`. These anomalies are scored as `ProtocolViolation` at location `multipart`.

Per part:
- The field name is inspected (`body-name`), and its value as `body:<field>`. A JSON part is walked as JSON.
- **File or field.** A part is a file when it has a non-empty file name. `filename=""` (or an empty
  `filename*` beside a `filename`) is a field: Go's `mime/multipart` and ASP.NET Core give it to the
  application as an ordinary value.
- **Files.** The file name is inspected as a value (`filename:<field>`) and also checked by
  `filename_indicators`: server scripts (7), double extensions (6), server config files
  (8), PHP session files (7), absolute paths, traversal, NUL bytes, executables. Names
  matching the CRS restricted-files list add `upload_restricted_file` (7).
- **Binary files** (many NUL or control bytes in the first 4 KiB, or not UTF-8; a stray NUL doesn't
  make text binary) are not scanned as text. They are searched whole for embedded server code
  (`upload_embedded_php`, `upload_embedded_server_code`: 8; one case-insensitive Aho-Corasick
  pass, no copy). Text files are inspected like any other value, up to `max_value_len` each,
  while the request's text files stay within `max_body_len` together; later ones are not
  inspected and not flagged, so a body of many large text files costs no more than a body of
  parameters. NUL bytes in a text file don't score `null_byte` (they do in a field).
- **Fields, part names and file names** count against `max_body_len` (names are header data that
  costs as much to inspect as field content: 86 parts with 60 KB names used to cost 5.4 s). Past it,
  the remaining parts are not inspected and the request gets an `inspection_limit` finding.

A body that fails to parse as multipart falls back to whole-body inspection.

## Performance

- Typical cost: ~15–20 µs per request (`benches/inspect_bench.rs`; measured in November
  2026, not re-measured as an absolute figure since). The IIS 4/5 reading of 2026-12-09 was
  measured against the code before it, in alternated runs: at most +1.3 % in any benchmark
  case, +0.9 % for a typical GET.
- **Adaptive indicator matching.** The combined `RegexSet` is fastest on ordinary text, but on
  random-looking input (many distinct characters, little repetition) its lazy DFA keeps building
  new states and falls back to a slow engine: ~8 ms for 8 KiB of random punctuation, ~1 ms even
  for 1 KiB. A value that is long (≥ 256 bytes) and diverse (≥ 40 distinct bytes in any variant),
  and every value after a request has spent 2 ms in the set, is matched one regex at a time
  (`Inspector::indicator_matches`): ~0.4 ms for 8 KiB. Both paths return the same matches
  (unit-tested). Identical variants are scanned once.
- **Per-request cap.** At most 8 192 values are inspected per request (a JSON key or string inspected
  clean once is not inspected or counted again in that request). Beyond that the request
  gets an `inspection_limit` finding (class `protocol`, 7), so padding can't push a payload past
  an uninspected limit. Worst measured request (~430 KB of hostile headers and body): ~35–45 ms
  of WAF CPU, down from ~7 s.
- **The lazy-DFA cache.** The indicator `RegexSet` is built with `dfa_size_limit(16 <<
  20)`. With the regex crate's default 2 MiB, varied attack traffic makes the cache thrash and the
  crate falls back to the PikeVM, about 60× slower (~1.4 ms per request). The cache is per
  thread, so budget about 16 MiB of WAF cache per worker thread.
- The number of distinct variants drives the cost: each one is another matching pass. Decoders that run
  only when a trigger is present (base64 needs ≥ 12 base64 characters including a digit or upper-case
  letter; UTF-7 needs `+…-`) keep the common case cheap.
- Input caps: `max_value_len` per value (64 KiB, inspected in 8 KiB windows that each count as a value
  and share at least 1 KiB, so a payload of up to 1 KiB is whole in one window wherever it sits),
  `max_body_len` of a body (gateway: `inspect_body_bytes`, 128 KiB; multipart fields and names count,
  file content doesn't) and `max_file_len` of text file content (gateway: `inspect_file_bytes`,
  64 KiB; a file body, or a multipart body's text files together), JSON depth 64, 8 192 values,
  multipart fields (256), parts (1 024) and part headers (8 KiB), base64 candidates ≤ 16 KiB. Caps
  are on the bytes received: text decoded from invalid UTF-8 (U+FFFD is 3 bytes) or UTF-16 may be up
  to 3 times longer and is still inspected whole.
  Input past a cap gives an `inspection_limit` finding (7) when `flag_oversize` is on (the default), so
  padding can't hide a payload: at the value's location for a long value, at `body` otherwise. A body
  past `max_body_len` is flagged when it is parameters: a form, JSON, XML or multipart body by its
  type, or any body whose content reads as JSON or a form (applications parse those whatever the
  type says). A file (binary content, plain text, CSV under another type or none) is not flagged:
  its head is inspected and binary content is searched whole for server code. Why a block rather
  than a log line, with the numbers: [gateway/waf.md](../gateway/waf.md#waf-tuning).

## Testing

- Unit tests in each analyser pair **attacks that must score high** with **prose, names and code
  that must stay low** (e.g. `injections_score_high` / `prose_names_and_code_stay_low` in
  `sql/`).
- `tests/corpus.rs`: a hand-built corpus of real-world attack payloads and tricky benign
  values. The benign side must stay at 0 blocks. To print the misses, run `cargo test -p pattern-guard-waf --test corpus -- --nocapture`.
- `tools/eval`: `waf_eval` (payload and benign lists) and `crs_eval` (OWASP CRS regression
  tests). See [tooling.md](tooling.md).
