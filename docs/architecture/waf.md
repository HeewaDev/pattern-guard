# WAF internals (`crates/waf`, crate `pattern-guard-waf`)

The WAF decides whether *a value inside a request* is an attack payload. It is
synchronous and stateless per request. An `Inspector` is built once (compiling ~110
regexes and five Aho-Corasick automata) and shared across threads.

Detection results and their history are in [../FEATURES.md](../FEATURES.md) and
[../RESEARCH.md](../RESEARCH.md). Tuning from the operator's side is in
[../GATEWAY.md](../GATEWAY.md#waf-tuning).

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
| `Inspector.max_value_len` (64 KiB), `.max_body_len` (64 KiB), `.flag_oversize` (true); `Inspector::limits()` | The caps `inspect` uses (see [Input caps](#performance)). Past one, the request gets an `inspection_limit` finding unless `flag_oversize` is off |
| `InspectLimits` (`#[non_exhaustive]`) | The same caps as a value: `InspectLimits::default().with_max_body_len(n)` (also `with_max_value_len`, `with_flag_oversize`); fields can be read and assigned |
| `HttpRequest { path_and_query, headers, content_type, body }` | What the inspector needs. Borrowed; pass the whole body, the inspector keeps to `max_body_len` itself |
| `Finding { class, score, location, indicators, sample }` | `score` is 0–10; `sample` is the decoded value, truncated to 160 bytes |
| `Inspection::{max_score, top}` | Helpers |
| `AttackClass` + `as_str()` | 21 classes. The names are logged and used as metric labels |
| `decode(raw, form)` | The normaliser on its own |

Suggested thresholds: log at ≥ 4, block at ≥ 7. These are the gateway defaults, `waf.log_score` and `waf.block_score`.

## Module map

| Path | Responsibility |
|---|---|
| `inspect.rs` | `Inspector`: request walking, the per-value pipeline, scoring, multipart, session fixation, JSON walking |
| `decode.rs` | Server-like decoding (`%XX` ×≤4 with overlong UTF-8 folded to ASCII, `%uXXXX`, HTML entities, `\uXXXX` / `\xHH`), base64 variants, UTF-7, look-alike bracket folding, look-alike dot / slash and `0x2e` folding |
| `body.rs` | A body as text: byte-order marks, the declared charset, UTF-16 / UTF-32 transcoding (also undeclared, by RFC 4627 null-byte detection), `body_charset` for charsets that hide content (EBCDIC, UTF-7, unknown) |
| `indicators.rs` | `AttackClass` and ~110 weighted regex indicators (`Indicator { class, name, weight, pattern }`) |
| `lexicon.rs` | OWASP CRS phrase lists with Aho-Corasick, each with a scope (`Values`, `Path`, `Call`) |
| `sql.rs` | SQL tokenizer and structural scoring: breakouts, whole-value expressions, function calls |
| `shell.rs` | Shell-command analyser: undoes evasions, splits commands, scores command words by position (Unix and Windows), resolves wildcard command and file paths |
| `ssrf.rs` | URL analyser: host normalisation, internal / metadata / obfuscated targets, remote file inclusion |
| `multipart.rs` | RFC 7578 parser with limits and anomaly detection; upload file-name and content checks |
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
raw ─► cut at max_value_len (64 KiB as received; longer → inspection_limit) ─► 8 KiB windows sharing ≥ 1 KiB, each:
     ─► decode: URL ×≤4 · %uXXXX · HTML entities · JS escapes · lowercase · collapse whitespace
     │
     ├─ variants:  [comments removed] [comments → space] [Log4j lookups resolved ×≤3] [decoded]
     │             + UTF-7 decoding (if it decodes) + look-alike brackets folded (＜ « ‹ ¼ → <)
     │             + look-alike dots / slashes and hex folded (．．∕ 0x2e0x2e0x2f → ../)
     │             + base64 decodings (whole value and fragments, 4 alignments)
     │             + check: javascript:/vbscript: split by tabs or newlines → js_uri_split (7)
     │
     ├─ RegexSet      over every variant           (header values: JNDI / Java only)
     ├─ Lexicons      over decoded, comment-free and base64 variants
     ├─ SQL           over decoded                  (not for headers limited to JNDI)
     ├─ Shell         over lowercased, newlines kept (not in the path)
     ├─ URL/SSRF      over decoded, with the parameter name (not in the path or Referer)
     ├─ extras        NUL byte (7, not for raw bodies) · disguised traversal (5: `../` only after decoding
     │                the dots, which no client encodes) or encoded traversal (3) · /*! (4) · /* */ (2)
     │                · command substitution in a header (+4)
     │
     ▼
per class: Σ weights of DISTINCT indicator names ─► strongest class ─► cap at 10 ─► ≥ min_score → Finding
```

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
| Regex indicators | all | Signatures per class: tags and event handlers, traversal sequences, template syntax, JNDI lookups, XXE entities, Mongo operators, PHP tags and wrappers, Java serialisation, Node / Perl / EL code, prototype pollution | ~110, e.g. `script_tag`, `jndi_lookup` (see `indicators.rs`) |
| Lexicons (CRS) | PathTraversal, CommandInjection, PhpInjection, JavaInjection | OS files (3, values; +4 `lfi_path_value` when the whole value is that path), restricted files (7, path only), Unix shell words (4), PHP functions followed by `(` (5), Java classes (7) | `lfi_os_file`, `restricted_file`, `unix_shell`, `php_function_call`, `java_class` |
| SQL tokenizer | SqlInjection | A quote breaking out of a string into SQL (7); numeric-context continuation (`1) or (1=1`), also into a comparison on a column (`1 or username='admin'`, `0 or id in (`, `1 or name is not null`: 7); the whole value is a SQL expression (3–4); database functions (3, dangerous ones 5). Values with three plain words in a row are prose | `sql_string_breakout`, `sql_numeric_breakout`, `sql_column_breakout`, `sql_expression`, `sql_known_function`, `sql_dangerous_function` |
| Shell | CommandInjection | Undoes quotes, `${IFS}`, `{a,b}`, `[x]` and empty expansions, splits on `; \n \| & ( ) { }`, scores command words by position and arguments; Windows `FOR` and `IF`. **Wildcard paths** in command position (start of the value, after a separator, inside backticks or `$(`) are resolved: `/u?r/b?n/i?` against the commands of the standard `bin` / `sbin` directories, `/e*c/pa*wd` against a short list of sensitive files. Only wildcards that stand for letters inside a name count (`u?r`, `??t`, `pa*wd`, `[a-z]`), not ones that extend or replace a whole name (`*.log`, `py*`, `/**/`), and not a lone trailing `?` after a command's path (a question) | `shell_chained_command` (5), `shell_command_word`, `shell_command_args`, `shell_glob_command` (4), `shell_glob_file` (4), `windows_for_loop` (7), … |
| URL / SSRF | Ssrf, RemoteFileInclusion | Decimal, hex and octal IPv4, IPv4-mapped IPv6, Unicode look-alikes; internal ranges and names; cloud metadata; parser confusion (several `@`, or a space, `&` or `#` right before the `@`; backslashes in the authority); remote scripts on RFI-typical parameters | `ssrf_cloud_metadata`, `ssrf_internal_address`, `ssrf_obfuscated_ip`, `url_parser_confusion`, `rfi_remote_script`, `rfi_known_parameter`, … |
| Session fixation | SessionFixation | A framework session-id parameter name (`jsessionid`, `phpsessid`, …) without a same-site Referer: 8 | `session_id_parameter_without_referer`, `…_foreign_referer` |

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

- Typical cost: ~15–20 µs per request (`benches/inspect_bench.rs`).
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
  than a log line, with the numbers: [GATEWAY.md](../GATEWAY.md#waf-tuning).

## Testing

- Unit tests in each analyser pair **attacks that must score high** with **prose, names and code
  that must stay low** (e.g. `injections_score_high` / `prose_names_and_code_stay_low` in
  `sql.rs`).
- `tests/corpus.rs`: a hand-built corpus of real-world attack payloads and tricky benign
  values. The benign side must stay at 0 blocks. To print the misses, run `cargo test -p pattern-guard-waf --test corpus -- --nocapture`.
- `tools/eval`: `waf_eval` (payload and benign lists) and `crs_eval` (OWASP CRS regression
  tests). See [tooling.md](tooling.md).
