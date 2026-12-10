# Tuning the WAF

## WAF tuning

* `block_score` (default 7) / `log_score` (4): each attack class is scored 0–10.
* `paranoia` (default 1, up to 4): the strictness. At 2 the WAF's strict indicators count
  too: what OWASP CRS flags at its default level but real users also send. A PHP
  variable call (`$a(1)`), `[php]` tags, PHP ini directives, a shell parameter, brace or
  tilde expansion (`${cmd}`, `{l,-lh}s`, `~-1`), process substitution and here-strings,
  a command line as a whole value (`gunzip -c /var/log/x.gz`), any SQL function call
  (`coalesce(`), any call of a CRS high-risk PHP function, an `onxyz=` handler outside a
  tag, a DOM property on its own (`window.location`), `<style>@import`, Node.js code
  (`function() {`, `module.exports=`) and endless loops (`while(true);`). On the CRS
  regression tests (rules at paranoia level 1) 83.6 % of attacks are blocked at 2, 76.9 %
  at 1 (2026-12-09); the cost is code pasted into text fields: 0.3 % of 1 730 code lines
  from documentation are blocked at 2 (shell prompts like `> mkdir hello`, inline code in
  prose), 1 at level 1, and no name, English word or user agent at either. **On recorded
  traffic of 185 real sites, level 2 blocked 41 % of legitimate requests** when measured
  through the gateway on 2026-12-02 (level 1 then: 3.17 %; level 1 is at 0.142 % of the
  hold-out half since 2026-12-10, level 2 not re-measured; [benchmarks/openappsec.md](../benchmarks/openappsec.md)):
  JSON-like values in cookies set by analytics, consent and bot-management scripts read as
  shell brace expansion. Don't enforce level 2 on a
  site with third-party scripts; try it with `detection_paranoia` first, and expect many
  notes. Levels 3 and 4 are reserved and act as 2 for now.
* `detection_paranoia` (unset by default): a higher level to try on real traffic before
  enforcing it. The WAF inspects again at that level when `paranoia` found nothing to
  block, and notes what the higher level alone would block in the decision log
  (`waf at paranoia 2 would block: php_injection at query:x (score 8.0; php_variable_call)`)
  and in `pattern_guard_waf_detection_only_total`; the decision doesn't change. Raise
  `paranoia` once those notes are attacks and not your users. It costs a second
  inspection of clean requests while set.
* `inspect_body_bytes` (default 131 072, ModSecurity's `SecRequestBodyNoFilesLimit`; Azure's
  and Cloudflare Enterprise's WAFs inspect 128 KB): parameter bytes inspected, counted as
  received (text that decodes longer doesn't count twice). File content has its own budget,
  `inspect_file_bytes` (default 65 536): a file body, or a multipart body's text files
  together, is inspected that far, never flagged (at 128 KiB, binary read as text blocked
  uploads); binary files are searched whole for server code. Part headers: 8 KiB; 256
  fields, 1 024 parts.
* `flag_oversize` (default `true`): input the WAF could not inspect whole gets an
  `inspection_limit` finding (7, so blocked in prevent mode): a body of parameters longer
  than `inspect_body_bytes`, a value longer than 64 KiB (or `inspect_body_bytes`, if
  larger; the finding is at the value's location), multipart fields and names past
  `inspect_body_bytes`, more than 256 fields or 1 024 parts, or a part header block over
  8 KiB. Without it, padding a request past the limit hides a payload behind it.
  * **Parameters or a file?** The content decides, not only the header the client chose.
    A form, JSON, XML or multipart body is parameters by its type, and so is any body
    whose content reads as JSON or a form (`{`, `[`, `name=`), whatever its type: Go's
    `json.NewDecoder(r.Body)`, PHP's `json_decode(file_get_contents('php://input'))` and
    Flask's `get_json(force=True)` don't look at the type. Anything else (binary content,
    plain text, CSV, with any other type or none, as `curl -T` sends) is a file: not
    flagged, its first `inspect_file_bytes` inspected, binary content searched whole for
    server code. A form body stays a form whatever it holds, because every framework
    reads `&q=` out of binary or CSV-looking padding too: `curl --data-binary @file`
    without `-H 'Content-Type: …'` sends `application/x-www-form-urlencoded`, so declare
    the file's type or use `-T`.
  * **Why the flag blocks rather than logs.** Logged only, the bypass stays open in the
    default configuration, and inspecting the tail of the body as well as its head
    doesn't close it: the attacker moves the payload to the middle, padded on both sides,
    at no cost. In a probe of 38 padded attacks (JSON, form and multipart bodies of 70 KB
    and 1 MB, payload at the end or in the middle, seven content types), blocking stops 38;
    head + tail inspection with a log-only flag would stop 26 (none of the 12 with the
    payload in the middle). The false positives the flag used to cause came from
    misreading what a body is, and are fixed: of 19 large legitimate requests in the same
    probe (Latin-1 and UTF-16 text, raw images and text with no type, CSV, 300 and 1 000
    photos in one upload, 20 text files of 100 KB), 11 were blocked before and 4 are now:
    two JSON bodies over 64 KiB, the limit then (by design: see below), and two raw uploads
    with curl's default form type (one, binary, also scores 8 on its content, as always).
  * Such a block **doesn't count towards a ban**: a client whose bodies are too large to
    inspect is refused each time, not banned.
  * If an API takes larger JSON or form bodies, raise `inspect_body_bytes` (CPU grows with
    it, linearly: about 31 ms per 64 KiB of random text in one JSON string, so 62 ms at the
    default, and 4.5 ms per 64 KiB of prose; `body_size_bench`, 2026-12-09) or exempt the route with a
    `skip_waf` rule. `exclude_params` can scope a long value (the finding is at its
    location) but not a long body: the uninspected rest may hold any parameter.
  * `false` restores the old behaviour. Both keys apply on reload.
* `exclude_paths`: path prefixes skipped entirely (health checks, webhooks you verify by signature).
* `exclude_params`: field names whose values are not inspected (rich-text editors, code snippets).
  Applies to query, form, JSON and multipart fields, and to upload file names (`filename:<field>`).
  A name is excluded **wherever it appears and on every path**: in the query or body of
  any route, as a JSON key at any depth (`json.post.body` and `json.body[3]` count as
  `body`), and as a cookie or header of that name. An attacker can put a payload in a
  parameter with an excluded name on any route and the WAF won't look at it. Keep the
  list short and the names specific (`article_html`, not `text`). When only one route
  needs it, a `skip_waf` rule for that route's path confines the gap to that route,
  at the price of not inspecting its other parameters. **Prefer an exclusion** (below).
* `[[waf.exclusions]]`: what the WAF leaves out, where: indicators (by name, as logged) or
  attack classes, at some locations of some paths (and methods). Each value is scored
  without the excluded indicators and keeps everything else it matches, so excluding
  `xss` from an editor's `content` field still blocks SQL injection in it, and every
  other field and path is inspected as before.

  ```toml
  [[waf.exclusions]]
  name = "notes accept shell snippets"     # in the decision log when it leaves something out
  paths = ["/api/*/notes"]                 # `*`: the whole path matches; no `*`: a prefix
  methods = ["POST", "PUT"]                # empty: every method
  locations = ["json.text", "args:snippet"] # as logged; `args:` = query or body; `*` wildcards
  classes = ["command_injection"]          # and / or indicators = ["unix_command_path"]
  ```

  A path matches only if the path as sent and its canonical form both match, so
  `/api/v1/notes/../../admin` doesn't borrow `/api/v1/notes`'s exclusion. An exclusion
  must name paths or locations (one of everything everywhere is `waf.enabled = false`);
  listing neither indicators nor classes excludes every indicator at those locations.
  Decision-log lines note each exclusion that left something out (`waf exclusion: <name>`),
  and the console's event drawer offers the exclusion for a finding, ready to paste.
* `exclusion_packages`: built-in exclusions for an application, applied before your own:
  `wordpress` (after the OWASP CRS WordPress plugin: passwords, the post and comment
  editors, the block editor's REST API, autosave, widgets, the customizer, global styles,
  profile fields; paths also match WordPress in a subdirectory; unlike the plugin they
  don't look at the request's `action` parameter, so they cover every action of a path).
* Measured accuracy, including hold-out results and their limits: [FEATURES.md](../FEATURES.md) §3.

### Near-duplicates of a blocked payload (`[waf.near_duplicate]`)

An attacker, or an automated agent, whose payload was blocked edits it and tries again:
another case, quotes inside a command (`i\d`, `i""d`), a comment, one character at a
time, another location or body type, until a variant gets through. On by default,
because it only acts on clients that had a WAF block in the last `window_secs`:

* For every value the WAF blocks, the gateway remembers a fingerprint of the WAF's
  normalised value (decoded, lower-cased) per client (the resolved client IP, as for the
  behavioural engine). A later value from that client whose character 3-grams overlap a
  remembered one by at least `similarity` (Jaccard, default 0.5) is a near-duplicate.
* A near-duplicate the WAF still scores at least `min_score` (default 4, the WAF's log
  level) in the **same attack class**, below `block_score`, is **blocked**: layer `waf`,
  reason `waf:near_duplicate at <location> (<class> score N, similarity S to a blocked payload)`.
  The blocked variant is remembered in turn, so the chain follows the edits.
* Any other near-duplicate (no indicator left, or a weak one) is only **counted**.
  `ban_after` *distinct* ones (default 5) within `window_secs` block that request and ban
  the client through `[bans]` (`ban_secs`, escalation; not when `[bans]` is disabled).
  Values in the path and in headers never count: they repeat from request to request
  (the User-Agent, a Referer on the same site).
* **A person whose input was blocked by mistake** and who edits the trigger out sends a
  value the WAF doesn't find suspicious: it is never blocked, and sending it again is the
  same value, which counts once. Only `ban_after` different edits within the window ban.
* **Typing is not counted.** A search box that sends every keystroke, or an autosave,
  re-sends a field with small changes many times. A value that is a typing edit of the
  client's previous value in the same parameter (ignoring whitespace: text added or
  removed at the end, or one character inserted or deleted anywhere) never counts; for
  that, the gateway keeps the last value (first 256 bytes) of four parameters per client (cookies aside)
  that had a block, in memory only. An attacker's variants replace or rewrite characters
  (`i$9d`, then `i$8d`), so they still count. The risk left: a person who, after a false
  positive, pastes or rewrites several characters at once, in the middle of the text, five
  times within the window. Raise `ban_after`, or set it to 0 (block suspicious
  near-duplicates, never ban), if your app has fields like that.
* Detect mode logs the blocks and the bans it would make (`near-duplicates: would ban`),
  enforces neither. Excluded parameters (`exclude_params`) are ignored here too.
* Metric `pattern_guard_near_duplicates_total{result="block|count|ban"}`.

```toml
[waf.near_duplicate]
enabled = true
similarity = 0.5     # Jaccard similarity (0–1] of character 3-grams (first 256 bytes)
min_score = 4.0      # a near-duplicate scoring this (same class, below block_score): blocked
ban_after = 5        # distinct other near-duplicates within window_secs: ban (0 = never)
window_secs = 600    # how long blocked payloads are remembered
remember = 8         # blocked payloads per client (1–64)
max_clients = 10000  # clients remembered (LRU)
```

Per-client and not per payload: a client that rotates its address with every request
(residential proxies) is not caught by this; the rate of WAF blocks across clients is
what shows that.
