# Crawlers, bans, traps and deception

## Verified crawlers

`[verified_bots]` (off by default: it fetches the lists below) recognises search engines'
and AI crawlers by the IP ranges their operators publish. A request whose User-Agent names
a provider's crawler is:

* **verified** when its address is in that provider's ranges: the behavioural engine's
  challenge, delay or block is skipped (`verified crawler google: behavioural challenge
  skipped` in the reasons). A crawler behaves like a bot because it is one; challenging
  Googlebot takes a site out of search. The WAF, custom rules, rate limits, bans and traps
  still apply.
* **fake** when it isn't, once those ranges are loaded: `fake_action` (`challenge` by
  default, a block while `[challenge] enabled = false`; `log` or `block`), layer `crawler`
  (`crawler:google claimed from outside its published ranges`). A real crawler never
  claims to be another; scanners often do.
  These blocks don't count towards a ban.
* neither while the provider's ranges aren't loaded: a failed fetch never makes the real
  crawler look fake.

```toml
[verified_bots]
enabled = true
providers = ["google", "bing", "apple", "openai", "duckduckgo"]   # the default: all
refresh_secs = 86400            # 3600 to 604800; an hour after a failure
fake_action = "challenge"

[[verified_bots.custom]]        # any operator that publishes its addresses
name = "uptime"
user_agents = ["UptimeRobot"]   # case-insensitive substrings of the User-Agent
urls = ["https://example.com/uptime-ips.txt"]   # JSON like the search engines', or one address / CIDR per line
```

| Provider | User agents | Lists |
|---|---|---|
| `google` | Googlebot, Google-InspectionTool, GoogleOther, Storebot-Google, AdsBot-Google, Mediapartners-Google | common-crawlers.json, special-crawlers.json |
| `bing` | bingbot, AdIdxBot, BingPreview | bingbot.json |
| `apple` | Applebot | applebot.json |
| `openai` | GPTBot, OAI-SearchBot | gptbot.json, searchbot.json |
| `duckduckgo` | DuckDuckBot | duckduckbot.json |

The lists are fetched at start and every `refresh_secs` by one background task (HTTPS with
the system's CAs; at most 4 MiB and 100 000 prefixes each), kept across reloads, and the
last good list stays when a fetch fails. Metrics: `pattern_guard_crawlers_total{result}`
(verified, fake), `pattern_guard_crawler_lists_total{result}`.

## Bans and honeypot traps

- `[bans]` (on by default): `threshold` enforced blocks within `window_secs` ban the IP for
  `ban_secs`. Each repeat ban lasts `escalation`× longer, up to `max_ban_secs`.
  In detect mode no repeat offender is banned, and the ban is noted instead: the block
  that would have triggered it carries the reason `would ban for <n>s` in the decision log, and for
  as long as that ban would have lasted the client's further blocks count towards
  nothing, as they would under a real ban. So `grep "would ban"` over a detect-mode log
  lists the clients prevent mode would ban; look for a real user among them before
  switching. Nothing reaches `/bans` or `[crowdsec] push`, and what detect mode counted
  never lengthens a later real ban. A block by a layer in `detect_layers` is counted the
  same way, apart from the enforced blocks (see [Watching some layers](decisions.md#watching-some-layers)).
  `enabled = false` turns off these bans, their `would ban` notes and the bans other
  layers make through `[bans]` (near-duplicates, exploit success, sessions); it doesn't
  turn off trap and decoy bans (below).
- `[traps]`: path prefixes your site never serves, e.g. `/wp-login.php` on a
  non-WordPress site. One request to a trap bans the client for `traps.ban_secs` (longer
  for a client banned before: `[bans] escalation`, up to `max_ban_secs` or `traps.ban_secs`,
  whichever is longer), in detect mode too (enforced only in prevent mode) and whatever
  `[bans] enabled` says, unless a browser made it for a page or a link previewer fetched
  it (the signs in [Who touched it](#who-touched-it)): a third party can make that happen
  to anyone (an
  `<img src=/wp-login.php>` in a comment is fetched by every viewer's browser). Such a hit
  is forwarded and logged (action `allow`, reason `trap-log:<prefix> (<why>)`), and bans
  nobody. A scanner sending those signs walks past the trap; it still shows in the log.
- Bans live in the reputation store as source `gateway:ban`, so they are enforced, expire
  on their own, and are logged like CrowdSec decisions.
- On the admin port: `GET /bans` lists bans and `POST /bans/unban?ip=…` lifts one.

## Deception

`[deception]` (opt-in) puts decoys into your pages that a person never sees and an attacker
reading the page source can't resist: an autonomous agent, a scanner, a form-filling bot.
Touching one is near-certain proof of an attacker, unless a browser did it for a page
(see [Who touched it](#who-touched-it)).

```toml
[deception]
enabled = true
# secret = "…"              # hex, ≥ 32 characters; default: derived from the challenge key
# max_body_bytes = 524288   # larger HTML pages are streamed unchanged
# ban_accounts = true       # also ban the account ([[operations]] / [[logins]] identities)
# challenge_subnet = true   # challenge the client's /24 (IPv6 /64) for as long
# challenge_fingerprint = false
```

| Decoy | Where | A touch is |
|---|---|---|
| Hidden link to an admin-looking route (`/staff/reports/4f1c2a9e`) | before `</body>` of HTML pages | a request to it or below it, by whole path segments (any method, encoding or case; `/staff/reports/4f1c2a9e7` is another route) |
| Comment naming an internal API endpoint and an API key (`<!-- internal endpoint /api/private/billing/7e3f01ab, auth: Bearer key_live_… -->`) | next to the link, before `</head>` or right after `<body>` (per deployment) | a request to the endpoint, or the key used as a value of its own (see below) |
| Honeypot field (`<input name="website_2f9c" form="…" hidden …>`) | before `</form>` of same-origin POST forms | the field sent with a non-empty value (form, multipart, JSON or query) |
| `Disallow:` lines: the two routes above and two more (`/backup-3f9a1c/`) | robots.txt | a request to any of them |

**The key** counts only where a client that read the comment would put it: as a header's
whole value (`X-Api-Key: <key>`, also one of several a proxy joined with commas), after a
scheme (`Authorization: Bearer <key>`, `Token token="<key>"`), as the user or password of
`Authorization: Basic`, as a query, form, multipart text or JSON string value (anywhere in
the document), a path segment, or the whole body. Never as part of a longer text: a HAR file or a saved page sent to a support form, an editor saving the page's
HTML, a quote of a post that shows the key. And never in `Cookie`, `Referer` or `Origin`,
which a browser fills in by itself from what a page or another site chose (an attacker's
page can send its own URL, key included, as the referrer; attribution scripts copy landing
URLs and their parameters into cookies, which would then re-ban on every request).

**Payload exemptions.** Where the WAF doesn't inspect payloads (paths in
`waf.exclude_paths`, requests a `skip_waf` rule matches: an upload route, a webhook, an
editor), the key isn't looked for in the target or the body, and neither is the field:
that is where echoes of a page arrive. The key in a request header still counts there
(`waf.exclude_paths = ["/api/"]` doesn't let `X-Api-Key: <key>` through), and so do the
decoy routes, like traps. Names in `waf.exclude_params` are never looked at for the key or
the field, wherever they appear.

**Per deployment.** Every route, word, key and field name is derived with HMAC-SHA-256
from `deception.secret`, or from the challenge key when it is empty, and so is some of their
shape: the layout of the link's path, the key's prefix and length, the comment's wording and
where it goes, the order of the attributes. They look like an ordinary site's routes and
keys and differ from site to site, so a list of them from one site is no use on another.
That doesn't make them impossible to spot: the word lists are in this repository, and a
tool that knows what to look for (a link with `hidden`, `aria-hidden` and `tabindex="-1"`,
a field that names a form the page doesn't have, a comment with a key in it) can skip them
on any site. They catch agents and scanners that read the markup without that knowledge.
They stay the same across reloads (unless the secret or the challenge key changes). Across
restarts too when either secret is set, or with [`[persistence]`](lifecycle.md#persistence), which then
saves the generated challenge key (also when challenges are off). With neither, the random
per-process key gives new decoys on every restart. When several instances serve one site,
set `deception.secret` (or `challenge.secret`) to the same value on all of them, or a page
from one instance would carry decoys the others don't know.

### Who touched it

A third party can make a victim's browser touch a decoy: an image in a comment
(`![](/staff/reports/…)`) that every viewer's browser fetches with its cookies, a link or a
redirect to the hidden link or to `/?q=<key>` on another site, a link sent by email. So a
touch only bans when nothing says a browser made the request for a page. Browsers say so
in their [Fetch Metadata](https://developer.mozilla.org/en-US/docs/Glossary/Fetch_metadata_request_header)
headers, and a touch with any of these is **logged, never banned**:

- `Sec-Fetch-Site` of `same-origin`, `same-site` or `cross-site` (a page, a script or
  another site caused it);
- `Sec-Fetch-User: ?1`: a navigation the user started, a link click. Also with
  `Sec-Fetch-Site: none`, because that is how a browser opens a link clicked in an email or
  chat application (and a typed address);
- `Sec-Fetch-Dest` of a subresource (`image`, `script`, `style`, `iframe`, …);
- `Sec-Purpose`, `Purpose` or `X-Moz` of `prefetch` / `prerender` (speculation rules,
  `<link rel=prefetch>`, JavaScript prefetchers);
- for browsers without Fetch Metadata: an `Origin` header (a cross-origin form post or
  fetch), an `Accept` that asks for an image, media or a stylesheet first, a `Referer`
  from another host than the one asked (a link or a frame on another site; the port is
  ignored), or a Safari or iOS user agent older than 16.4, the first WebKit with Fetch
  Metadata (every browser and WebView on iOS uses the system's WebKit);
- the user agent of a link previewer or mail link scanner, which fetches a URL someone
  posted or mailed: Slack (`Slackbot`, `Slack-ImgProxy`), Microsoft Teams / Skype
  (`SkypeUriPreview`, `MicrosoftPreview`) and Office (`ms-office`, `Microsoft Office`, also
  its check of a link before opening it), Discord, Telegram, WhatsApp, LinkedIn,
  Facebook (`facebookexternalhit`, `Facebot`; iMessage previews send that string too),
  Twitter / X, Gmail's image proxy (`GoogleImageProxy`) and `Google-Safety`.

What remains are clients that chose the request: curl, scripts, scanners and the HTTP tools
of most agents (no Fetch Metadata; a `Referer` from this same host, which crawling scanners
send, changes nothing), and `Sec-Fetch-Site: none` without user activation (browser
automation navigating to a URL, an extension). Their touch is a trap hit. Old Chrome and
Firefox user agents are not taken as a sign, because scanners commonly send such strings.

A logged touch is forwarded like any other request and leaves no ban or mark. It appears in
the decision log (action `allow`, reason `trap-log:decoy:<kind> (<why>)`, e.g.
`trap-log:decoy:link (sec-fetch-dest)`) and in
`pattern_guard_decoy_touches_total{result="logged"}`. A client can send these headers to
walk past the decoys; that is the price of never banning a victim. Decoys are a bonus
signal, and those touches stay visible.

**A trap hit**: layer `trap`, reason `trap:decoy:<kind>` (`link`, `endpoint`, `robots`,
`key`, `field`), and the client IP is banned at once for `[traps] ban_secs`, escalating like
`[bans]` (ban reason `decoy <kind>` in `/bans`). For as long as that ban:

- the **account** is banned too (blocked from every address, layer `reputation`, reason
  `gateway:decoy: account=<hash>`) when the request carried an identity that an
  `[[operations]]` or `[[logins]]` entry reads from a header or a cookie, hashed as that
  entry hashes it:
  - a **header token** the client sends on purpose (a bearer token, an API key header):
    always;
  - a **cookie** or cached Basic, Digest, Negotiate or NTLM credentials: only when the key
    came in a request header that only the client's own code sets (`X-Api-Key: <key>`,
    `Authorization: Bearer <key>`). A page on another site can't add such a header
    without a CORS preflight (and its request would carry `Origin` and Fetch Metadata), so
    the client chose to send the key with its session. Any other touch (the hidden link,
    the key in the query or the body, cached Basic credentials) leaves a cookie or Basic
    session alone: a browser attaches those to every request to the site by itself, also
    to one a third party makes it send, and a browser without Fetch Metadata can't always
    be told apart from a script;
  - never a query, form or JSON field: anyone can type someone else's user name there,
    and lock them out.

  A `header:` identity must be one that no client attaches by itself. A native app whose
  HTTP layer adds `Authorization: Bearer` to every request to your host (also to image
  URLs taken from user content), or a front proxy that derives `X-Forwarded-User`,
  `X-Auth-Request-User` or `Cf-Access-Authenticated-User-Email` from a cookie, makes that
  header as ambient as a cookie: a post with an image pointing at the hidden link would
  ban each viewer's account. Don't name such headers in `[[operations]]` / `[[logins]]`,
  or set `ban_accounts = false`;
- the client's **subnet** (/24, IPv6 /64) is **challenged**, not blocked (reason
  `gateway:decoy: subnet …`): other people share it, and a person passes the challenge
  once. Not when the client is itself a trusted proxy, and not while `challenge.enabled =
  false` (it would block the neighbours);
- with `challenge_fingerprint = true`, every client with the same
  `client_ip.fingerprint_header` value is challenged, but only when that header came from
  a trusted proxy (the TLS terminator that computes it). Off by default: a JA3/JA4 value
  is shared by everyone on the same browser or app build, so one agent would challenge all
  of them, and an API or mobile client can't solve a challenge.

Like traps, a touch records the bans in detect mode too (they show up in `/bans` and are
enforced once you switch to prevent mode), and also with `[bans] enabled = false`. Decoys
are injected in both modes.
`POST /bans/unban?ip=…` also lifts the subnet, fingerprint and account marks that this
client's touches left. The marks are bounded (100 000 per kind) and, with
`[persistence]`, saved with the bans (hashes only, as held in memory) and restored for
what is left of them.

**Injection never breaks a page.**
- No script and no inline style: a Content-Security-Policy stays intact. The elements are
  hidden with the `hidden` attribute plus `aria-hidden="true"` and `tabindex="-1"` (so screen
  readers and keyboards skip them); the link has `rel="nofollow"`, the field
  `autocomplete="off"`.
- The field names a form id that doesn't exist, so browsers never submit it (and an
  application that rejects unknown fields never sees it); only a client that builds the
  request from the markup does.
- Forms get a field only when they POST to this site (no `action`, or a relative one):
  a form posting to a payment provider is left alone.
- Only real markup is changed: never inside a comment, a tag or attribute value,
  `<script>`, `<style>`, `<textarea>`, `<title>` or another raw-text element. A page that is
  malformed where it matters (an unterminated tag, comment or script), not UTF-8,
  containing NUL bytes, declaring another charset, or carrying a body digest, is left as it
  is. A page without `</body>` gets the link at its end only if it is a whole document;
  fragments get only form fields. The comment goes next to the link when the page has no
  `</head>` or `<body>` in markup for it.
- Pages of client-hydrated apps (React / Next.js, Vue / Nuxt, Svelte, Angular, Remix,
  Gatsby, Qwik, Solid, Inertia; recognised by their markers) are left alone: an extra
  element in hydrated markup makes the framework discard it or report a mismatch.
- Pages with speculation rules (`<script type="speculationrules">` or a
  `Speculation-Rules` header) get no hidden link, only the comment and the fields: eager
  rules make the browser prefetch or prerender every matching link, the hidden one too.
  Those requests carry Fetch Metadata and would only be logged, but every visitor would
  log one. In Astro pages (recognised by `/_astro/`, `<astro-island` or `data-astro-`) the
  link also gets `data-astro-prefetch="false"`, which Astro's `prefetchAll` honours.
- Only `200 text/html` responses that aren't compressed (any `Content-Encoding`), partial
  (`Content-Range`), answers to `HEAD`, downloads (`Content-Disposition: attachment`) or
  marked `Cache-Control: no-transform` (the way to exclude a page). A page is buffered until it ends, at most
  `max_body_bytes` and one second; a longer or slower one (a streamed page) is passed on
  unchanged, the buffered part first. `Content-Length` is set to the new length, and a
  strong `ETag` becomes weak. JSON, images and every other type are never touched.
- Decoys go in after `[response_inspection]`, so a decoy key never looks like a leak.

**robots.txt.** The gateway asks your application for `/robots.txt` without compression,
then adds the decoy routes as `Disallow:` lines to every group, after its last `User-agent`
line (blank and comment lines between a group's `User-agent` lines don't end it, as in RFC
9309; a crawler follows only the most specific group that names it), and adds a
`User-agent: *` group if there is none. When your application has none (404 / 410, or the
HTML page an app serves for every path), the gateway serves a minimal one. Listing the
hidden link there keeps search engines, which may follow `nofollow` links, away from it.

**Compression.** Compressed pages are never changed, so decoys only appear when your
application sends HTML uncompressed: compress in the TLS terminator in front of the
gateway instead.

**False positives to know about.**
- Crawlers that ignore robots.txt (the Internet Archive's, some SEO tools) and link
  checkers or extensions that fetch every link of a page from outside a page (no Fetch
  Metadata, or `Sec-Fetch-Site: none`) touch the hidden link or a robots.txt route and are
  banned. Add the ones you want to `access.allow`.
- Search engines cache robots.txt for up to a day: right after you enable deception, a
  crawler that still has the old file may follow the hidden link. Enable it in detect mode
  first and look at `/bans` before switching to prevent mode.
- A browser without Fetch Metadata whose user agent doesn't say so (Firefox before 90,
  Chrome before 76) that a third party makes open a decoy link without a Referer (a
  redirect, a link with `rel=noreferrer`) looks like a script: its IP is banned and its /24
  challenged. Its cookie session is not. Images, stylesheets and form posts from such
  browsers are still recognised by `Accept` and `Origin`.
- Mail scanners that fetch links with a browser's user agent and no Fetch Metadata
  (Proofpoint, Mimecast, Microsoft Safe Links detonation) look like scripts: a decoy link
  mailed to a protected mailbox bans the scanner's address and challenges its /24, which
  can break its scans of your real links. Put their ranges in `access.allow` if that
  matters.
- `Sec-Fetch-Site: none` without user activation still bans. Browsers send it, besides
  automation, for some loads nobody clicked (unverified): a restored session or a
  discarded mobile tab reloaded on return, an in-app WebView loading a tapped link, an
  extension's background fetch. A logged touch is forwarded, so a decoy URL a person was
  tricked into opening stays in their tabs and history, and such a reload asks for it
  again.
- A site stylesheet that overrides the `hidden` attribute (`a { display: inline }` beats
  `[hidden]`) makes the link visible. A person who clicks it is only logged (a click carries
  `Sec-Fetch-User`), but test your pages.
- Text browsers that ignore `hidden` (lynx) show the link, and send no Fetch Metadata.
- The subnet challenge reaches everyone in the /24 (a campus, an office, a mobile carrier's
  NAT, a cloud provider's range) for the length of the ban. People pass it once each, but
  API clients, apps and scripts can't solve it: they are refused (`challenge_required`)
  until the ban ends. On API-heavy sites set `challenge_subnet = false`, or put partners in
  `access.allow`.

Metrics: `pattern_guard_decoys_injected_total{response="html|robots_txt"}` and
`pattern_guard_decoy_touches_total{decoy="…",result="banned|logged"}`; trap hits also count
in `pattern_guard_blocked_total{layer="trap"}`.
