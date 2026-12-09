# Object-level authorization (BOLA)

## BOLA detection

Broken object level authorization (BOLA, also IDOR; OWASP API1) is a logged-in user
reading or changing objects that aren't theirs by changing an id in the request:
`GET /api/orders/1077`, then `/api/orders/1078`. Each request looks normal; only *who*
asks for *which* object tells. With [verified identity](identity.md#verified-identity), `[bola]`
learns from your API's own answers which objects belong to each user and flags users who
touch other people's:

```toml
[bola]
# enabled = true                 # the default; false: off, with the endpoints kept
action = "log"                   # default: record only; "challenge" / "block" (prevent mode)
window_secs = 900                # the counts below are per user and endpoint in this window

[[bola.endpoints]]
path = "/api/orders/{id}"        # literal segments and {name} parameters
name = "orders"                  # in reasons, the log and the state file; default: path
# param = "id"                   # the object parameter; default: the last one
# methods = ["GET", "PUT", "PATCH", "DELETE"]   # the default
# sensitivity = "high"           # halves this endpoint's thresholds
# unowned = 3                    # per-endpoint thresholds override the section's
```

`[bola]` acts only with endpoints listed, and then needs `[identity]` (the config is refused
without it). `enabled = false` (the default is `true`) turns it off and keeps the endpoints in
the file: nothing is judged or learned, and `[identity]` is not required.

**Ownership is learned, not configured.** Every 2xx JSON answer to a verified user (any
route, not only the endpoints) is read for ids as it streams to the client: the values of
`id`, `_id`, `uuid`, `*_id`, `*Id`, `*_uuid` and of the lists `ids`, `*_ids`, `*Ids`,
anywhere in the document, within its JSON caps (depth 32, 1 000 items) and
`max_response_bytes` (256 KiB). Each id is owned **within its resource** (below), so the
product ids of a catalog never make anyone the owner of the orders with the same numbers.
Creates count too: the last segment of the `Location` of a `POST` / `PUT` answered `201
Created` when it is an id (not its parents: `/api/orders/1077/items/5` names the order the
item was added to, not one the user owns; a redirect's `Location` never teaches: a
`return_to`-style parameter could name anything), and a `PUT` to an endpoint's object
answered `201` (an object created under an id the client chose) is the user's at once.
**A request never teaches what it named itself**: ids in its path, query or top-level body
fields (the first 64 KiB) are skipped in its answer, so a filter echo
(`?order_id=1077` answered `{"filters": {"order_id": 1077}}`), a sub-route
(`/api/orders/1077/items` answering `{"order_id": 1077}`) or an error echoing a sent field
hands over nothing. Only answers to the user's own requests teach: the answer to an object
that isn't (yet) theirs, whatever the method (also one outside `methods`, which isn't
judged), to a request that raised a signal, or to one another layer blocked (or would have,
in detect mode) names someone else's objects and teaches nothing, unless it names the user
as the owner: an `owner`, `user_id`, `customer`,
`created_by`, `email`, … field at the top of the object or one level down holding the
user's verified claim, or `id` / `username` / `email` of such an object (when tokens come
from one issuer: see [verified identity](identity.md#verified-identity)). Then the object
was theirs, and that access no longer counts. An object that `shared_after` (3) other
users got with a 2xx, without owning it and without being flagged, is shared or public
and counts against nobody.

**Resources.** An endpoint's resource is the path segment before its parameter
(`/api/orders/{id}` → `order`) and the parameter's own name without an id suffix
(`{order}`, `{order_id}`); an endpoint with neither (`/{id}`) is refused. An id in an
answer belongs to the resource its key names (`order_id`, `parentOrderId` → `order`), or,
for a bare `id`, to the nearest enclosing key that names one (`{"orders": [{"id": 7}]}`).
Envelope keys (`data`, `items`, `results`, `records`, `edges`, `node`, …) are looked
through, unless an object that showed its own `id` first wraps them: the `items` of an
order are its line items, not orders. A bare `id` with nothing naming it belongs to the
route the answer came from: an endpoint and its collection (`/api/orders`,
`/api/orders/recent`) are the endpoint's resource, any other path that of its last word
(`/api/products?page=2` → `product`). A compound key names the resource of its last word
that is one (`myOrders`, `recentOrders`, `orderList`, `order_history` → `order`), and
`data`, `results` or `payload` stay envelopes even under an object with an `id` (a request
id beside the list). Singular and plural meet (`orders` / `order`,
`categories` / `category`, `addresses` / `address`); irregular ones don't (`people` /
`person`: name the parameter as your id fields do, `/api/people/{person}`). Ids of
resources no endpoint has are not kept at all.

**Scope.** An endpoint with other parameters (`/t/{tenant}/invoices/{id}`,
`/api/users/{user}/orders/{order}`) keys its objects by them too, for APIs that number
objects per parent: invoice 5 of `acme` is not invoice 5 of `globex`. Its objects are
learned from answers to its own routes (`/t/acme/invoices`, the objects, a create's
`Location`) or from an answer naming the user as owner; an id learned elsewhere doesn't
vouch for them.

**Ids as the application reads them.** Leading zeros are stripped before the 256-byte cap
(`000…0001077` is 1077, as integer parsing reads it), a `;` ends the id (matrix parameters,
which servlet containers drop) and `5.0` is 5; a longer value is judged as an opaque object
that is never owned.

**Signals**, per user and endpoint within `window_secs`, all counting only objects that
aren't the user's own:

| Signal | Raised when the user, in the window, … | Default |
|---|---|---|
| `unowned` | touched this many distinct objects that were neither theirs nor shared | 5 |
| `distinct` | touched this many distinct objects that weren't theirs (shared ones too) | 50 |
| `sequential` | touched this many unowned numeric ids within a block of 16, among their last 32 unowned numeric ids (enumeration; at most 16) | 5 |
| `not_found` | got this many 403 / 404 answers, and they were at least half of the answers (probing) | 10 |
| `pollution` | named the object twice with different values: `?id=` (or the parameter's name) in the query, or a top-level body field (form, multipart or JSON), against the path. Every value of a repeated one counts (`?id=MINE&id=VICTIM`: PHP, Django and Rack read the last), and the whole query and body are read, empty `&&` pairs skipped | on (`pollution = false` turns it off) |

`pollution` reads keys as lenient frameworks bind them: any case (`?ID=`), `;` as a
separator, and `.` or a space for `_` (PHP's `order.id`).

`0` turns a count off. **An access to an object that is the user's own never raises a
signal** (only `pollution`, which names another object), so users always reach their own
objects, however many, even with `action = "block"`.

**Thresholds that follow the endpoint.** `unowned` and `distinct` rise with the
endpoint's normal level: once 30 windows have ended, the threshold is at least `factor`
(3) times the level, the 95th percentile of what users' windows held. On an endpoint
whose objects your answers don't reveal (everyone looks foreign), the threshold rises
instead of flagging everyone. Only clean windows count: a window that raised any signal,
or in which a request was refused (blocked or challenged, or would have been in detect
mode), stays out. So every window counted held less than the threshold of its time, and
the level in use moves towards the percentile by at most one bucket (×2) an hour, up or
down, and never lifts a threshold above 8 times its configured value (`unowned` 5 → at most
40, `distinct` 50 → 400): users who keep reading others' objects under the threshold can
slow detection that far, and no further.
Path values made of lower-case letters, `-` and `_` only (`/api/orders/recent`,
`/api/users/me`, slugs) name routes, not objects, and are not judged; nor are requests
without a verified token.

**Sensitive endpoints.** `sensitivity = "high"` halves an endpoint's count thresholds
(rounded up, at least 2); thresholds set on the endpoint win over both. The route's
data-classification label sets it automatically: once the API inventory found phone
numbers, IBANs, secrets, national ids or card numbers in the route's sampled answers
(`[api] classify_one_in`, see [Sensitive data](api-and-intel.md#sensitive-data-endpoint-labels-and-log-masking)),
the endpoint counts as `high`; e-mail addresses alone, which nearly every account answer
holds, don't. A configured `sensitivity` keeps winning.

**What happens.** `action` belongs to the section (or to an endpoint) and is independent
of `mode`; in detect mode nothing is enforced anyway. With `log` (the default) a flagged
request is logged as an `alert` with the reason
`bola:orders:unowned+sequential user=385e72fd object=daf2da93` and the field
`pattern_guard.bola`, and counted, while another layer still decides it. With `challenge`
or `block`, in prevent mode, `bola` is the deciding layer like any other (raised after
`behaviour`, so it never takes a tie from another layer); a block answers 403. **A `bola`
block never counts towards an automatic ban**: it judges one verified user, who keeps
being refused while over a threshold, and banning the IP would lock out everyone behind
it (a NAT, an office) on a signal that can fire on legitimate use.

`pattern_guard.bola` in the decision log (only on flagged requests):

```json
{"endpoint": "orders", "signals": ["unowned", "sequential"], "action": "log",
 "object": "daf2da93b81c0e44", "unowned": [5, 5], "distinct": [5, 50],
 "sequential": [5, 5], "not_found": [0, 10]}
```

`object` is the 64-bit hash of the object id; each count is `[value, threshold]` (the
threshold as adapted). Metrics: `pattern_guard_bola_flagged_requests_total`,
`pattern_guard_bola_signals_total{signal}`, `pattern_guard_bola_learned_ids_total` (owned
ids learned from answers), `pattern_guard_bola_users` (users with owned objects
remembered) and `pattern_guard_bola_unread_responses_total` (answers read only in part
because all readers together held their memory budget; non-zero means ownership was
missed under load).

**Memory and privacy.** Users and objects are 64-bit SHA-256 hashes; no id, token or
claim is stored or logged. Each user's owned objects are two Bloom filters of
`max_ids_per_user` (512) ids each: the last 512 to 1 024 ids, in 1 KiB each, with ~1 %
false "owned" answers per resource of an endpoint (a missed signal, never a false one).
One answer adds at most half of `max_ids_per_user` (256) new ids, so no single answer can
push out what the user owned before it. At most `max_users` (20 000) users and as many
windows (~0.6 KiB each, ~1.1 KiB with 32 unowned numeric ids) are kept, the least
recently active evicted, plus the sharers of 100 000 objects: up to ~70 MiB at the
defaults. Answers being read for ids hold at most
64 MiB together; past that, an answer is read only as far as it got. With
[persistence](lifecycle.md#persistence), the owned objects and the baselines are saved to
`<path>.bola`.

**Where it can be wrong** (why `log` is the default; read the flagged lines before
enforcing):

- **Objects opened without having been shown.** A client that opens objects straight away
  (an app's cached list, links from e-mails) after the gateway restarted without
  persistence or forgot the user (more than `max_users` active) looks foreign, unless the
  object's answer names its owner by the token's user claim. Five such objects in a window
  raise `unowned`. The same goes for objects that came back only under another name (an
  order shown only as `{"purchase": {"id": …}}`, or a bare `id` from an unrelated route).
- **Staff and integrations** that read many users' objects legitimately (support, admin
  tools, exports) are flagged. Keep their traffic off the configured endpoints, or raise
  the endpoint's thresholds.
- **Public objects on a configured endpoint** count as foreign until three users have
  read them, and sequential public ids (`/api/articles/1`, `/2`, …) can raise
  `sequential` meanwhile. Configure endpoints whose objects belong to users.
- **Answers without ids** (HTML pages, ids only in fields such as `number` or `ref`)
  teach nothing: every user looks foreign until the baseline has 30 windows.
- **What answers vouch for.** Learning trusts the user's own answers: a list route with
  its own BOLA (`/api/orders?owner=bob` answering bob's orders to mallory), or an answer
  echoing what the user stored (free-form JSON with an `order_id` key), makes those ids
  theirs. Line items listed *before* their order's `id` count as the route's resource.
- **`pollution`** flags an API that uses `?id=` on an object route for something else.
- **Objects learned elsewhere on scoped endpoints.** Objects of an endpoint with other
  parameters listed only on another route (`/api/me/invoices` for
  `/t/{tenant}/invoices/{id}`) look foreign until a scoped route or the object's owner field
  shows them.
- **Capacity.** One answer teaches at most 256 new ids, so the 257th order of a long export
  looks foreign; and the owned set is shared by the user's resources, so scrolling about
  1 000 ids of one configured resource pushes out another's.
- **No escalation.** Without bans, a user under `block` can read up to the threshold minus
  one foreign objects per window, indefinitely (about 380 a day at the defaults), and the
  403 shows where the threshold is. With `challenge`, a solved challenge's clearance lifts
  the later ones too, so it slows a script only once.
- **Heavy users.** Windows over the threshold never count towards the baseline, so a group
  of users whose objects your answers don't reveal and who read many of them stays flagged
  instead of raising the level.
- **Claims and issuers.** A user claim is bound to its issuer, and one key file counts as
  one issuer; a JWKS file that holds several identity providers' keys needs `issuer` set
  for owner fields to vouch.
