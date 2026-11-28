//! Ownership learning: the object ids in a user's own successful responses, each in
//! its resource namespace (`names.rs`), so ids of one resource never vouch for another.
//!
//! * **JSON bodies** (a content type naming JSON, not compressed): the scalars of
//!   id-like fields (`id`, `_id`, `*_id`, `*Id`, `uuid`, `*_uuid`, and lists of them:
//!   `ids`, `*_ids`, `*Ids`) anywhere in the document, read in one pass without building
//!   a tree, within its JSON caps (depth 32, 1 000 items per object or array) and
//!   `bola.max_response_bytes`. A truncated body gives the ids before the cut. Only ids
//!   in a namespace of a configured endpoint are kept, and one response adds at most
//!   half a Bloom generation (`Limits::per_response`).
//! * **Created objects**: the id in the `Location` of a `POST` / `PUT` answered `201
//!   Created` (the template parameter when it is a configured endpoint, else every
//!   id-like path segment in the namespace of the segment before it). A redirect's
//!   `Location` (3xx) teaches nothing: a `return_to`-style parameter would hand over any
//!   id.
//! * **Objects that name their owner**: when the answer to an object access names the
//!   user (their verified user claim) in an owner field near its top (`owner`,
//!   `user_id`, `customer`, `created_by`, …, or `id` / `username` / `email` of such an
//!   object; not inside arrays), the object was the user's own, and the access no longer
//!   counts. This is what spares a client that opens its objects without listing them
//!   first (a cached list, a deep link).
//!
//! Only answers to the user's own requests teach: not the answer to an access of an
//! object that isn't (yet) theirs, which names someone else's objects, nor one to a
//! request that raised a signal, unless it names the user as the owner.
//!
//! The body is read as it streams to the client ([`Tee`]): nothing waits, and the ids
//! are recorded before the last byte is handed on, so the client's next request already
//! sees them. All readers together hold at most `store::MAX_TEED_BYTES`; past that a
//! response is read only as far as it got.

use std::borrow::Cow;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Frame, SizeHint};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::names::{self, KeyNs, Namespaces};
use super::store::{Counted, Limits, MAX_TEED_BYTES};
use crate::identity::Claim;
use crate::proxy::Body;
use crate::state::State;

/// JSON caps of the reader (depth, and items per object or array).
const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 1_000;
/// Most ids collected from one response: what one response may add at the largest
/// `max_ids_per_user` (`Limits::per_response`).
pub const MAX_IDS_PER_RESPONSE: usize = 2_048;
/// Longest id value kept (longer values are not ids).
const MAX_ID_BYTES: usize = 256;

/// The canonical text of an id: what precedes a `;` (matrix parameters, which servlet
/// containers strip before routing: `1077;x=y` is 1077), trimmed; digits without leading
/// zeros (stripped before the length cap, so `000…0001077` is 1077, as the application's
/// integer parsing reads it) and without a zero fraction (`5.0`); UUIDs in lower case.
/// Empty or over-long values are not ids.
pub fn normalize(raw: &str) -> Option<Cow<'_, str>> {
    let v = raw.split(';').next().unwrap_or("").trim();
    if v.is_empty() {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let v = match v.split_once('.') {
        Some((int, frac)) if digits(int) && digits(frac) && frac.bytes().all(|b| b == b'0') => int,
        _ => v,
    };
    if digits(v) {
        let t = v.trim_start_matches('0');
        let t = if t.is_empty() { "0" } else { t };
        return (t.len() <= MAX_ID_BYTES).then_some(Cow::Borrowed(t));
    }
    if v.len() > MAX_ID_BYTES {
        return None;
    }
    if is_uuid(v) && v.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(Cow::Owned(v.to_ascii_lowercase()));
    }
    Some(Cow::Borrowed(v))
}

/// Whether a normalised path value is a word (`me`, `featured`, `recent`, a slug):
/// lower-case letters, `-` and `_` only. Words name routes, not enumerable objects, so
/// they are not judged.
pub fn is_word(v: &str) -> bool {
    v.bytes()
        .all(|b| b.is_ascii_lowercase() || b == b'-' || b == b'_')
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether a path segment looks like an object id (a number, a UUID, long hex).
pub fn id_like_segment(s: &str) -> bool {
    (!s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()))
        || is_uuid(s)
        || (s.len() >= 16 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a JSON key names an object's owner (lower-case, `_` dropped).
fn owner_key(k: &str) -> bool {
    let k: String = k
        .chars()
        .filter(|c| *c != '_')
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        k.as_str(),
        "owner"
            | "ownerid"
            | "user"
            | "userid"
            | "username"
            | "customer"
            | "customerid"
            | "account"
            | "accountid"
            | "member"
            | "memberid"
            | "author"
            | "authorid"
            | "createdby"
            | "sub"
            | "email"
    )
}

/// Whether a key of an owner object names who it is (`"owner": {"id": 42}`).
fn owner_field(k: &str) -> bool {
    matches!(
        k.to_ascii_lowercase().as_str(),
        "id" | "uuid" | "sub" | "username" | "login" | "email"
    )
}

/// Owner keys count in the top-level object and one level down
/// (`{"data": {"owner": {"id": …}}}`).
const OWNER_DEPTH: usize = 2;

/// Where a response's ids land: the namespace of the route it answers, that route's
/// scope (its endpoint's other path parameters, see `Namespaces::key_in`), and the values
/// the request itself named (path segments, query and top-level body values), which are
/// never learned: an answer that echoes a filter (`?order_id=1077`), a parent
/// (`/orders/1077/items`) or a field the client sent names what the client asked for, not
/// what it owns.
#[derive(Debug, Default, Clone)]
pub struct Landing {
    pub route: Option<usize>,
    pub scope: String,
    pub named: Vec<String>,
}

/// What a JSON response holds for ownership.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// The owned-object keys of the ids in configured namespaces (see the module docs).
    pub ids: Vec<u64>,
    /// An owner field holds the user's claim.
    pub names_user: bool,
}

/// The owned-object keys of the ids in a JSON document, where `route` is the namespace of
/// the route it answers, and (with a `claim`) whether it names the user as an owner (see
/// the module docs).
pub fn scan(text: &[u8], names: &Namespaces, route: Option<usize>, claim: Option<Claim>) -> Scan {
    let ctx = Landing {
        route,
        ..Landing::default()
    };
    scan_in(text, names, &ctx, claim)
}

/// [`scan`] in a [`Landing`].
pub fn scan_in(text: &[u8], names: &Namespaces, ctx: &Landing, claim: Option<Claim>) -> Scan {
    let mut out = Scan::default();
    let mut de = serde_json::Deserializer::from_slice(text);
    let _ = Walk {
        depth: 0,
        take: Take::No,
        ns: ctx.route,
        owner: false,
        shallow: claim.is_some(),
        claim,
        names,
        ctx,
        out: &mut out,
    }
    .deserialize(&mut de);
    out
}

/// The owned-object keys in a JSON document.
pub fn json_ids(text: &[u8], names: &Namespaces, route: Option<usize>) -> Vec<u64> {
    scan(text, names, route, None).ids
}

#[derive(Clone, Copy, PartialEq)]
enum Take {
    No,
    /// A scalar here is an id.
    One,
    /// An array of scalars here holds ids.
    List,
}

/// Visits one JSON value, collecting ids.
struct Walk<'o, 'n> {
    depth: usize,
    take: Take,
    /// The configured namespace an id here belongs to (`None`: not one).
    ns: Option<usize>,
    /// The value is (in) an owner field.
    owner: bool,
    /// Owner keys count here: no array on the way, less than [`OWNER_DEPTH`] deep.
    shallow: bool,
    claim: Option<Claim>,
    names: &'n Namespaces,
    ctx: &'n Landing,
    out: &'o mut Scan,
}

impl<'n> Walk<'_, 'n> {
    fn push(&mut self, v: &str) {
        if self.take != Take::No && self.out.ids.len() < MAX_IDS_PER_RESPONSE {
            if let (Some(i), Some(n)) = (self.ns, normalize(v)) {
                if !self.ctx.named.iter().any(|x| *x == *n) {
                    let scope = if self.ns == self.ctx.route {
                        self.ctx.scope.as_str()
                    } else {
                        ""
                    };
                    if let Some(k) = self.names.key_in(i, scope, &n) {
                        self.out.ids.push(k);
                    }
                }
            }
        }
        if self.owner && !self.out.names_user && self.claim.is_some_and(|c| c.matches(v)) {
            self.out.names_user = true;
        }
    }

    fn child(&mut self, take: Take, ns: Option<usize>, owner: bool, shallow: bool) -> Walk<'_, 'n> {
        Walk {
            depth: self.depth + 1,
            take,
            ns,
            owner,
            shallow,
            claim: self.claim,
            names: self.names,
            ctx: self.ctx,
            out: &mut *self.out,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_str<E>(mut self, v: &str) -> Result<(), E> {
        self.push(v);
        Ok(())
    }

    fn visit_u64<E>(mut self, v: u64) -> Result<(), E> {
        self.push(&v.to_string());
        Ok(())
    }

    fn visit_i64<E>(mut self, v: i64) -> Result<(), E> {
        if v >= 0 {
            self.push(&v.to_string());
        }
        Ok(())
    }

    fn visit_f64<E>(mut self, v: f64) -> Result<(), E> {
        if v.is_finite() && v >= 0.0 && v.fract() == 0.0 && v < 1e19 {
            self.push(&(v as u64).to_string());
        }
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut m: A) -> Result<(), A::Error> {
        if self.depth >= MAX_DEPTH {
            while m.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        let mut items = 0;
        // the object showed its own id: what it wraps are its sub-objects
        let mut entity = false;
        while let Some(k) = m.next_key::<Cow<'de, str>>()? {
            items += 1;
            if items > MAX_ITEMS {
                m.next_value::<IgnoredAny>()?;
                continue;
            }
            let (take, ns) = match names::id_key(&k) {
                Some((one, prefix)) => {
                    let take = if one { Take::One } else { Take::List };
                    match prefix {
                        Some(p) => (take, self.names.of(names::last_word(p))),
                        None => {
                            entity = true;
                            (take, self.ns)
                        }
                    }
                }
                None => match names::key_namespace(self.names, &k) {
                    Some(KeyNs::Ns(i)) => (Take::No, Some(i)),
                    // an envelope keeps the namespace; under an object that showed its id,
                    // `items`, `rows`, … are its parts, `data` or `results` still wrap
                    Some(KeyNs::Wrapper(n)) if !entity || names::is_pure_wrapper(&n) => {
                        (Take::No, self.ns)
                    }
                    Some(KeyNs::Wrapper(n)) => (Take::No, self.names.index(&n)),
                    Some(KeyNs::Other) => (Take::No, None),
                    None => (Take::No, self.ns),
                },
            };
            let shallow = self.shallow && self.depth + 1 < OWNER_DEPTH;
            let owner = (self.shallow && owner_key(&k)) || (self.owner && owner_field(&k));
            m.next_value_seed(self.child(take, ns, owner, shallow))?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut s: A) -> Result<(), A::Error> {
        if self.depth >= MAX_DEPTH {
            while s.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(());
        }
        // the elements of an id list are ids; objects in any array are walked
        let take = if self.take == Take::List {
            Take::One
        } else {
            Take::No
        };
        let ns = self.ns;
        let mut items = 0;
        loop {
            items += 1;
            // (owners are not looked for in arrays: a comment's author is not the
            // object's owner)
            let more = if items > MAX_ITEMS {
                s.next_element::<IgnoredAny>()?.is_some()
            } else {
                s.next_element_seed(self.child(take, ns, false, false))?
                    .is_some()
            };
            if !more {
                return Ok(());
            }
        }
    }
}

/// Whether a response's body is JSON the learner can read.
pub fn learnable(headers: &hyper::HeaderMap) -> bool {
    let ct = crate::util::header_str(headers, "content-type").unwrap_or("");
    let enc = crate::util::header_str(headers, "content-encoding").unwrap_or("identity");
    ct.to_ascii_lowercase().contains("json") && enc.trim().eq_ignore_ascii_case("identity")
}

/// Where the learner records what it read.
pub struct Sink {
    pub state: Arc<State>,
    /// The configured namespaces, and where the response's ids land.
    pub names: Arc<Namespaces>,
    pub ctx: Landing,
    pub user: u64,
    pub limits: Limits,
    /// The ids may be learned (the request was no access to someone else's object and
    /// raised no signal); otherwise only an answer that names the user teaches.
    pub teaches: bool,
    /// The user's claim and the access the response answers, when that access counted
    /// as unowned: a response naming the user takes it back.
    pub vouch: Option<(Claim, Counted)>,
}

impl Sink {
    fn record(&self, body: &[u8]) {
        let claim = self.vouch.as_ref().map(|(c, _)| *c);
        let scan = scan_in(body, &self.names, &self.ctx, claim);
        let bola = &self.state.learned.bola;
        let vouched = self.vouch.as_ref().filter(|_| scan.names_user);
        if self.teaches || vouched.is_some() {
            bola.learn(self.user, &scan.ids, self.limits);
        }
        if let Some((_, counted)) = vouched {
            bola.vouch(self.user, counted, self.limits);
        }
    }
}

/// A response body passed through unchanged while its first `max` bytes are kept; when
/// it ends (or reaches `max`, or is dropped) the kept bytes are read for ids. The kept
/// bytes count against `MAX_TEED_BYTES` for all readers together; a frame that doesn't
/// fit ends the reading there.
pub struct Tee {
    inner: Body,
    buf: Vec<u8>,
    max: usize,
    sink: Option<Sink>,
    /// Bytes of `buf` reserved in `BolaState::teed`.
    held: usize,
}

impl Tee {
    pub fn new(inner: Body, max: usize, sink: Sink) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            max,
            sink: Some(sink),
            held: 0,
        }
    }

    /// Keeps `data` (up to `max`); false when the global budget has no room for it.
    fn keep(&mut self, data: &[u8]) -> bool {
        let Some(sink) = &self.sink else {
            return true;
        };
        let want = data.len().min(self.max.saturating_sub(self.buf.len()));
        if want == 0 {
            return true;
        }
        let teed = &sink.state.learned.bola.teed;
        if teed.fetch_add(want, Relaxed) + want > MAX_TEED_BYTES {
            teed.fetch_sub(want, Relaxed);
            sink.state.learned.bola.unread.fetch_add(1, Relaxed);
            return false;
        }
        self.held += want;
        self.buf.extend_from_slice(&data[..want]);
        true
    }

    fn release(&mut self) {
        if let Some(sink) = &self.sink {
            sink.state.learned.bola.teed.fetch_sub(self.held, Relaxed);
        }
        self.held = 0;
        self.buf = Vec::new();
    }

    fn finish(&mut self) {
        if let Some(sink) = &self.sink {
            sink.record(&self.buf);
        }
        self.release();
        self.sink = None;
    }
}

impl hyper::body::Body for Tee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if this.sink.is_some() {
                    let fits = frame.data_ref().is_none_or(|d| this.keep(d));
                    // before the last bytes go out, so the next request sees the ids
                    if !fits || this.buf.len() >= this.max || this.inner.is_end_stream() {
                        this.finish();
                    }
                }
            }
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => {
                this.release();
                this.sink = None;
            }
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        // a client that went away still received a 2xx of its own
        self.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The namespaces of `words`.
    fn space(words: &[&str]) -> Namespaces {
        let mut n = Namespaces::default();
        for w in words {
            n.add(names::noun(w).unwrap());
        }
        n
    }

    /// The owned-object key of `v` in the namespace `word`.
    fn k(ns: &Namespaces, word: &str, v: &str) -> u64 {
        ns.key(ns.of(word).unwrap(), v).unwrap()
    }

    fn ids(json: &str, ns: &Namespaces, route: &str) -> Vec<u64> {
        json_ids(json.as_bytes(), ns, ns.of(route))
    }

    #[test]
    fn ids_are_normalised() {
        assert_eq!(normalize(" 0042 ").as_deref(), Some("42"));
        assert_eq!(normalize("000").as_deref(), Some("0"));
        assert_eq!(
            normalize("123E4567-E89B-12D3-A456-426614174000").as_deref(),
            Some("123e4567-e89b-12d3-a456-426614174000")
        );
        assert_eq!(
            normalize("AbC").as_deref(),
            Some("AbC"),
            "other ids keep case"
        );
        assert_eq!(normalize("  "), None);
        assert_eq!(normalize(&"x".repeat(300)), None);
        assert!(is_word("me") && is_word("featured") && is_word("summer-sale"));
        assert!(!is_word("1077") && !is_word("Xk9fQ2") && !is_word("aBcDeF") && !is_word("o-12"));
        assert!(id_like_segment("1077") && id_like_segment("deadbeefdeadbeef"));
        assert!(!id_like_segment("orders") && !id_like_segment(""));
        // the same id in two namespaces is two keys
        let ns = space(&["orders", "products"]);
        assert_ne!(k(&ns, "order", "7"), k(&ns, "product", "7"));
        assert_eq!(k(&ns, "orders", "007"), k(&ns, "order", "7"));
    }

    #[test]
    fn id_fields_anywhere_in_their_namespace() {
        let ns = space(&["orders", "customers", "products", "users"]);
        let got = ids(
            r#"{"data":[{"id":1077,"total":"9.50","customer_id":"c-9","items":[{"productId":5}]},
               {"id":"1078","note":"id 99"}],"page":{"next_ids":[1079,"1080"],"count":2},
               "ID":7,"user-id":8,"orderID":9,"uuid":"123E4567-E89B-12D3-A456-426614174000",
               "valid":true,"identity":"nope","idle":3,"paid":4,"width":5,"_id":10}"#,
            &ns,
            "orders",
        );
        let want = [
            k(&ns, "order", "1077"),
            k(&ns, "customer", "c-9"),
            k(&ns, "product", "5"),
            k(&ns, "order", "1078"),
            k(&ns, "order", "7"),
            k(&ns, "user", "8"),
            k(&ns, "order", "9"),
            k(&ns, "order", "123e4567-e89b-12d3-a456-426614174000"),
            k(&ns, "order", "10"),
        ];
        assert_eq!(got, want);
        // floats that are integers, negative and fractional numbers, null, objects
        assert_eq!(
            ids(r#"{"id":1.0e3}"#, &ns, "order"),
            [k(&ns, "order", "1000")]
        );
        assert!(
            ids(
                r#"{"id":-3,"order_id":1.5,"user_id":null,"product_id":{"a":1}}"#,
                &ns,
                "order"
            )
            .is_empty()
        );
        // a top-level array of objects, and an id list's objects are walked too
        assert_eq!(
            ids(r#"[{"id":1},{"id":2}]"#, &ns, "orders"),
            [k(&ns, "order", "1"), k(&ns, "order", "2")]
        );
        assert_eq!(
            ids(r#"{"ids":[{"id":3}]}"#, &ns, "orders"),
            [k(&ns, "order", "3")]
        );
        assert_eq!(
            ids(r#"{"order_ids":[4,"5"],"parentOrderId":6}"#, &ns, "x"),
            [
                k(&ns, "order", "4"),
                k(&ns, "order", "5"),
                k(&ns, "order", "6")
            ]
        );
    }

    #[test]
    fn ids_of_other_resources_are_not_kept() {
        let ns = space(&["orders"]);
        // a catalog, by its key or by its route
        let catalog = r#"{"products":[{"id":1},{"id":2}]}"#;
        assert!(ids(catalog, &ns, "products").is_empty());
        assert!(
            ids(catalog, &ns, "orders").is_empty(),
            "the key wins over the route"
        );
        assert!(ids(r#"{"data":[{"id":1},{"id":2}]}"#, &ns, "products").is_empty());
        assert!(
            ids(r#"[{"id":1}]"#, &ns, "x").is_empty(),
            "an unknown route"
        );
        assert_eq!(
            ids(
                r#"{"data":[{"id":1}],"meta":{"product_id":2}}"#,
                &ns,
                "orders"
            ),
            [k(&ns, "order", "1")]
        );
        // what an order wraps is its own (line items, chosen products), not orders
        assert_eq!(
            ids(
                r#"{"id":100,"items":[{"id":150},{"id":151}],"customer":{"id":9}}"#,
                &ns,
                "orders"
            ),
            [k(&ns, "order", "100")]
        );
        // ... unless it shows its id last: the wrapped objects fall to the route
        assert_eq!(
            ids(r#"{"items":[{"id":150}],"id":100}"#, &ns, "orders"),
            [k(&ns, "order", "150"), k(&ns, "order", "100")]
        );
        // envelopes of envelopes, as GraphQL answers
        assert_eq!(
            ids(
                r#"{"data":{"orders":{"edges":[{"node":{"id":"T3"}}]}}}"#,
                &ns,
                "graphql"
            ),
            [k(&ns, "order", "T3")]
        );
        assert!(
            ids(
                r#"{"data":{"viewer":{"edges":[{"node":{"id":"T3"}}]}}}"#,
                &ns,
                "orders"
            )
            .is_empty()
        );
    }

    #[test]
    fn caps_and_broken_documents() {
        let ns = space(&["orders"]);
        let o = |v: &str| k(&ns, "order", v);
        // what precedes a cut or a syntax error counts
        assert_eq!(
            ids(r#"{"items":[{"id":1},{"id":2},{"id":"#, &ns, "orders"),
            [o("1"), o("2")]
        );
        assert!(ids("not json", &ns, "orders").is_empty());
        // deeper than 32 levels is skipped, not followed
        let deep = format!("{}{{\"id\":1}}{}", "[".repeat(40), "]".repeat(40));
        assert!(ids(&deep, &ns, "orders").is_empty());
        let shallow = format!("{}{{\"id\":1}}{}", "[".repeat(20), "]".repeat(20));
        assert_eq!(ids(&shallow, &ns, "orders"), [o("1")]);
        // at most 1 000 items per array, MAX_IDS_PER_RESPONSE per response
        let many: Vec<String> = (0..1500).map(|i| format!("{{\"id\":{i}}}")).collect();
        assert_eq!(
            ids(&format!("[{}]", many.join(",")), &ns, "orders").len(),
            1000
        );
        let lists: Vec<String> = (0..5)
            .map(|j| {
                let v: Vec<String> = (0..900).map(|i| (j * 1000 + i).to_string()).collect();
                format!("\"l{j}_order_ids\":[{}]", v.join(","))
            })
            .collect();
        assert_eq!(
            ids(&format!("{{{}}}", lists.join(",")), &ns, "x").len(),
            MAX_IDS_PER_RESPONSE
        );
    }

    #[test]
    fn responses_that_name_the_user_as_owner() {
        let ns = space(&["orders"]);
        let alice = Claim::new("https://id.example", "alice");
        let n42 = Claim::new("https://id.example", "42");
        let names = |json: &str, claim: Option<Claim>| {
            scan(json.as_bytes(), &ns, ns.of("orders"), claim).names_user
        };
        assert!(names(r#"{"id":7,"owner":"alice"}"#, Some(alice)));
        assert!(names(r#"{"id":7,"user_id":42}"#, Some(n42)));
        assert!(names(r#"{"id":7,"customerId":"42"}"#, Some(n42)));
        assert!(names(
            r#"{"data":{"id":7,"created_by":"alice"}}"#,
            Some(alice)
        ));
        assert!(names(r#"{"id":7,"owner":{"id":42,"name":"x"}}"#, Some(n42)));
        assert!(names(
            r#"{"order":{"owner":{"email":"alice"}}}"#,
            Some(alice)
        ));
        // someone else, other fields, arrays, too deep, no claim, another issuer: no
        assert!(!names(r#"{"id":7,"owner":"bob"}"#, Some(alice)));
        assert!(!names(
            r#"{"id":42,"total":"alice","note":"alice"}"#,
            Some(n42)
        ));
        assert!(!names(r#"{"id":7,"name":"alice"}"#, Some(alice)));
        assert!(!names(
            r#"{"id":7,"comments":[{"author":"alice"}]}"#,
            Some(alice)
        ));
        assert!(!names(r#"[{"owner":"alice"}]"#, Some(alice)));
        assert!(!names(r#"{"a":{"b":{"owner":"alice"}}}"#, Some(alice)));
        assert!(!names(
            r#"{"owner":{"friend":{"id":"alice"}}}"#,
            Some(alice)
        ));
        assert!(!names(r#"{"owner":"alice"}"#, None));
        // an answer names no issuer, so a claim matches under its own; that is why
        // `[identity]` gives no claim when tokens may come from several issuers
        let elsewhere = Claim::new("https://other.example", "alice");
        assert_ne!(elsewhere, alice, "the claim is bound to its issuer");
        assert!(names(r#"{"owner":"alice"}"#, Some(elsewhere)));
        // the ids are the same with or without the claim
        let doc = r#"{"id":7,"owner_id":42,"items":[{"order_id":8}]}"#;
        let with = scan(doc.as_bytes(), &ns, ns.of("orders"), Some(n42)).ids;
        assert_eq!(with, ids(doc, &ns, "orders"));
        assert_eq!(with, [k(&ns, "order", "7"), k(&ns, "order", "8")]);
    }

    #[test]
    fn only_plain_json_is_learnable() {
        let mut h = hyper::HeaderMap::new();
        h.insert("content-type", "application/vnd.api+json".parse().unwrap());
        assert!(learnable(&h));
        h.insert("content-encoding", "gzip".parse().unwrap());
        assert!(!learnable(&h));
        let mut h = hyper::HeaderMap::new();
        h.insert("content-type", "text/html".parse().unwrap());
        assert!(!learnable(&h));
    }
}
