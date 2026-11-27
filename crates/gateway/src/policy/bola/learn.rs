//! Ownership learning: the object ids in a user's own successful responses.
//!
//! * **JSON bodies** (a content type naming JSON, not compressed): the scalars of
//!   id-like fields (`id`, `*_id`, `*Id`, `uuid`, `*_uuid`, and lists of them: `ids`,
//!   `*_ids`, `*Ids`) anywhere in the document, read in one pass without building a
//!   tree, within the WAF's JSON caps (depth 32, 1 000 items per object or array) and
//!   `bola.max_response_bytes`. A truncated body gives the ids before the cut.
//! * **Created objects**: the id in the `Location` of a `POST` / `PUT` answered 2xx or
//!   3xx (the template parameter when it is a configured endpoint, else every id-like
//!   path segment).
//! * **Objects that name their owner**: when the answer to an object access names the
//!   user (their verified user claim) in an owner field near its top (`owner`,
//!   `user_id`, `customer`, `created_by`, …, or `id` / `username` / `email` of such an
//!   object; not inside arrays), the object was the user's own, and the access no longer
//!   counts as unowned. This is what spares a client that opens its objects without
//!   listing them first (a cached list, a deep link).
//!
//! The body is read as it streams to the client ([`Tee`]): nothing waits, and the ids
//! are recorded before the last byte is handed on, so the client's next request already
//! sees them.

use std::borrow::Cow;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Frame, SizeHint};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::store::{Counted, Limits};
use crate::identity::Claim;
use crate::proxy::Body;
use crate::state::State;

/// The WAF's JSON caps.
const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 1_000;
/// Most ids taken from one response.
pub const MAX_IDS_PER_RESPONSE: usize = 2_000;
/// Longest id value kept (longer values are not ids).
const MAX_ID_BYTES: usize = 256;

/// The canonical text of an id: trimmed; digits without leading zeros; UUIDs in lower
/// case. Empty or over-long values are not ids.
pub fn normalize(raw: &str) -> Option<Cow<'_, str>> {
    let v = raw.trim();
    if v.is_empty() || v.len() > MAX_ID_BYTES {
        return None;
    }
    if v.bytes().all(|b| b.is_ascii_digit()) {
        let t = v.trim_start_matches('0');
        return Some(Cow::Borrowed(if t.is_empty() { "0" } else { t }));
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

/// The stored form of an object id.
pub fn object_hash(raw: &str) -> Option<u64> {
    normalize(raw).map(|v| crate::policy::hash("bola-object", &v))
}

/// Whether a JSON key names one id (`one`) or a list of them.
fn id_key(k: &str) -> Option<bool> {
    let lower = k.to_ascii_lowercase();
    let camel = |suffix: &str| {
        k.strip_suffix(suffix)
            .and_then(|p| p.chars().last())
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    };
    if lower == "id" || lower == "uuid" || lower.ends_with("_id") || lower.ends_with("-id") {
        return Some(true);
    }
    if lower.ends_with("_uuid") || camel("Id") || camel("ID") || camel("Uuid") {
        return Some(true);
    }
    if lower == "ids" || lower.ends_with("_ids") || camel("Ids") || camel("IDs") {
        return Some(false);
    }
    None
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

/// What a JSON response holds for ownership.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// The id hashes (see the module docs).
    pub ids: Vec<u64>,
    /// An owner field holds the user's claim.
    pub names_user: bool,
}

/// The id hashes in a JSON document, and (with a `claim`) whether it names the user as
/// an owner (see the module docs).
pub fn scan(text: &[u8], claim: Option<Claim>) -> Scan {
    let mut out = Scan::default();
    let mut de = serde_json::Deserializer::from_slice(text);
    let _ = Walk {
        depth: 0,
        take: Take::No,
        owner: false,
        shallow: claim.is_some(),
        claim,
        out: &mut out,
    }
    .deserialize(&mut de);
    out
}

/// The id hashes in a JSON document.
pub fn json_ids(text: &[u8]) -> Vec<u64> {
    scan(text, None).ids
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
struct Walk<'o> {
    depth: usize,
    take: Take,
    /// The value is (in) an owner field.
    owner: bool,
    /// Owner keys count here: no array on the way, less than [`OWNER_DEPTH`] deep.
    shallow: bool,
    claim: Option<Claim>,
    out: &'o mut Scan,
}

impl Walk<'_> {
    fn push(&mut self, v: &str) {
        if self.take != Take::No && self.out.ids.len() < MAX_IDS_PER_RESPONSE {
            if let Some(h) = object_hash(v) {
                self.out.ids.push(h);
            }
        }
        if self.owner && !self.out.names_user && self.claim.is_some_and(|c| c.matches(v)) {
            self.out.names_user = true;
        }
    }

    fn child(&mut self, take: Take, owner: bool, shallow: bool) -> Walk<'_> {
        let out = &mut *self.out;
        Walk {
            depth: self.depth + 1,
            take,
            owner,
            shallow,
            claim: self.claim,
            out,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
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
        while let Some(k) = m.next_key::<Cow<'de, str>>()? {
            items += 1;
            if items > MAX_ITEMS {
                m.next_value::<IgnoredAny>()?;
                continue;
            }
            let take = match id_key(&k) {
                Some(true) => Take::One,
                Some(false) => Take::List,
                None => Take::No,
            };
            let shallow = self.shallow && self.depth + 1 < OWNER_DEPTH;
            let owner = (self.shallow && owner_key(&k)) || (self.owner && owner_field(&k));
            m.next_value_seed(self.child(take, owner, shallow))?;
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
        let mut items = 0;
        loop {
            items += 1;
            // (owners are not looked for in arrays: a comment's author is not the
            // object's owner)
            let more = if items > MAX_ITEMS {
                s.next_element::<IgnoredAny>()?.is_some()
            } else {
                s.next_element_seed(self.child(take, false, false))?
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
    pub user: u64,
    pub limits: Limits,
    /// The user's claim and the access the response answers, when that access counted
    /// as unowned: a response naming the user takes it back.
    pub vouch: Option<(Claim, Counted)>,
}

impl Sink {
    fn record(&self, body: &[u8]) {
        let claim = self.vouch.as_ref().map(|(c, _)| *c);
        let scan = scan(body, claim);
        let bola = &self.state.learned.bola;
        bola.learn(self.user, &scan.ids, self.limits);
        if let Some((_, counted)) = self.vouch.as_ref().filter(|_| scan.names_user) {
            bola.vouch(self.user, counted, self.limits);
        }
    }
}

/// A response body passed through unchanged while its first `max` bytes are kept; when
/// it ends (or reaches `max`, or is dropped) the kept bytes are read for ids.
pub struct Tee {
    inner: Body,
    buf: Vec<u8>,
    max: usize,
    sink: Option<Sink>,
}

impl Tee {
    pub fn new(inner: Body, max: usize, sink: Sink) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            max,
            sink: Some(sink),
        }
    }

    fn finish(&mut self) {
        if let Some(sink) = self.sink.take() {
            sink.record(&self.buf);
            self.buf = Vec::new();
        }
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
                    if let Some(data) = frame.data_ref() {
                        let room = this.max.saturating_sub(this.buf.len());
                        this.buf.extend_from_slice(&data[..data.len().min(room)]);
                    }
                    // before the last bytes go out, so the next request sees the ids
                    if this.buf.len() >= this.max || this.inner.is_end_stream() {
                        this.finish();
                    }
                }
            }
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => this.sink = None,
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

    fn ids(json: &str) -> Vec<u64> {
        json_ids(json.as_bytes())
    }

    fn h(v: &str) -> u64 {
        object_hash(v).unwrap()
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
    }

    #[test]
    fn id_fields_anywhere_in_the_document() {
        let got = ids(
            r#"{"data":[{"id":1077,"total":"9.50","customer_id":"c-9","items":[{"productId":5}]},
               {"id":"1078","note":"id 99"}],"page":{"next_ids":[1079,"1080"],"count":2},
               "ID":7,"user-id":8,"orderID":9,"uuid":"123E4567-E89B-12D3-A456-426614174000",
               "valid":true,"identity":"nope","idle":3,"paid":4,"width":5}"#,
        );
        let want: Vec<u64> = [
            "1077",
            "c-9",
            "5",
            "1078",
            "1079",
            "1080",
            "7",
            "8",
            "9",
            "123e4567-e89b-12d3-a456-426614174000",
        ]
        .iter()
        .map(|v| h(v))
        .collect();
        assert_eq!(got, want);
        // floats that are integers, negative and fractional numbers, null, objects
        assert_eq!(ids(r#"{"id":1.0e3}"#), [h("1000")]);
        assert!(ids(r#"{"id":-3,"x_id":1.5,"y_id":null,"z_id":{"a":1}}"#).is_empty());
        // a top-level array of objects, and an id list's objects are walked too
        assert_eq!(ids(r#"[{"id":1},{"id":2}]"#), [h("1"), h("2")]);
        assert_eq!(ids(r#"{"ids":[{"id":3}]}"#), [h("3")]);
    }

    #[test]
    fn caps_and_broken_documents() {
        // what precedes a cut or a syntax error counts
        assert_eq!(
            ids(r#"{"items":[{"id":1},{"id":2},{"id":"#),
            [h("1"), h("2")]
        );
        assert!(ids("not json").is_empty());
        // deeper than 32 levels is skipped, not followed
        let deep = format!("{}{{\"id\":1}}{}", "[".repeat(40), "]".repeat(40));
        assert!(ids(&deep).is_empty());
        let shallow = format!("{}{{\"id\":1}}{}", "[".repeat(20), "]".repeat(20));
        assert_eq!(ids(&shallow), [h("1")]);
        // at most 1 000 items per array, MAX_IDS_PER_RESPONSE per response
        let many: Vec<String> = (0..1500).map(|i| format!("{{\"id\":{i}}}")).collect();
        assert_eq!(ids(&format!("[{}]", many.join(","))).len(), 1000);
        let lists: Vec<String> = (0..5)
            .map(|j| {
                let v: Vec<String> = (0..900).map(|i| (j * 1000 + i).to_string()).collect();
                format!("\"l{j}_ids\":[{}]", v.join(","))
            })
            .collect();
        assert_eq!(
            ids(&format!("{{{}}}", lists.join(","))).len(),
            MAX_IDS_PER_RESPONSE
        );
    }

    #[test]
    fn responses_that_name_the_user_as_owner() {
        let alice = Some(Claim::new("https://id.example", "alice"));
        let n42 = Some(Claim::new("https://id.example", "42"));
        let names = |json: &str, claim| scan(json.as_bytes(), claim).names_user;
        assert!(names(r#"{"id":7,"owner":"alice"}"#, alice));
        assert!(names(r#"{"id":7,"user_id":42}"#, n42));
        assert!(names(r#"{"id":7,"customerId":"42"}"#, n42));
        assert!(names(r#"{"data":{"id":7,"created_by":"alice"}}"#, alice));
        assert!(names(r#"{"id":7,"owner":{"id":42,"name":"x"}}"#, n42));
        assert!(names(r#"{"order":{"owner":{"email":"alice"}}}"#, alice));
        // someone else, other fields, arrays, too deep, no claim: no
        assert!(!names(r#"{"id":7,"owner":"bob"}"#, alice));
        assert!(!names(r#"{"id":42,"total":"alice","note":"alice"}"#, n42));
        assert!(!names(r#"{"id":7,"name":"alice"}"#, alice));
        assert!(!names(r#"{"id":7,"comments":[{"author":"alice"}]}"#, alice));
        assert!(!names(r#"[{"owner":"alice"}]"#, alice));
        assert!(!names(r#"{"a":{"b":{"owner":"alice"}}}"#, alice));
        assert!(!names(r#"{"owner":{"friend":{"id":"alice"}}}"#, alice));
        assert!(!names(r#"{"owner":"alice"}"#, None));
        // an answer names no issuer, so a claim matches under its own; that is why
        // `[identity]` gives no claim when tokens may come from several issuers
        let elsewhere = Some(Claim::new("https://other.example", "alice"));
        assert_ne!(elsewhere, alice, "the claim is bound to its issuer");
        assert!(names(r#"{"owner":"alice"}"#, elsewhere));
        // the ids are the same with or without the claim
        let doc = r#"{"id":7,"owner_id":42,"items":[{"id":8}]}"#;
        assert_eq!(scan(doc.as_bytes(), n42).ids, json_ids(doc.as_bytes()));
        assert_eq!(json_ids(doc.as_bytes()), [h("7"), h("42"), h("8")]);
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
