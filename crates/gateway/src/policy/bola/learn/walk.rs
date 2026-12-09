//! Reading a JSON response for the ids it names: where they land, and the walk over the
//! document.

use std::borrow::Cow;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::MAX_IDS_PER_RESPONSE;
use super::ids::{normalize, owner_field, owner_key};
use crate::identity::Claim;
use crate::policy::bola::names::{self, KeyNs, Namespaces};

/// JSON caps of the reader (depth, and items per object or array).
const MAX_DEPTH: usize = 32;
const MAX_ITEMS: usize = 1_000;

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
