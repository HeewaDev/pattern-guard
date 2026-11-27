//! Resource namespaces: which kind of object an id names, so that ids learned from one
//! resource never vouch for another (`GET /api/products` returning products 1–1000 must
//! not make the user the owner of `/api/orders/1`–`1000`).
//!
//! An id is owned *within a namespace*, a canonical resource name ([`noun`]):
//!
//! * **An endpoint's namespaces** (the check side): the path segment before the object
//!   parameter (`/api/orders/{id}` → `order`) and the parameter's own name without an
//!   id suffix (`{order}`, `{order_id}` → `order`). An endpoint without either
//!   (`/{id}`) is refused when the config is compiled.
//! * **A learned id's namespace** (the response side), the first that applies:
//!   1. the prefix of its key: `order_id`, `orderId`, `order_uuid`, `order_ids`,
//!      `parentOrderId` → `order` (the last word of the prefix);
//!   2. for a bare `id` / `uuid` / `ids`, the nearest enclosing key that names
//!      something: `{"orders": [{"id": 1}]}` → `order`. Envelope words ([`WRAPPERS`]:
//!      `data`, `items`, `results`, `edges`, `node`, …) are skipped, unless they hold
//!      the sub-objects of an object that showed its own `id` first
//!      (`{"id": 1, "items": [{"id": 5}]}`: item 5 is an `item`);
//!   3. otherwise the route the response answers ([`route_noun`]): an endpoint or its
//!      collection route (`/api/orders`, `/api/orders/recent`) gives the endpoint's
//!      namespace, any other path the noun of its last word segment
//!      (`/api/products?page=2` → `product`, `/api/orders/7/items` → `item`).
//!
//! Only ids in a namespace of some configured endpoint are kept at all, so a catalog
//! answer costs no memory and cannot push the user's own objects out.
//!
//! [`noun`] folds singular and plural onto one form without a dictionary: `orders` and
//! `order` → `order`, `categories` and `category` → `categori`, `addresses` and
//! `address` → `addr`. Irregular plurals (`people` / `person`) don't meet; name the
//! parameter after the form the API uses in its id fields (`/api/people/{person}`).

/// The namespaces of the configured endpoints, and how an id is keyed in each: the
/// owned-object key of an id is a hash of the namespace and the normalised id.
#[derive(Debug, Default)]
pub struct Namespaces {
    names: Vec<String>,
    scopes: Vec<String>,
}

impl Namespaces {
    /// The index of the namespace `noun`, added if new.
    pub fn add(&mut self, noun: String) -> usize {
        if let Some(i) = self.index(&noun) {
            return i;
        }
        self.scopes.push(format!("bola-owned:{noun}"));
        self.names.push(noun);
        self.names.len() - 1
    }

    /// The index of the namespace `noun` (already canonical).
    pub fn index(&self, noun: &str) -> Option<usize> {
        self.names.iter().position(|n| n == noun)
    }

    /// The namespace a word names (a key, a path segment), if it is one of these.
    pub fn of(&self, word: &str) -> Option<usize> {
        noun(word).and_then(|n| self.index(&n))
    }

    /// The owned-object key of `value` (an id, normalised here) in namespace `i`.
    pub fn key(&self, i: usize, value: &str) -> Option<u64> {
        let v = super::learn::normalize(value)?;
        Some(crate::policy::hash(&self.scopes[i], &v))
    }

    pub fn name(&self, i: usize) -> &str {
        &self.names[i]
    }
}

/// The canonical form of a resource name: its ASCII letters and digits in lower case,
/// trailing `s` and `e` dropped, and a final `y` read as `i`. `None` when it has no
/// ASCII letter or digit.
pub fn noun(word: &str) -> Option<String> {
    let w: String = word
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if w.is_empty() {
        return None;
    }
    let trimmed = w.trim_end_matches(['s', 'e']);
    let mut n = if trimmed.len() >= 2 {
        trimmed.to_string()
    } else {
        w.clone()
    };
    if n.ends_with('y') {
        n.pop();
        n.push('i');
    }
    Some(n)
}

/// Envelope words, as [`noun`]s: keys that wrap objects without naming what they are.
pub const WRAPPERS: &[&str] = &[
    "data",
    "item",
    "result",
    "record",
    "content",
    "entri",
    "list",
    "row",
    "nod",
    "edg",
    "payload",
    "respon",
    "pag",
    "hit",
    "object",
    "element",
    "collection",
    "valu",
    "bodi",
    "embedded",
    "attribut",
];

/// Whether a [`noun`] is an envelope word.
pub fn is_wrapper(noun: &str) -> bool {
    WRAPPERS.contains(&noun)
}

/// The last word of an id key's prefix (`parentOrder` → `Order`, `shipping_address` →
/// `address`).
pub fn last_word(prefix: &str) -> &str {
    let p = prefix.trim_end_matches(['_', '-']);
    let snake = p.rfind(['_', '-']).map_or(0, |i| i + 1);
    let tail = &p[snake..];
    // camelCase: the last upper-case letter that follows a lower-case letter or digit
    let b = tail.as_bytes();
    let camel = (1..b.len())
        .rev()
        .find(|&i| {
            b[i].is_ascii_uppercase()
                && (b[i - 1].is_ascii_lowercase() || b[i - 1].is_ascii_digit())
        })
        .unwrap_or(0);
    &tail[camel..]
}

/// Whether a JSON key names an id: `Some((one, prefix))`, where `one` is false for a
/// list of ids and `prefix` is what precedes the id suffix (`None` for a bare `id`,
/// `_id`, `uuid` or `ids`).
pub fn id_key(k: &str) -> Option<(bool, Option<&str>)> {
    let lower = k.to_ascii_lowercase();
    let camel = |suffix: &str| {
        k.strip_suffix(suffix).filter(|p| {
            p.chars()
                .last()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
    };
    let snake = |suffix: &str| {
        lower
            .ends_with(suffix)
            .then(|| &k[..k.len() - suffix.len()])
            .filter(|p| !p.is_empty())
    };
    if lower == "id" || lower == "uuid" || lower == "_id" {
        return Some((true, None));
    }
    if lower == "ids" {
        return Some((false, None));
    }
    let one = (snake("_id")
        .or_else(|| snake("-id"))
        .or_else(|| snake("_uuid")))
    .or_else(|| {
        camel("Id")
            .or_else(|| camel("ID"))
            .or_else(|| camel("Uuid"))
    });
    if let Some(p) = one {
        return Some((true, Some(p)));
    }
    let list = snake("_ids").or_else(|| camel("Ids").or_else(|| camel("IDs")));
    list.map(|p| (false, Some(p)))
}

/// The noun of a route's last word segment, skipping trailing id-like segments
/// (`/api/orders/1077` → `order`); `None` for `/` or a path of ids only.
pub fn route_noun(path: &str) -> Option<String> {
    (path.split('/').rev())
        .filter(|s| !s.is_empty() && !super::learn::id_like_segment(s))
        .find_map(noun)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(w: &str) -> String {
        noun(w).unwrap()
    }

    #[test]
    fn singular_and_plural_meet() {
        for (plural, singular) in [
            ("orders", "order"),
            ("categories", "category"),
            ("addresses", "address"),
            ("statuses", "status"),
            ("boxes", "box"),
            ("matches", "match"),
            ("caches", "cache"),
            ("cases", "case"),
            ("invoices", "invoice"),
            ("movies", "movie"),
            ("keys", "key"),
            ("Orders", "ORDER"),
            ("line-items", "line_item"),
            ("wishlists", "WishList"),
        ] {
            assert_eq!(n(plural), n(singular), "{plural} / {singular}");
        }
        assert_eq!(n("orders"), "order");
        assert_eq!(n("v2"), "v2");
        assert_eq!(n("es"), "es", "never empty");
        assert_eq!(noun("_-"), None);
        assert_eq!(noun("заказы"), None);
        // different resources stay apart
        for (a, b) in [
            ("orders", "products"),
            ("orders", "users"),
            ("lists", "orders"),
            ("items", "orders"),
            ("invoices", "orders"),
        ] {
            assert_ne!(n(a), n(b), "{a} / {b}");
        }
    }

    #[test]
    fn wrappers_are_canonical() {
        for w in WRAPPERS {
            assert_eq!(noun(w).as_deref(), Some(*w), "{w}");
        }
        for w in [
            "data",
            "items",
            "results",
            "edges",
            "node",
            "_embedded",
            "entries",
        ] {
            assert!(is_wrapper(&n(w)), "{w}");
        }
        for w in [
            "orders", "order", "products", "included", "customer", "owner",
        ] {
            assert!(!is_wrapper(&n(w)), "{w}");
        }
    }

    #[test]
    fn id_keys_and_their_prefixes() {
        assert_eq!(id_key("id"), Some((true, None)));
        assert_eq!(id_key("UUID"), Some((true, None)));
        assert_eq!(id_key("ID"), Some((true, None)));
        assert_eq!(id_key("_id"), Some((true, None)), "MongoDB");
        assert_eq!(id_key("ids"), Some((false, None)));
        assert_eq!(id_key("order_id"), Some((true, Some("order"))));
        assert_eq!(id_key("user-id"), Some((true, Some("user"))));
        assert_eq!(id_key("orderId"), Some((true, Some("order"))));
        assert_eq!(id_key("orderID"), Some((true, Some("order"))));
        assert_eq!(id_key("order_uuid"), Some((true, Some("order"))));
        assert_eq!(id_key("orderUuid"), Some((true, Some("order"))));
        assert_eq!(id_key("order_ids"), Some((false, Some("order"))));
        assert_eq!(id_key("orderIds"), Some((false, Some("order"))));
        assert_eq!(id_key("ORDER_ID"), Some((true, Some("ORDER"))));
        for no in ["identity", "idle", "paid", "width", "valid", "squid"] {
            assert_eq!(id_key(no), None, "{no}");
        }
        assert_eq!(last_word("order"), "order");
        assert_eq!(last_word("parentOrder"), "Order");
        assert_eq!(last_word("shipping_address"), "address");
        assert_eq!(last_word("owner-user"), "user");
        assert_eq!(last_word("v2Order"), "Order");
        assert_eq!(last_word("ORDER"), "ORDER");
    }

    #[test]
    fn routes_name_their_resource() {
        assert_eq!(route_noun("/api/products").as_deref(), Some("product"));
        assert_eq!(route_noun("/api/orders/1077").as_deref(), Some("order"));
        assert_eq!(
            route_noun("/api/orders/1077/items").as_deref(),
            Some("item")
        );
        assert_eq!(
            route_noun("/v1/carts/9f1c0d6e2b7a4c3d/").as_deref(),
            Some("cart")
        );
        assert_eq!(route_noun("/"), None);
        assert_eq!(route_noun("/1077"), None);
    }
}
