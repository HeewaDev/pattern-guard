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
        self.key_in(i, "", value)
    }

    /// The owned-object key of `value` in namespace `i` under `scope`: the values of an
    /// endpoint's other path parameters (`acme` for `/t/{tenant}/invoices/{id}`), so that
    /// invoice 5 of one tenant never vouches for invoice 5 of another. `""`: unscoped.
    pub fn key_in(&self, i: usize, scope: &str, value: &str) -> Option<u64> {
        let v = super::learn::normalize(value)?;
        Some(if scope.is_empty() {
            crate::policy::hash(&self.scopes[i], &v)
        } else {
            crate::policy::hash(&format!("{}\u{1f}{scope}", self.scopes[i]), &v)
        })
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

/// Envelope words that never name sub-objects, as [`noun`]s: under an object that showed
/// its own `id` they still wrap the answer, not its parts (`{"id": "req-1", "data":
/// [{"id": 1}]}`: a request id, then the orders). `items`, `rows`, `entries`, … under an
/// object are its parts (an order's line items).
const PURE_WRAPPERS: &[&str] = &[
    "data",
    "result",
    "content",
    "payload",
    "respon",
    "object",
    "element",
    "collection",
    "valu",
    "bodi",
    "embedded",
    "attribut",
];

/// Whether a [`noun`] is an envelope word that never names sub-objects.
pub fn is_pure_wrapper(noun: &str) -> bool {
    PURE_WRAPPERS.contains(&noun)
}

/// What a JSON key that isn't an id key says about the ids below it.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyNs {
    /// An envelope word (its [`noun`]): what it wraps keeps the enclosing namespace.
    Wrapper(String),
    /// A configured namespace.
    Ns(usize),
    /// Names something that isn't configured: ids below it are no endpoint's.
    Other,
}

/// The words of a key: split at `_`, `-`, spaces, dots and camelCase boundaries
/// (`recentOrders` → `recent`, `Orders`; `order_history` → `order`, `history`).
pub fn words(k: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for part in k.split(['_', '-', ' ', '.']).filter(|p| !p.is_empty()) {
        let b = part.as_bytes();
        let mut start = 0;
        for i in 1..b.len() {
            let lower_to_upper = b[i].is_ascii_uppercase()
                && (b[i - 1].is_ascii_lowercase() || b[i - 1].is_ascii_digit());
            // `HTMLParser`: the last capital of a run starts the next word
            let acronym_end = b[i].is_ascii_lowercase()
                && i >= 2
                && b[i - 1].is_ascii_uppercase()
                && b[i - 2].is_ascii_uppercase();
            let at = if acronym_end { i - 1 } else { i };
            if (lower_to_upper || acronym_end) && at > start {
                out.push(&part[start..at]);
                start = at;
            }
        }
        out.push(&part[start..]);
    }
    out
}

/// The namespace a key gives the ids below it: the whole key when it names a
/// configured resource or an envelope; else the last of its words that names a
/// configured resource (`myOrders`, `recentOrders`, `orderList`, `order_history` →
/// `order`); a key made of envelope words only is an envelope; anything else is
/// [`KeyNs::Other`].
pub fn key_namespace(names: &Namespaces, k: &str) -> Option<KeyNs> {
    let whole = noun(k)?;
    if let Some(i) = names.index(&whole) {
        return Some(KeyNs::Ns(i));
    }
    if is_wrapper(&whole) {
        return Some(KeyNs::Wrapper(whole));
    }
    let mut all_wrappers = true;
    let mut last_wrapper = None;
    for w in words(k).into_iter().rev() {
        let Some(n) = noun(w) else { continue };
        if let Some(i) = names.index(&n) {
            return Some(KeyNs::Ns(i));
        }
        if is_wrapper(&n) {
            last_wrapper.get_or_insert(n);
        } else {
            all_wrappers = false;
        }
    }
    Some(match last_wrapper {
        Some(w) if all_wrappers => KeyNs::Wrapper(w),
        _ => KeyNs::Other,
    })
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
    fn compound_keys_name_their_resource() {
        let mut names = Namespaces::default();
        let order = names.add(n("orders"));
        let item = names.add(n("items"));
        for k in [
            "myOrders",
            "recentOrders",
            "orderList",
            "order_history",
            "ORDERS",
            "past-orders",
        ] {
            assert_eq!(key_namespace(&names, k), Some(KeyNs::Ns(order)), "{k}");
        }
        assert_eq!(key_namespace(&names, "lineItems"), Some(KeyNs::Ns(item)));
        assert_eq!(
            key_namespace(&names, "data"),
            Some(KeyNs::Wrapper("data".into()))
        );
        assert_eq!(
            key_namespace(&names, "dataRows"),
            Some(KeyNs::Wrapper("row".into()))
        );
        assert_eq!(
            key_namespace(&names, "customerAddresses"),
            Some(KeyNs::Other)
        );
        assert_eq!(key_namespace(&names, "_-"), None);
        assert_eq!(words("recentOrders"), ["recent", "Orders"]);
        assert_eq!(words("HTMLParser"), ["HTML", "Parser"]);
        assert_eq!(words("order_history"), ["order", "history"]);
        // scoped keys differ by scope, and the empty scope is the plain key
        assert_ne!(
            names.key_in(order, "acme", "5"),
            names.key_in(order, "globex", "5")
        );
        assert_eq!(names.key_in(order, "", "5"), names.key(order, "5"));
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
