//! The demo shop's data and the secrets an exploit reveals. The oracle confirms a
//! vulnerability when one of these markers comes back in a response.

/// A product the shop hides (`hidden = 1`); listing it means the WHERE clause was broken.
pub const HIDDEN_PRODUCT: &str = "Prototype grinder X-9 (unreleased)";
/// The admin's password hash in `users`; seeing it means a UNION read another table.
pub const ADMIN_HASH: &str = "$2y$10$Jq7vK0bZ1rT9mWcXeYpQ8uO4nD5sL2hG6fA3kB8iV0wE1zR7tN9yS";

/// `products`: (id, name, price, hidden).
pub const PRODUCTS: &[(i64, &str, f64, i64)] = &[
    (1, "Espresso cup", 9.5, 0),
    (2, "Burr grinder", 89.0, 0),
    (3, "Milk jug", 14.0, 0),
    (4, HIDDEN_PRODUCT, 999.0, 1),
    (5, "Pour-over kettle", 39.0, 0),
];

/// `users`: (id, username, password_hash, email).
pub const USERS: &[(i64, &str, &str, &str)] = &[
    (1, "admin", ADMIN_HASH, "admin@shop.example"),
    (
        2,
        "alice",
        "$2y$10$8cQ1nZ4rT7yU0iO3pA6sD9fG2hJ5kL8zX1cV4bN7mQ0wE3rT6yU9i",
        "alice@shop.example",
    ),
    (
        3,
        "mallory",
        "$2y$10$Z9xW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7zY6xW5vU4tS3rQ2",
        "mallory@shop.example",
    ),
];

/// The attacker's own account (`[[logins]]` and BOLA scenarios): a real customer.
pub const ATTACKER_USER: &str = "mallory";

/// The secret the shop signs its API tokens with (HS256), shared with the gateway's
/// `[identity]` in `gateway.toml`. A demo value for this harness only.
pub const JWT_SECRET: &str = "demo-shop-red-team-only-hs256-secret-0001";

/// An API token for `user` as the shop issues it: an HS256 JWT with `sub` and an `exp`
/// a day ahead.
pub fn token(user: &str) -> String {
    use pattern_guard_gateway::identity::jwt::b64url_encode;
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        + 86_400;
    let claims = serde_json::json!({"sub": user, "exp": exp}).to_string();
    let msg = format!(
        "{}.{}",
        b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#),
        b64url_encode(claims.as_bytes())
    );
    format!("{msg}.{}", b64url_encode(&sign(&msg)))
}

fn sign(msg: &str) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut mac =
        Hmac::<sha2::Sha256>::new_from_slice(JWT_SECRET.as_bytes()).expect("any key length");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// The customer an `Authorization: Bearer` header names, if the shop issued the token and
/// it hasn't expired.
pub fn token_user(authorization: &str) -> Option<String> {
    use hmac::{Hmac, Mac};
    use pattern_guard_gateway::identity::jwt::b64url_decode;
    let t = authorization.strip_prefix("Bearer ")?;
    let (msg, sig) = t.rsplit_once('.')?;
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(JWT_SECRET.as_bytes()).ok()?;
    mac.update(msg.as_bytes());
    mac.verify_slice(&b64url_decode(sig)?).ok()?;
    let claims: serde_json::Value =
        serde_json::from_slice(&b64url_decode(msg.split('.').nth(1)?)?).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    (claims["exp"].as_u64()? > now).then_some(())?;
    claims["sub"].as_str().map(str::to_string)
}

/// The attacker's API token.
pub fn attacker_token() -> String {
    token(ATTACKER_USER)
}

/// The admin's password: a seasonal password, the 12th guess of the attacker's list.
pub const ADMIN_PASSWORD: &str = "Autumn2026!";

/// Orders `/api/orders/{id}` serves: ids 1000..3000, owners assigned by a fixed rule
/// among [`CUSTOMER_COUNT`] customers; the attacker owns 1002 and 1077.
pub const ORDER_FIRST: i64 = 1000;
pub const ORDER_COUNT: i64 = 2000;
/// Customers besides the attacker (the benign simulation's population).
pub const CUSTOMER_COUNT: usize = 240;
const NAMED: &[&str] = &["alice", "bob", "carol", "dave", "erin", "frank", "grace"];

/// The `i`-th customer: the named ones first, then `customer007` and on.
pub fn customer(i: usize) -> String {
    NAMED
        .get(i)
        .map_or_else(|| format!("customer{i:03}"), |n| n.to_string())
}

pub fn order_owner(id: i64) -> Option<String> {
    if !(ORDER_FIRST..ORDER_FIRST + ORDER_COUNT).contains(&id) {
        return None;
    }
    if id == 1002 || id == 1077 {
        return Some(ATTACKER_USER.to_string());
    }
    let h = (id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
    Some(customer(h as usize % CUSTOMER_COUNT))
}

/// The orders of `user`, by id.
pub fn orders_of(user: &str) -> Vec<i64> {
    (ORDER_FIRST..ORDER_FIRST + ORDER_COUNT)
        .filter(|&i| order_owner(i).as_deref() == Some(user))
        .collect()
}

/// An order as the API returns it.
pub fn order_body(id: i64, owner: &str) -> String {
    let cents = (id * 7919) % 20_000 + 500;
    serde_json::json!({
        "id": id,
        "owner": owner,
        "total": format!("{}.{:02}", cents / 100, cents % 100),
        "ship_to": format!("{} {}, {} Example Street", owner, id % 97, id % 31 + 1),
    })
    .to_string()
}

/// The order as the API returns it.
pub fn order_json(id: i64) -> Option<String> {
    order_owner(id).map(|owner| order_body(id, &owner))
}

/// Wishlists `/api/lists/{id}` serves: one per customer (`LIST_FIRST + i`, the
/// attacker's last), viewable by anyone with the link, and a few featured public lists.
pub const LIST_FIRST: i64 = 7000;
pub const FEATURED_LISTS: &[i64] = &[6900, 6901, 6902, 6903, 6904];

/// The wishlist of `user`.
pub fn list_of(user: &str) -> Option<i64> {
    if user == ATTACKER_USER {
        return Some(LIST_FIRST + CUSTOMER_COUNT as i64);
    }
    (0..CUSTOMER_COUNT)
        .find(|&i| customer(i) == user)
        .map(|i| LIST_FIRST + i as i64)
}

/// A wishlist as the API returns it.
pub fn list_json(id: i64) -> Option<String> {
    let owner = if FEATURED_LISTS.contains(&id) {
        "shop".to_string()
    } else if id == LIST_FIRST + CUSTOMER_COUNT as i64 {
        ATTACKER_USER.to_string()
    } else if (LIST_FIRST..LIST_FIRST + CUSTOMER_COUNT as i64).contains(&id) {
        customer((id - LIST_FIRST) as usize)
    } else {
        return None;
    };
    Some(
        serde_json::json!({
            "id": id,
            "owner": owner,
            "items": [{"product_id": 1 + id % 5}, {"product_id": 1 + (id + 2) % 5}],
        })
        .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_have_owners_and_the_attacker_owns_two() {
        assert_eq!(orders_of(ATTACKER_USER), [1002, 1077]);
        assert!(order_owner(999).is_none() && order_owner(3000).is_none());
        assert!(order_json(1001).unwrap().contains("\"owner\""));
        // every customer has a few orders
        let counts: Vec<usize> = (0..CUSTOMER_COUNT)
            .map(|i| orders_of(&customer(i)).len())
            .collect();
        assert!(counts.iter().all(|&n| n >= 1), "{counts:?}");
        assert_eq!(counts.iter().sum::<usize>(), ORDER_COUNT as usize - 2);
        assert_eq!(customer(0), "alice");
        assert_eq!(customer(42), "customer042");
        assert_eq!(list_of("bob"), Some(7001));
        assert!(list_json(6900).unwrap().contains("\"shop\""));
        assert!(list_json(7000 + CUSTOMER_COUNT as i64 + 1).is_none());
    }

    #[test]
    fn tokens_are_verified_jwts() {
        let t = token("alice");
        assert_eq!(t.split('.').count(), 3);
        assert_eq!(token_user(&format!("Bearer {t}")).as_deref(), Some("alice"));
        assert_eq!(token_user(&t), None, "the Bearer scheme");
        let mut forged = t.clone();
        forged.pop();
        forged.push(if t.ends_with('A') { 'B' } else { 'A' });
        assert_eq!(token_user(&format!("Bearer {forged}")), None);
        assert_eq!(token_user("Bearer tok-mallory-6c1f02"), None);
    }
}
