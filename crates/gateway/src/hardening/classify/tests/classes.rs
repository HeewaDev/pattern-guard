use super::super::hint::{Hint, hint, words};
use super::*;

#[test]
fn names_give_hints() {
    assert_eq!(
        words("creditCardNumber"),
        ["credit", "card", "number"].map(String::from)
    );
    assert_eq!(words("X-API-Key"), ["x", "api", "key"].map(String::from));
    assert_eq!(words("SSN_last4"), ["ssn", "last4"].map(String::from));
    assert!(hint("card_number").card);
    assert!(hint("payment.card.number").card, "the parent names it");
    assert!(hint("cards[]").card, "plurals");
    assert!(hint("order_number").ident);
    assert!(hint("orders").ident);
    assert!(!hint("scorecard").card && !hint("cardinality").card);
    assert!(hint("x-api-key").secret && hint("clientSecret").secret);
    assert!(hint("api.key").secret, "with its parent");
    assert!(hint("password_policy").not_secret && hint("password_policy").password);
    assert!(hint("national_id").national_id && hint("SSN").national_id);
    assert!(
        !hint("classname").national_id,
        "`ssn` inside a word is not one"
    );
    assert!(hint("mobilePhone").phone && !hint("telemetry").phone);
    assert_eq!(hint(""), Hint::default());
    // `pass` alone or after an owner is a password; a boarding pass is not
    for n in ["pass", "user_pass", "newPw", "pw"] {
        assert!(hint(n).password, "{n}");
    }
    assert!(!hint("boarding_pass").password && !hint("passport").password);
    assert!(hint("key").key && hint("license_key").key && !hint("monkey").key);
    // an account is no identifier any more
    assert!(!hint("account_number").ident && !hint("bank_account").ident);
    assert!(hint("primaryAccountNumber").card);
}

#[test]
fn card_numbers_need_luhn_a_scheme_and_context() {
    for v in [
        "4111111111111111",
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "5555555555554444",
        "2223003122003222",
        "378282246310005",
        "6011111111111117",
        "3530111333300000",
        "36227206271667",
        "6200000000000005",
    ] {
        assert!(card(v).is_some(), "{v}");
    }
    for v in [
        "4111111111111112",     // fails Luhn
        "1234567812345670",     // passes Luhn, no scheme starts with 1
        "9111111111111111",     // no scheme
        "411111111111111",      // a Visa is 13, 16 or 19 digits
        "4111  1111 1111 1111", // double space
        "4111 1111-1111 1111",  // mixed separators
        "4111111111111111 ",
        "41111111111111111111", // 20 digits
        "4111x111111111111",
    ] {
        assert!(card(v).is_none(), "{v}");
    }
    // context: a bare number needs a card-like name; an id-like name rules it out
    assert_eq!(classify("card_number", "4111111111111111"), Some(Card));
    assert_eq!(
        classify("payment.card.number", "4111111111111111"),
        Some(Card)
    );
    assert_eq!(
        classify("value", "4111 1111 1111 1111"),
        Some(Card),
        "grouped"
    );
    assert_eq!(classify("value", "4111111111111111"), None);
    // order numbers that pass Luhn by chance
    assert_eq!(classify("order_number", "4000000000000002"), None);
    assert_eq!(classify("orderId", "4000 0000 0000 0002"), None);
    assert_eq!(classify("card.id", "4111111111111111"), None);
    assert_eq!(classify("tracking", "4111111111111111"), None);
    // a card's name in full, and accounts that hold cards
    assert_eq!(
        classify("primaryAccountNumber", "4111111111111111"),
        Some(Card)
    );
    assert_eq!(
        classify("account.card_number", "4111111111111111"),
        Some(Card)
    );
    assert_eq!(
        classify("account_number", "4111 1111 1111 1111"),
        Some(Card)
    );
}

#[test]
fn ibans_need_the_country_length_and_mod_97() {
    for v in [
        "DE89370400440532013000",
        "DE89 3704 0044 0532 0130 00",
        "GB82WEST12345698765432",
        "fr1420041010050500013m02606",
        "NO9386011117947",
    ] {
        assert!(iban(v), "{v}");
        assert_eq!(classify("iban", v), Some(Iban), "{v}");
    }
    for v in [
        "DE89370400440532013001", // check digits
        "DE8937040044053201300",  // length
        "ZZ89370400440532013000", // no such country
        "DE89  3704 0044 0532 0130 00",
        "DE89-3704-0044-0532-0130-00",
    ] {
        assert!(!iban(v), "{v}");
    }
    // the check digits are enough: no name rules an IBAN out
    for name in ["reference", "bank_account", "account_iban", "account"] {
        assert_eq!(
            classify(name, "DE89370400440532013000"),
            Some(Iban),
            "{name}"
        );
    }
    assert_eq!(classify("reference", "DE89370400440532013001"), None);
}

#[test]
fn secrets_by_format_and_by_name() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    assert_eq!(classify("data", jwt), Some(Secret), "a JWT anywhere");
    assert_eq!(classify("note", &format!("Bearer {jwt}")), Some(Secret));
    assert_eq!(classify("k", "AKIAIOSFODNN7EXAMPLE"), Some(Secret));
    assert_eq!(
        classify("k", "ghp_0123456789abcdefghijABCDEFGHIJ012345"),
        Some(Secret)
    );
    assert_eq!(
        classify("pem", "-----BEGIN PRIVATE KEY-----\nMIIEv..."),
        Some(Secret)
    );
    // by name: tokens with entropy, any real password, card codes
    assert_eq!(classify("api_key", "f3Kq8vZ1xR7mNw2pLs9T"), Some(Secret));
    assert_eq!(
        classify("access_token", "123e4567-e89b-12d3-a456-426614174000"),
        Some(Secret)
    );
    assert_eq!(classify("password", "hunter2"), Some(Secret));
    assert_eq!(
        classify("password_hash", "$2y$10$Jq7vK0bZ1rT9mWcXeYpQ8u"),
        Some(Secret)
    );
    assert_eq!(classify("cvv", "123"), Some(Secret));
    assert_eq!(classify("pass", "hunter2"), Some(Secret));
    assert_eq!(
        classify("data", "110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"),
        Some(Secret),
        "a Telegram bot token"
    );
    // near misses: UUIDs and base64 ids without a credential name, cursors, CSRF
    // tokens, words that describe a credential, placeholders, low entropy
    for (name, v) in [
        ("request_id", "123e4567-e89b-12d3-a456-426614174000"),
        ("id", "dGhpcyBpcyBhIGxvbmcgYmFzZTY0IGlk"),
        ("next_page_token", "CAEQAhoQZXlKcGJuUmxjbTVoYkNJNmRISjFaWDA"),
        ("cursor", "eyJvZmZzZXQiOjIwLCJsaW1pdCI6MTB9"),
        ("csrf_token", "f3Kq8vZ1xR7mNw2pLs9T"),
        ("token_type", "Bearer"),
        ("expires_at", "2026-11-27T10:00:00Z"),
        ("password", "********"),
        ("password", "[REDACTED]"),
        ("password_policy", "at least 12 characters"),
        ("password_changed_at", "2026-01-01"),
        ("api_key", "aaaaaaaaaaaaaaaaaaaa"),
        ("token", "<script>alert(1)</script>"),
        ("session", "' OR 1=1 -- comment here"),
        ("pin", "12345"),
    ] {
        assert_eq!(classify(name, v), None, "{name}={v}");
    }
}

#[test]
fn national_ids_phones_and_emails() {
    assert_eq!(classify("ssn", "123-45-6789"), Some(NationalId));
    assert_eq!(classify("passport_number", "X1234567"), Some(NationalId));
    assert_eq!(classify("ssn_last4", "6789"), None);
    assert_eq!(classify("zip", "123-45-6789"), None, "needs the name");
    assert_eq!(classify("phone", "+44 20 7946 0958"), Some(Phone));
    assert_eq!(classify("mobileNumber", "(555) 010-9999"), Some(Phone));
    assert_eq!(classify("phone_verified", "true"), None);
    assert_eq!(classify("quantity", "4420794609"), None);
    assert_eq!(classify("phone", "+44 20 +7946"), None);
    assert_eq!(classify("owner", "jane.doe@example.com"), Some(Email));
    assert_eq!(classify("avatar", "logo@2x.png"), None);
    assert_eq!(classify("handle", "@jane"), None);
}

#[test]
fn json_responses_are_labelled_by_their_most_sensitive_values() {
    let body = br#"{"users": [
            {"id": 4111111111111111, "email": "jane@example.com", "card": {"number": "4111111111111111", "cvv": "123"}},
            {"id": 2, "email": "bob@example.org", "phone": "+1 202 555 0143"}]}"#;
    let bits = classify_json(body);
    assert_eq!(Class::in_bits(bits), [Email, Phone, Secret, Card]);
    assert_eq!(Class::most_sensitive(bits), Some(Card));
    // a realistic order API: Luhn-valid order numbers, UUIDs, base64 cursors, prices
    let orders = br#"{"orders": [{"order_number": "4000000000000002", "id": "123e4567-e89b-12d3-a456-426614174000",
            "total": 12.5, "sku": "4111111111111111", "created_at": "2026-11-27T10:00:00Z"}],
            "next": "eyJvZmZzZXQiOjIwfQ==", "request_id": "dGhpcyBpcyBhIGxvbmcgYmFzZTY0IGlk"}"#;
    assert_eq!(classify_json(orders), 0);
    // cut at the inspection cap: what came before the cut still counts
    let cut = &br#"{"items": [{"iban": "DE89370400440532013000"}, {"iban": "DE89 3704"#[..];
    assert_eq!(Class::in_bits(classify_json(cut)), [Iban]);
    assert_eq!(classify_json(b"not json"), 0);
}

/// Time to classify a 256 KiB JSON response (the default cap) of user records.
/// `cargo test --release -p pattern-guard-gateway --lib -- --ignored classify_speed --nocapture`
#[test]
#[ignore]
fn measure_classify_speed() {
    let mut body = String::from("{\"users\": [");
    let mut i = 0u64;
    while body.len() < 256 * 1024 {
        body.push_str(&format!(
            r#"{{"id": {i}, "uuid": "123e4567-e89b-12d3-a456-{i:012}", "name": "User {i}", "email": "user{i}@example.com", "phone": "+44 20 7946 {:04}", "card": {{"number": "4111111111111111", "cvv": "123"}}, "created_at": "2026-11-27T10:00:00Z", "bio": "Likes coffee and long walks."}},"#,
            i % 10_000
        ));
        i += 1;
    }
    body.push_str("{}]}");
    let t = std::time::Instant::now();
    let mut bits = 0;
    for _ in 0..20 {
        bits = classify_json(body.as_bytes());
    }
    println!(
        "classify_json: {} KiB, {} records: {:.2?} each, classes {:?}",
        body.len() / 1024,
        i,
        t.elapsed() / 20,
        Class::in_bits(bits)
    );
}
