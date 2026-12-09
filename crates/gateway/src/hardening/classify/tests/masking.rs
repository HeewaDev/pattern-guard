use std::borrow::Cow;

use super::super::mask::{mask_email, mask_keep, mask_secret, plain_email};
use super::super::serialised::{base64_head, serialised};
use super::*;

#[test]
fn masks_keep_enough_to_debug() {
    assert_eq!(mask_keep("4111111111111111", 4, 4), "4111********1111");
    assert_eq!(
        mask_keep("4111 1111 1111 1111", 4, 4),
        "4111 **** **** 1111"
    );
    assert_eq!(
        mask_keep("DE89 3704 0044 0532 0130 00", 4, 4),
        "DE89 **** **** **** **30 00"
    );
    assert_eq!(mask_keep("123-45-6789", 0, 2), "***-**-**89");
    assert_eq!(mask_email("jane.doe@example.com"), "j***@example.com");
    assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA********");
    assert_eq!(mask_secret("short"), "********");
}

#[test]
fn urls_are_masked_by_name_and_look() {
    let cases = [
        (
            "/pay?card=4111111111111111&email=jane%40example.com&q=coffee",
            "/pay?card=4111********1111&email=j***@example.com&q=coffee",
        ),
        ("/pay?cc=4111+1111+1111+1111", "/pay?cc=4111+****+****+1111"),
        ("/login?pass=hunter2", "/login?pass=********"),
        ("/x?key=f3Kq8vZ1xR7mNw2pLs9T", "/x?key=f3Kq********"),
        ("/reset/aB3dE5fG7hI9/confirm", "/reset/********/confirm"),
        ("/invite/V1StGXR8_Z5jdHi6B-myT", "/invite/V1St********"),
        (
            "/bot110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage",
            "/bot1102********/sendMessage",
        ),
        // whatever the name says: an IBAN in an account path, a card under an id name
        (
            "/api/accounts/DE89370400440532013000/balance",
            "/api/accounts/DE89**************3000/balance",
        ),
        (
            "/x?account_number=4111111111111111",
            "/x?account_number=4111********1111",
        ),
        (
            "/orders/4000000000000002?page=2",
            "/orders/4000********0002?page=2",
        ),
        (
            "/x?order_id=4111111111111111&ts=1764237600000",
            "/x?order_id=4111********1111&ts=1764237600000",
        ),
        (
            "/login?user=jane&password=hunter2",
            "/login?user=jane&password=********",
        ),
        ("/cards/4111111111111111", "/cards/4111********1111"),
        (
            "/users/jane%40example.com/orders",
            "/users/j***@example.com/orders",
        ),
        ("/x?4111111111111111", "/x?4111********1111"),
        (
            "/x?ssn=123-45-6789&phone=%2B442079460958",
            "/x?ssn=***-**-**89&phone=%2B**********58",
        ),
        ("/x?api_key=f3Kq8vZ1xR7mNw2pLs9T", "/x?api_key=f3Kq********"),
        (
            "/x?iban=DE89370400440532013000",
            "/x?iban=DE89**************3000",
        ),
    ];
    for (url, want) in cases {
        assert_eq!(mask_url(url), want, "{url}");
    }
    // unchanged: ids, timestamps, words after `password`, plain URLs, names that look
    // like credentials but hold words
    for url in [
        "/orders/40000000?page=2",
        "/x?order_id=17&ts=1764237600000",
        "/account/password/reset",
        "/reset/password",
        "/x?boarding_pass=hunter2&key=enter&sort_key=name",
        "/search?q=O%27Brien&page=3",
        "/img/logo@2x.png",
        "/",
    ] {
        assert!(matches!(mask_url(url), Cow::Borrowed(_)), "{url}");
    }
}

#[test]
fn free_text_and_evidence() {
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc";
    assert_eq!(
        mask_text(&format!(
            "card 4111-1111-1111-1111, mail jane@example.com, {jwt}"
        )),
        "card 4111-****-****-1111, mail j***@example.com, eyJh********"
    );
    assert_eq!(
        mask_text("pay to DE89 3704 0044 0532 0130 00 now"),
        "pay to DE89 **** **** **** **30 00 now"
    );
    assert_eq!(
        mask_text("iban NO9386011117947"),
        "iban NO93*******7947",
        "at the end"
    );
    assert_eq!(mask_text("NO9386011117947"), "NO93*******7947");
    for t in [
        "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
        "' OR 1=1 --",
        "id 41111111111111110000", // too many digits for a card
        "a4111111111111111",
    ] {
        assert!(matches!(mask_text(t), Cow::Borrowed(_)), "{t}");
    }
    // evidence: an attack in a password field stays readable; a card inside it doesn't
    assert_eq!(mask_evidence("password", "' OR 1=1 --"), "' OR 1=1 --");
    assert_eq!(
        mask_evidence("card", "4111111111111111' OR '1'='1"),
        "4111********1111' OR '1'='1"
    );
    assert_eq!(mask_evidence("cvv", "123"), "***");
    assert_eq!(mask_evidence("sid", "f3Kq8vZ1xR7mNw2pLs9T"), "f3Kq********");
    // a serialised object keeps its stream header and first class name (the evidence of
    // a deserialisation attack), not the rest
    let java = "rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZZTaMLT7P4KxAwACSQAEc2l6ZUwACmNvbXBhcmF0b3J0ABZMamF2YS91dGlsL0NvbXBhcmF0b3I7eHAAAAACc3IAK29yZy5hcGFjaGU";
    let m = mask_evidence("JSESSIONID", java);
    // AC ED 00 05 73 72 00 17 "java.util.PriorityQueue": 31 bytes, 42 characters
    assert_eq!(m, format!("{}********", &java[..42]));
    assert_eq!(
        base64_head(&java[..42], 64)[8..],
        *b"java.util.PriorityQueue"
    );
    let hex = "aced0005737200176a6176612e7574696c2e5072696f72697479517565756594da30b4fb3f82b103";
    assert_eq!(
        mask_evidence("JSESSIONID", hex),
        format!("{}********", &hex[..62])
    );
    let ruby =
        "BAhvOhVHZW06OlJlcXVpcmVtZW50BjoQQHJlcXVpcmVtZW50c1sGWwdJIgc+PQY6BkVUVToRR2VtOjpWZXJzaW9u";
    assert_eq!(
        mask_evidence("session", ruby),
        format!("{}********", &ruby[..28]),
        "Ruby Marshal: the object's class, Gem::Requirement"
    );
    assert_eq!(base64_head(&ruby[..28], 64)[5..], *b"Gem::Requirement");
    assert_eq!(
        mask_evidence(
            "session",
            "AAEAAAD/////AQAAAAAAAAAMAgAAAElTeXN0ZW0sIFZlcnNpb249NC4wLjAuMA"
        ),
        "AAEAAAD/////********",
        ".NET: the stream header only"
    );
    // what isn't a class descriptor is masked like a token: a serialised string, a
    // token in the class-name slot, an address where a class name should be
    for v in [
        "rO0ABXQAQGFCM2RFNWZHN2hJOWtMMW1OMm9QM3FSNHNUNXVWNndYN3laOGFCM2RFNWZHN2hJOWtMMW1OMm9QM3FSNHNUNXU=",
        "rO0ABXNyAAxhQjNkRTVmRzdoSTkAAAAAAAAAAAIAAHhw",
        "rO0ABXNyABxqYW5lLmRvZUBleGFtcGxlLmNvbS5Qcm9maWxlESIRIhEiESIRIhEiESIRIg==",
    ] {
        assert_eq!(mask_evidence("token", v), "rO0A********", "{v}");
    }
    assert_eq!(
        mask_evidence("session", r#"O:8:"stdClass":1:{s:4:"user";s:5:"admin";}"#),
        r#"O:8:"stdClass"********"#,
        "a PHP object keeps its class name only"
    );
    assert_eq!(
        mask_evidence("session", r#"O:24:"aB3dE5fG7hI9aB3dE5fG7hI9":0:{}"#),
        "O:24********",
        "a token as a PHP class name is masked"
    );
    assert_eq!(
        mask_evidence("session", r#"O:99:"x":1:{}"#),
        "********",
        "a length that doesn't fit: masked as a serialised value"
    );
    assert!(!serialised("Overview: 3 items") && serialised(r#"a:1:{i:0;s:1:"x";}"#));
    // a Python pickle can hold data from its first bytes: masked like any token
    assert_eq!(
        mask_evidence("session", "gASVJQAAAAAAAAB9lIwEdXNlcpSMBWFsaWNllHMu"),
        "gASV********"
    );
    assert_eq!(
        mask_url(&format!("/x?session={java}")),
        "/x?session=rO0A********",
        "only evidence keeps it"
    );
    // a sample the WAF cut: what is left of a card fails Luhn, and is masked anyway
    let cut = format!("{}' OR 1=1 -- 4111 1111 1111 11", "x".repeat(SAMPLE - 29));
    assert_eq!(cut.len(), SAMPLE);
    assert!(mask_evidence("q", &cut).ends_with("-- 4111 **** **** **"));
    let cut = format!("{}41111111111111 ", "y".repeat(SAMPLE - 15));
    assert!(mask_evidence("q", &cut).ends_with("y4111********** "));
    // a short sample is whole: a number that isn't a card stays
    assert_eq!(mask_evidence("q", "id 41111111111111"), "id 41111111111111");
    let short = format!("{} 12345", "x".repeat(SAMPLE - 6));
    assert_eq!(mask_evidence("q", &short), short, "too few digits");
}

const SAMPLE: usize = pattern_guard::waf::SAMPLE_BYTES;

#[test]
fn masked_urls_keep_their_structure() {
    for (url, want) in [
        // an encoded `&` and `=` stay encoded: no parameter the client didn't send
        (
            "/s?q=x%26role%3Dadmin%20a@b.co",
            "/s?q=x%26role%3Dadmin+a***@b.co",
        ),
        // `#`, `/`, `?`, `+` and `%` in a masked value
        (
            "/s?q=a%23b%2Fc%3Fd%2Be%25f%20jane@example.com",
            "/s?q=a%23b%2Fc%3Fd%2Be%25f+j***@example.com",
        ),
        // a path segment: an encoded `/` doesn't become a new segment
        (
            "/u/a%2F..%2Fb%204111111111111111/orders",
            "/u/a%2F..%2Fb%204111********1111/orders",
        ),
        (
            "/u/x%2F..%2Fjane%40example.com/orders",
            "/u/x%2F..%2Fj***@example.com/orders",
        ),
        (
            "/u/%E2%82%AC%20jane@example.com",
            "/u/%E2%82%AC%20j***@example.com",
        ),
    ] {
        let got = mask_url(url);
        assert_eq!(got, want, "{url}");
        let count = |s: &str, c: char| s.matches(c).count();
        for c in ['&', '=', '/', '?', '#'] {
            assert_eq!(count(&got, c), count(url, c), "{c} in {url}");
        }
    }
}

#[test]
fn more_credentials_in_urls() {
    for (url, want) in [
        ("/x?otp=482913", "/x?otp=******"),
        ("/x?mfa_code=123456", "/x?mfa_code=******"),
        ("/x?verificationCode=90210", "/x?verificationCode=******"),
        ("/verify/123456", "/verify/******"),
        ("/login/otp/482913", "/login/otp/******"),
        ("/x?db_root_pass=hunter2", "/x?db_root_pass=********"),
        ("/x?wifi_pass=hunter2", "/x?wifi_pass=********"),
        ("/hooks/T1aB2cD3eF4gH5iJ6kL7mN8o", "/hooks/T1aB********"),
        // a provider's name first, the secret after it (a live deployment's supplier
        // webhook was logged in clear: LIVE-FINDINGS A-6); under a version prefix too
        (
            "/webhooks/supplier/9f86d081884c7d659a2feaa0c55ad015",
            "/webhooks/supplier/9f86********",
        ),
        (
            "/v2/webhooks/supplier/9f86d081884c7d659a2feaa0c55ad015?x=1",
            "/v2/webhooks/supplier/9f86********?x=1",
        ),
        (
            "/hooks/a/b/T1aB2cD3eF4gH5iJ6kL7mN8o/events",
            "/hooks/a/b/T1aB********/events",
        ),
        // words after it are not secrets
        ("/webhooks/wallet/fib", "/webhooks/wallet/fib"),
        ("/webhooks/esim-go/usage", "/webhooks/esim-go/usage"),
        ("/webhooks/triposim/events", "/webhooks/triposim/events"),
        (
            "/index.jsp;jsessionid=A1B2C3D4E5F6A7B8C9D0E1F2?x=1",
            "/index.jsp;jsessionid=A1B2********?x=1",
        ),
    ] {
        assert_eq!(mask_url(url), want, "{url}");
    }
    // left alone: an order number after `verify`-less segments, a boarding pass, page
    // numbers
    for url in [
        "/orders/123456",
        "/x?boarding_pass=AB12",
        "/x?page=1234",
        "/download/42",
    ] {
        assert_eq!(mask_url(url), url);
    }
}

#[test]
fn an_appended_address_hides_nothing() {
    // the target of an SSRF, a redirect or an XSS source stays in the log: only the
    // address itself is masked
    let url = mask_url("/fetch?url=http://169.254.169.254/latest/meta-data/iam/?a@b.co");
    assert!(
        url.contains("169.254.169.254") && url.contains("meta-data"),
        "{url}"
    );
    assert!(url.ends_with("a***@b.co"), "{url}");
    let url = mask_url("/login?next=https://evil.example/phish@x.io");
    assert!(url.contains("evil.example"), "{url}");
    let xss = "<img src=//attacker.example/x.png?c@d.co onerror=alert(1)>";
    let m = mask_evidence("q", xss);
    assert!(
        m.contains("attacker.example") && m.contains("onerror"),
        "{m}"
    );
    assert_eq!(
        mask_evidence("q", "http://169.254.169.254/latest/?a@b.co"),
        "http://169.254.169.254/latest/?a***@b.co"
    );
    // plain addresses are still masked, in values and in text
    assert_eq!(
        mask_url("/u?email=jane.doe%2Btag@example.com"),
        "/u?email=j***@example.com"
    );
    assert_eq!(
        mask_text("contact jane_doe-1@mail.example.org now"),
        "contact j***@mail.example.org now"
    );
    // a local part RFC 5322 allows but a URL would use is left to the URL
    assert!(!plain_email("a/b@example.com") && !plain_email(".a@example.com"));
    assert!(plain_email("a.b+c@example.com"));
}
