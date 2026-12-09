use super::*;

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    h
}

#[test]
fn generated_keys_can_be_restored_configured_ones_never_leave() {
    let ip: IpAddr = "192.0.2.60".parse().unwrap();
    let first = Challenger::new("", 8, 3600);
    let cookie = first.clearance_cookie(ip);
    let key = first.generated_secret().unwrap().to_vec();
    assert_eq!(key.len(), 32);
    let header = cookie.split(';').next().unwrap().to_string(); // pg_clearance=<exp>.<tag>
    // the next run: a fresh random key would reject the cookie, the restored one accepts it
    let fresh = Challenger::new("", 8, 3600);
    assert!(!fresh.has_clearance(ip, Some(&header)));
    let next = Challenger::new("", 8, 3600);
    assert!(next.restore_secret(&key));
    assert!(next.has_clearance(ip, Some(&header)));
    assert!(!next.restore_secret(&key), "only before the key is in use");
    assert!(
        !Challenger::new("", 8, 3600).restore_secret(&key[..8]),
        "too short"
    );

    let configured = Challenger::new(&"ab".repeat(32), 8, 3600);
    assert!(configured.generated_secret().is_none());
    assert!(!configured.restore_secret(&key));
    assert!(!configured.has_clearance(ip, Some(&header)));
}

#[test]
fn only_same_origin_form_posts_are_sent_again() {
    let form = ("content-type", "application/x-www-form-urlencoded");
    let post = hyper::Method::POST;
    let body = b"user=anna&pass=p%40ss+word";
    let same = headers(&[form, ("sec-fetch-site", "same-origin")]);
    assert_eq!(
        resubmission(&same, &post, body),
        Some(vec![
            ("user".into(), "anna".into()),
            ("pass".into(), "p@ss word".into())
        ])
    );
    // origin / referer fallbacks for browsers without Sec-Fetch-Site
    let by_origin = headers(&[
        form,
        ("host", "shop.example"),
        ("origin", "https://shop.example"),
    ]);
    assert!(resubmission(&by_origin, &post, body).is_some());
    let by_referer = headers(&[
        form,
        ("host", "shop.example"),
        ("referer", "https://shop.example/login"),
    ]);
    assert!(resubmission(&by_referer, &post, body).is_some());
    // cross-site, same-site subdomains, no evidence, other methods / types / sizes: never
    for h in [
        headers(&[form, ("sec-fetch-site", "cross-site")]),
        headers(&[form, ("sec-fetch-site", "same-site")]),
        headers(&[
            form,
            ("host", "shop.example"),
            ("origin", "https://evil.example"),
        ]),
        headers(&[form, ("host", "shop.example"), ("origin", "null")]),
        headers(&[form, ("host", "shop.example")]),
    ] {
        assert!(resubmission(&h, &post, body).is_none());
    }
    assert!(resubmission(&same, &hyper::Method::PUT, body).is_none());
    let json = headers(&[
        ("content-type", "application/json"),
        ("sec-fetch-site", "same-origin"),
    ]);
    assert!(resubmission(&json, &post, b"{}").is_none());
    assert!(resubmission(&same, &post, &vec![b'a'; 17 * 1024]).is_none());
}

#[test]
fn a_post_that_is_not_sent_again_returns_to_its_form_page() {
    let h = headers(&[
        ("host", "shop.example"),
        ("referer", "https://shop.example/login?next=%2Fcart"),
    ]);
    assert_eq!(return_after_post(&h), "/login?next=%2Fcart");
    let cross = headers(&[
        ("host", "shop.example"),
        ("referer", "https://evil.example/x"),
    ]);
    assert_eq!(return_after_post(&cross), "/");
}

#[test]
fn reflected_fields_are_escaped_and_never_substituted() {
    let c = Challenger::new("", 4, 60);
    let fields = vec![
        ("q".to_string(), "\"><script>alert(1)</script>".to_string()),
        (
            "x\"onfocus=\"a".to_string(),
            "__RETURN__ __NONCE__ __VERIFY__".to_string(),
        ),
    ];
    let page = c.page_resubmit("203.0.113.9".parse().unwrap(), "/login?a=1&b=\"2", &fields);
    assert!(page.contains("id=\"pg-resubmit\""));
    assert!(page.contains("value=\"&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;\""));
    assert!(page.contains("name=\"x&quot;onfocus=&quot;a\""));
    assert!(page.contains("value=\"__RETURN__ __NONCE__ __VERIFY__\""));
    assert!(page.contains("action=\"/login?a=1&amp;b=&quot;2\""));
    assert!(!page.contains("<script>alert(1)"));
    // the plain page has no form
    assert!(
        !c.page("203.0.113.9".parse().unwrap(), "/")
            .contains("id=\"pg-resubmit\"")
    );
}

fn solve(nonce: &str, d: u32) -> String {
    (0u64..)
        .find(|c| leading_zero_bits(&Sha256::digest(format!("{nonce}:{c}").as_bytes())) >= d)
        .unwrap()
        .to_string()
}

#[test]
fn full_flow() {
    let ch = Challenger::new("", 8, 60);
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let c = ch.issue(ip);
    let counter = solve(&c.nonce, c.difficulty);
    let cookie = ch
        .verify(ip, &c.nonce, c.expires, c.difficulty, &c.sig, &counter)
        .expect("valid solution");
    let value = cookie.split(';').next().unwrap();
    assert!(ch.has_clearance(ip, Some(&format!("a=b; {value}"))));
    // bound to the IP
    assert!(!ch.has_clearance("203.0.113.8".parse().unwrap(), Some(value)));
    // tampered signature / wrong work / other IP
    assert!(
        ch.verify(ip, &c.nonce, c.expires, c.difficulty, "00", &counter)
            .is_none()
    );
    assert!(
        ch.verify(
            "1.1.1.1".parse().unwrap(),
            &c.nonce,
            c.expires,
            c.difficulty,
            &c.sig,
            &counter
        )
        .is_none()
    );
    assert!(
        ch.verify(ip, &c.nonce, c.expires, 0, &c.sig, "0").is_none(),
        "difficulty downgrade"
    );
    assert!(!ch.has_clearance(ip, Some("pg_clearance=99999999999.00ff")));
}

#[test]
fn return_path_is_sanitised() {
    assert_eq!(safe_return("/cart?x=1"), "/cart?x=1");
    assert_eq!(safe_return("//evil.example"), "/");
    assert_eq!(safe_return("https://evil.example"), "/");
    assert_eq!(safe_return("/\\evil"), "/");
}

#[test]
fn zero_bits() {
    assert_eq!(leading_zero_bits(&[0, 0x0f, 0xff]), 12);
    assert_eq!(leading_zero_bits(&[0x80]), 0);
}
