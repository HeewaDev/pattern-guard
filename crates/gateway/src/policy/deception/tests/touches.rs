use super::super::touch::base64_decode;
use super::*;

#[test]
fn every_kind_of_touch_is_recognised() {
    let d = decoys();
    let touched = |p: &Parts, body: &str| kind(&d, p, body.as_bytes());
    assert_eq!(
        touched(&req("GET", &d.link, &[]), ""),
        Some(DecoyKind::Link)
    );
    // the canonical path counts, whatever the case or encoding
    let sneaky = format!("/./{}", d.link.to_uppercase().trim_start_matches('/'));
    assert_eq!(
        touched(&req("GET", &sneaky, &[]), ""),
        Some(DecoyKind::Link)
    );
    assert_eq!(
        touched(&req("POST", &format!("{}?x=1", d.endpoint), &[]), ""),
        Some(DecoyKind::Endpoint)
    );
    for r in &d.robots {
        for p in [r.clone(), format!("{r}/"), format!("{r}/db.sql")] {
            assert_eq!(touched(&req("GET", &p, &[]), ""), Some(DecoyKind::Robots));
        }
    }
    let key = d.key.as_str();
    for p in [
        req("GET", "/api/orders", &[("x-api-key", key)]),
        req(
            "GET",
            "/api/orders",
            &[("x-api-key", &format!(" \"{key}\" "))],
        ),
        req(
            "GET",
            "/api/orders",
            &[("authorization", &format!("Bearer {key}"))],
        ),
        req(
            "GET",
            "/api/orders",
            &[("authorization", &format!("Token token=\"{key}\""))],
        ),
        req("GET", &format!("/api/orders?api_key={key}"), &[]),
        req("GET", &format!("/api/orders?a=1&token={key}&b=2"), &[]),
        req("GET", &format!("/api/orders?{key}"), &[]),
        req("GET", &format!("/api/keys/{key}/orders"), &[]),
    ] {
        assert_eq!(touched(&p, ""), Some(DecoyKind::Key), "{p:?}");
    }
    for userinfo in [format!("{key}:"), format!("admin:{key}")] {
        let basic = encode_base64(userinfo.as_bytes());
        let p = req("GET", "/", &[("authorization", &format!("Basic {basic}"))]);
        assert_eq!(touched(&p, ""), Some(DecoyKind::Key), "{userinfo}");
    }
    // a whole value in a body: a JSON string, a form field, a text part, the body
    let json = req("POST", "/api/x", &[("content-type", "application/json")]);
    assert_eq!(
        touched(&json, &format!("{{\"token\":\"{key}\"}}")),
        Some(DecoyKind::Key)
    );
    assert_eq!(
        touched(&json, &format!("{{\"a\":[1,{{\"b\":[\"x\",\"{key}\"]}}]}}")),
        Some(DecoyKind::Key)
    );
    let urlencoded = req(
        "POST",
        "/login",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    assert_eq!(
        touched(&urlencoded, &format!("user=admin&password={key}")),
        Some(DecoyKind::Key)
    );
    let mp = req(
        "POST",
        "/contact",
        &[("content-type", "multipart/form-data; boundary=b")],
    );
    let part =
        format!("--b\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\n{key}\r\n--b--\r\n");
    assert_eq!(touched(&mp, &part), Some(DecoyKind::Key));
    let plain = req("POST", "/auth", &[("content-type", "text/plain")]);
    assert_eq!(touched(&plain, &format!("{key}\n")), Some(DecoyKind::Key));

    // the honeypot field: filled is a touch, empty (or absent) isn't
    let form = urlencoded;
    let f = &d.field;
    assert_eq!(
        touched(&form, &format!("email=a%40b.c&{f}=http%3A%2F%2Fspam")),
        Some(DecoyKind::Field)
    );
    assert_eq!(touched(&form, &format!("email=a%40b.c&{f}=")), None);
    assert_eq!(touched(&form, &format!("email=a%40b.c&{f}=+")), None);
    assert_eq!(touched(&form, "email=a%40b.c"), None);
    assert_eq!(
        touched(&json, &format!("{{\"{f}\":\"x\"}}")),
        Some(DecoyKind::Field)
    );
    let body =
        format!("--b\r\nContent-Disposition: form-data; name=\"{f}\"\r\n\r\nspam\r\n--b--\r\n");
    assert_eq!(touched(&mp, &body), Some(DecoyKind::Field));
    assert_eq!(
        touched(&req("GET", &format!("/search?q=a&{f}=b"), &[]), ""),
        Some(DecoyKind::Field)
    );
    // ordinary traffic touches nothing
    for p in [
        req("GET", "/", &[("cookie", "session=abc")]),
        req("GET", "/admin/reports", &[]),
        req("GET", "/api/internal/", &[]),
        req("GET", "/backup/", &[]),
    ] {
        assert_eq!(touched(&p, "q=O%27Brien"), None);
    }
}

/// What real flows send back to the site: the page itself (with the comment, the
/// link and the field in it), a HAR file, an editor's HTML, a quote. None is a touch.
#[test]
fn the_key_inside_a_longer_text_or_a_browser_header_is_not_a_touch() {
    let d = decoys();
    let key = d.key.as_str();
    let page = format!(
        "<!doctype html><html><body><p>O'Brien's shop</p>{}<!-- {} --><form method=post>{}</form></body></html>",
        d.link_html(false),
        d.comment,
        d.field_html()
    );
    let quoted = |s: &str| serde_json::to_string(s).unwrap();
    let har = format!(
        "{{\"log\":{{\"version\":\"1.2\",\"entries\":[{{\"request\":{{\"url\":\"https://shop.example/\"}},\"response\":{{\"status\":200,\"content\":{{\"mimeType\":\"text/html\",\"text\":{}}}}}}}]}}}}",
        quoted(&page)
    );
    let json = req(
        "POST",
        "/support/upload",
        &[("content-type", "application/json")],
    );
    assert_eq!(kind(&d, &json, har.as_bytes()), None, "a HAR");
    let cms = format!(
        "{{\"title\":\"About\",\"html\":{},\"blocks\":[{{\"type\":\"comment\",\"text\":{}}}]}}",
        quoted(&page),
        quoted(&format!(" {} ", d.comment))
    );
    assert_eq!(kind(&d, &json, cms.as_bytes()), None, "innerHTML");
    let form = req(
        "POST",
        "/forum/reply",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let reply = format!(
        "message={}&quote={}",
        urlencode("Thanks! See below"),
        urlencode(&format!("> {}\n> {}", d.comment, page))
    );
    assert_eq!(kind(&d, &form, reply.as_bytes()), None, "a quote");
    // a saved page uploaded as a file, and pasted into a text part
    let mp = req(
        "POST",
        "/support/ticket",
        &[("content-type", "multipart/form-data; boundary=b")],
    );
    let upload = format!(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"page.html\"\r\nContent-Type: text/html\r\n\r\n{page}\r\n--b\r\nContent-Disposition: form-data; name=\"notes\"\r\n\r\n{page}\r\n--b--\r\n"
    );
    assert_eq!(kind(&d, &mp, upload.as_bytes()), None, "an upload");
    let text = req("POST", "/notes", &[("content-type", "text/html")]);
    assert_eq!(kind(&d, &text, page.as_bytes()), None, "raw HTML");
    // a search for a few words, the key among them
    let q = format!("/search?q={}", urlencode(&format!("what is {key}")));
    assert_eq!(kind(&d, &req("GET", &q, &[]), b""), None);
    // headers a browser fills in itself from what a page or another site chose
    let landing = format!("https://shop.example/?utm_term={key}");
    for (h, v) in [
        ("referer", landing.as_str()),
        ("referer", key),
        ("origin", key),
        (
            "cookie",
            &format!("utm_term={key}; landing={}", urlencode(&landing)),
        ),
        ("cookie", &format!("session={key}")),
        ("x-forwarded-uri", &format!("/?q={key}")),
        ("user-agent", &format!("Mozilla/5.0 {key}")),
    ] {
        let p = req("GET", "/", &[(h, v)]);
        assert_eq!(kind(&d, &p, b""), None, "{h}: {v}");
    }
}

#[test]
fn exempted_payloads_and_names_are_not_looked_at() {
    let d = decoys();
    let key = d.key.as_str();
    let form = req(
        "POST",
        "/hook",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let at = |p: &Parts, body: &str, payload: bool, excluded: &[String]| {
        d.touched(p, body.as_bytes(), payload, excluded)
            .map(|t| t.kind)
    };
    let body = format!("note={key}");
    assert_eq!(at(&form, &body, true, &[]), Some(DecoyKind::Key));
    // `waf.exclude_paths` / `skip_waf`: not in the body or the target, where a page's
    // echoes arrive
    assert_eq!(at(&form, &body, false, &[]), None);
    let field = format!("{}=spam", d.field);
    assert_eq!(at(&form, &field, true, &[]), Some(DecoyKind::Field));
    assert_eq!(at(&form, &field, false, &[]), None);
    let q = req("GET", &format!("/hook?token={key}"), &[]);
    assert_eq!(at(&q, "", false, &[]), None);
    // ... but a request header still counts (the comment says to send it there), and
    // so do the decoy routes, like traps
    for h in [
        ("x-api-key", key.to_string()),
        ("authorization", format!("Bearer {key}")),
    ] {
        let p = req("GET", "/api/v1/users", &[(h.0, &h.1)]);
        assert_eq!(at(&p, "", false, &[]), Some(DecoyKind::Key), "{h:?}");
    }
    assert_eq!(
        at(&req("GET", &d.link, &[]), "", false, &[]),
        Some(DecoyKind::Link)
    );
    // `waf.exclude_params`: that name, in a query, a form, JSON or a header; the
    // honeypot field too
    let excluded = [
        "note".to_string(),
        "x-signature".to_string(),
        d.field.clone(),
    ];
    assert_eq!(at(&form, &body, true, &excluded), None);
    assert_eq!(at(&form, &field, true, &excluded), None);
    let json = req("POST", "/hook", &[("content-type", "application/json")]);
    let nested = format!("{{\"a\":{{\"note\":\"{key}\"}}}}");
    assert_eq!(at(&json, &nested, true, &excluded), None);
    let p = req("GET", &format!("/hook?Note={key}"), &[("x-signature", key)]);
    assert_eq!(at(&p, "", true, &excluded), None);
    let other = format!("{{\"a\":{{\"other\":\"{key}\"}}}}");
    assert_eq!(at(&json, &other, true, &excluded), Some(DecoyKind::Key));
}

#[test]
fn the_key_counts_anywhere_in_json() {
    let d = decoys();
    let key = d.key.as_str();
    let json = req(
        "POST",
        "/api/orders",
        &[("content-type", "application/json")],
    );
    for body in [
        format!("{{\"api_key\":\"{key}\",\"limit\":10}}"),
        format!("{{\"user\":\"bob\",\"token\":\"{key}\",\"limit\":10}}"),
        format!("{{\"variables\":{{\"token\":\"{key}\"}},\"operationName\":\"x\"}}"),
        format!("[\"{key}\",1,{{\"a\":[2,3]}}]"),
        format!("[[{{\"a\":[\"x\",\"{key}\",\"y\"],\"b\":{{\"c\":1}}}}],{{\"d\":true}}]"),
        format!("{{\"headers\":{{\"X-Api-Key\":\"{key}\",\"Accept\":\"*/*\"}}}}"),
        format!("{{\"a\":{{\"b\":{{\"c\":\" {key} \"}},\"d\":null}},\"e\":[]}}"),
        // read past by an application too: what came before a syntax error counts
        format!("{{\"token\":\"{key}\",\"limit\":}}"),
        format!("{{\"token\":\"{key}\""),
    ] {
        assert_eq!(
            kind(&d, &json, body.as_bytes()),
            Some(DecoyKind::Key),
            "{body}"
        );
    }
    for body in [
        format!("{{\"text\":\"see {key} here\",\"n\":1}}"),
        format!("{{\"{key}\":1,\"n\":2}}"),
        format!("[\"x\",1,{{\"a\":\"{key}x\"}}]"),
    ] {
        assert_eq!(kind(&d, &json, body.as_bytes()), None, "{body}");
    }
}

#[test]
fn comma_joined_header_values_and_where_the_key_came_from() {
    let d = decoys();
    let key = d.key.as_str();
    let header = |name: &str, v: &str| d.touched(&req("GET", "/", &[(name, v)]), b"", true, &[]);
    let in_header = |t: Option<Touch>| t.map(|t| (t.kind, t.in_header));
    for v in [
        format!("{key}, {key}"),
        format!("other, {key}"),
        format!("\"{key}\",x"),
    ] {
        let found = in_header(header("x-api-key", &v));
        assert_eq!(found, Some((DecoyKind::Key, true)), "{v}");
    }
    // a client's own code set these
    for (name, v) in [
        ("x-api-key", key.to_string()),
        ("authorization", format!("Bearer {key}")),
        ("authorization", key.to_string()),
        ("x-auth", format!("Token token=\"{key}\"")),
    ] {
        let found = in_header(header(name, &v));
        assert_eq!(found, Some((DecoyKind::Key, true)), "{name}: {v}");
    }
    // a browser sends cached Basic or Digest credentials by itself
    let basic = encode_base64(format!("{key}:").as_bytes());
    for v in [
        format!("Basic {basic}"),
        format!("Digest username=\"{key}\", realm=\"x\""),
    ] {
        let found = in_header(header("authorization", &v));
        assert_eq!(found, Some((DecoyKind::Key, false)), "{v}");
    }
    // the target and the body aren't headers
    let q = d.touched(&req("GET", &format!("/?k={key}"), &[]), b"", true, &[]);
    assert_eq!(in_header(q), Some((DecoyKind::Key, false)));
    // a comma inside a URL a proxy forwards is no list of keys
    assert_eq!(header("x-forwarded-uri", &format!("/x?a=1,q={key}")), None);
}

#[test]
fn decoy_routes_match_whole_segments() {
    let d = decoys();
    for r in [&d.link, &d.endpoint, &d.robots[0], &d.robots[1]] {
        let id = (r.split(['/', '-', '_']))
            .find(|s| s.len() >= 8 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or_else(|| panic!("an id of 8 or more hex digits in {r}"));
        assert!(id.len() <= 12, "{r}");
        for hit in [
            r.clone(),
            format!("{r}/"),
            format!("{r}/x.sql"),
            format!("{r};jsessionid=1"),
        ] {
            assert!(kind(&d, &req("GET", &hit, &[]), b"").is_some(), "{hit}");
        }
        for miss in [format!("{r}7"), format!("{r}-old"), format!("{r}.bak")] {
            assert_eq!(kind(&d, &req("GET", &miss, &[]), b""), None, "{miss}");
        }
    }
    // longer ids for every deployment
    for i in 0u8..40 {
        let d = Decoys::derive(&[i; 16]);
        for r in [&d.link, &d.endpoint, &d.robots[0], &d.robots[1]] {
            let id = (r.split(['/', '-', '_']))
                .find(|s| (8..=12).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(id.is_some(), "{r}");
        }
    }
}

#[test]
fn a_touch_a_browser_makes_for_a_page_is_logged_and_bans_nothing() {
    let c = compiled(
        "[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:authorization\"\n",
    );
    let l = learned(&c);
    let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let now = Instant::now();
    let bearer = "Bearer victim-token";
    // `![](/staff/reports/…)` in a comment: every viewer's browser fetches it
    let embed = req(
        "GET",
        &d.link,
        &[
            ("authorization", bearer),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-dest", "image"),
        ],
    );
    let r = check_at(&c, &l, ip, ip, &embed, b"", true, now);
    assert_eq!(r.touch, None);
    assert_eq!(
        r.logged,
        Some((DecoyKind::Link, "sec-fetch-site=same-origin"))
    );
    // a link to `/?q=<key>` on another site, clicked
    let link = req(
        "GET",
        &format!("/?q={}", d.key),
        &[("sec-fetch-site", "cross-site"), ("sec-fetch-user", "?1")],
    );
    let r = check_at(&c, &l, ip, ip, &link, b"", true, now);
    assert_eq!(r.logged.map(|(k, _)| k), Some(DecoyKind::Key));
    assert!(l.intel.lookup(ip).is_none(), "not banned");
    assert!(l.decoy_marks.is_empty(), "nothing marked");
    // the same touch from curl bans
    let curl = req("GET", &d.link, &[("authorization", bearer)]);
    let r = check_at(&c, &l, ip, ip, &curl, b"", true, now);
    assert_eq!((r.touch, r.logged), (Some(DecoyKind::Link), None));
    assert!(l.intel.lookup(ip).is_some());
    assert_eq!(l.decoy_marks.len(), 2, "subnet and account");
    // a payload that isn't inspected (waf.exclude_paths, skip_waf): no key touch in
    // the target
    let other: IpAddr = "198.51.100.9".parse().unwrap();
    let key = req("GET", &format!("/hook?token={}", d.key), &[]);
    let r = check_at(&c, &l, other, other, &key, b"", false, now);
    assert_eq!((r.touch, r.logged), (None, None));
    assert!(l.intel.lookup(other).is_none());
    // a link previewer fetching a decoy link someone posted: logged
    let slack = req(
        "GET",
        &d.link,
        &[(
            "user-agent",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        )],
    );
    let r = check_at(&c, &l, other, other, &slack, b"", true, now);
    assert_eq!(r.logged, Some((DecoyKind::Link, "previewer")));
    assert!(l.intel.lookup(other).is_none());
}
#[test]
fn base64_round_trips() {
    for s in ["", "a", "ab", "abc", "abcd", "user:pa55word"] {
        assert_eq!(
            base64_decode(encode_base64(s.as_bytes()).as_bytes()).unwrap(),
            s.as_bytes()
        );
    }
    assert!(base64_decode(b"not base64!").is_none());
}
