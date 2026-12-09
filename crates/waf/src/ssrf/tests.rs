use super::*;

fn score(s: &Ssrf, v: &str) -> f64 {
    s.scan(v, None, false).iter().map(|(_, w)| w).sum()
}

#[test]
fn a_hex_part_with_other_characters_is_no_number() {
    // found by fuzzing: the last 8 bytes of `\u{FFFD}aaaaaaa` start inside U+FFFD
    for host in [
        "0x\u{FFFD}aaaaaaa",
        "0xet x\u{FFFD}",
        "0x\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
    ] {
        assert_eq!(parse_ipv4_lenient(host), None, "{host}");
    }
    let s = Ssrf::new();
    assert_eq!(
        score(&s, "ftp://0xet x\u{FFFD}/pl"),
        score(&s, "ftp://example/pl")
    );
    assert_eq!(
        parse_ipv4_lenient("0x7f.1").map(|(a, _)| a),
        Some(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        parse_ipv4_lenient("0x41414141a9fea9fe").map(|(a, _)| a),
        Some(Ipv4Addr::new(169, 254, 169, 254))
    );
}

#[test]
fn obfuscated_and_internal_targets_score_high() {
    let s = Ssrf::new();
    for v in [
        "http://2852039166/",
        "http://0xa9.0xfe.0xa9.0xfe/",
        "http://0xa9fea9fe/",
        "http://0x41414141a9fea9fe/",
        "http://0251.0376.0251.0376/",
        "http://169.254.43518/",
        "http://169.16689662/",
        "http://[::ffff:a9fe:a9fe]",
        "http://[0:0:0:0:0:ffff:a9fe:a9fe]",
        "ssh://0177.00.00.01",
        "rtmp://017700000001",
        "http:2852039166",
        "http:/2852039166",
        "http://169。254。169。254/",
        "acap://①②⑦.⓪.⓪.①",
        "irc://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ",
        "http://[::]/",
        "http://[fe80::%zone1]",
        "http://localhost/",
        "http://127.0.0.1:8080/admin",
        "localhost/",
        "host.docker.internal/",
        "kubernetes.default.svc.cluster.local/",
        "lvh.me/",
        "https://metadata.packet.net/userdata",
        "http://192.0.0.192/latest/user-data/",
        "http:127.0.0.1",
        "http://google.com:80 &@google.com:80# @127.88.23.245:22/",
        "http://\\l\\o\\c\\a\\l\\h\\o\\s\\t/",
        "http://66.240.183.75/crash.php",
    ] {
        assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v, None, false));
    }
    assert!(
        s.scan("https://foo.bar", Some("_conf[path]"), false)
            .iter()
            .any(|(n, _)| *n == "rfi_known_parameter")
    );
}

/// An internal address and a port alone, as browsers report where a connection went
/// (`server_ip` in Network Error Logging and Domain Reliability uploads), counts from
/// paranoia level 2. With a scheme, a path, a cloud-metadata address or an internal
/// name it still counts at level 1.
#[test]
fn an_internal_address_and_port_alone_counts_at_paranoia_2() {
    let s = Ssrf::new();
    let at = |v: &str, strict| -> f64 { s.scan(v, None, strict).iter().map(|(_, w)| w).sum() };
    for v in [
        "127.0.0.1:8888",
        "10.20.30.40:443",
        "192.168.1.10:8080",
        "172.16.0.5:3128",
    ] {
        assert!(at(v, false) < 7.0, "{v}: {:?}", s.scan(v, None, false));
        assert!(at(v, true) >= 7.0, "{v}: {:?}", s.scan(v, None, true));
    }
    for v in [
        "169.254.169.254:80",
        "100.100.100.200:80",
        "127.0.0.1:6379/",
        "10.0.0.1/admin",
        "127.0.0.1/",
        "http://10.20.30.40:443",
        "gopher://127.0.0.1:6379/_flushall",
        "wss://127.0.0.1:5939/",
        "http://trusted.example@127.0.0.1:8080/",
        "localhost:8080",
        "redis.internal:6379",
    ] {
        assert!(at(v, false) >= 7.0, "{v}: {:?}", s.scan(v, None, false));
    }
    // a public address and port is no target either way
    assert!(at("203.0.113.7:443", true) < 7.0);
}

/// A browser's Domain Reliability upload (shape from recorded traffic: the browser went
/// through a local proxy) passes at paranoia level 1; the same address as a fetch
/// target with a scheme still blocks.
#[test]
fn a_browser_report_of_an_internal_server_ip_passes_at_level_1() {
    use crate::inspect::{HttpRequest, InspectLimits, Inspector};
    let w = Inspector::new();
    let report = br#"{"entries":[{"failure_data":{"custom_error":"net::ERR_CONNECTION_CLOSED"},"http_response_code":200,"network_changed":false,"protocol":"HTTP/1.1","quic_broken":false,"request_age_ms":31250,"request_elapsed_ms":142,"sample_rate":0.05,"server_ip":"127.0.0.1:8888","status":"ok","url":"https://www.example.com/static/app.js","was_proxied":true}],"reporter":"chrome"}"#;
    let fetch = br#"{"webhook":{"url":"http://127.0.0.1:8888/admin"}}"#;
    let score = |body: &[u8], paranoia| {
        w.inspect_with(
            &HttpRequest {
                path_and_query: "/domainreliability/upload",
                headers: &[],
                content_type: Some("application/json; charset=utf-8"),
                body,
            },
            InspectLimits::default().with_paranoia(paranoia),
        )
        .max_score()
    };
    assert!(score(report, 1) < 7.0);
    assert!(score(report, 2) >= 7.0);
    assert!(score(fetch, 1) >= 7.0);
}

#[test]
fn ordinary_urls_and_text_stay_low() {
    let s = Ssrf::new();
    for v in [
        "https://example.com/page?id=1",
        "http://www.google.com/search?q=rust",
        "note: call me at 12345678",
        "see http://127.0.0.1:7878 in your browser to test the server",
        "mailto:someone@example.com",
        "localhost is where i test",
        "https://8.8.8.8",
        "http://user@example.com/",
        "version 1.2.3.4 released",
        "12345678901",
        "2852039166",
        "0x41414141a9fea9fe",
        "localhost",
        "https://[2001:db8::1]:443/x is documented",
        "buzzbot/1.0 (buzzbot; http://www.buzzstream.com; buzzbot@buzzstream.com)",
        "amibot - http://www.amidalla.de - tech@amidalla.com libwww-perl/5.831",
    ] {
        assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v, None, false));
    }
}

/// User parts that make parsers disagree on the host still count; JSON with
/// `@`-keys around a URL (JSON-LD that pixels send in a form or query value) does not.
#[test]
fn parser_confusion_needs_a_host_after_the_user_parts() {
    let s = Ssrf::new();
    let confused = |v: &str| {
        s.scan(&v.to_lowercase(), None, false)
            .iter()
            .any(|(n, _)| *n == "url_parser_confusion")
    };
    for v in [
        "http://trusted.example#@evil.example/",
        "http://trusted.example &@evil.example# @trusted.example/",
        "http://a@trusted.example@evil.example/",
        "http://trusted.example@evil.example#@trusted.example",
        "http://trusted.example\"@127.0.0.1@trusted.example/",
        "http://foo@127.0.0.1:11211@trusted.example/",
        "http://a@b@0x7f.1/",
        "http://a@b@[::1]/",
    ] {
        assert!(confused(v), "{v}: {:?}", s.scan(v, None, false));
    }
    // the user part alone is no confusion; the host it hides is classified
    for v in [
        "http://trusted.example@127.0.0.1/",
        "http://trusted.example\"@127.0.0.1/",
        "http://a\"b@169.254.169.254/latest/meta-data/",
    ] {
        assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v, None, false));
    }
    // JSON-LD shapes from recorded pixel traffic (sites anonymised)
    for v in [
        r#"[{"@context":"http://schema.org","@type":"Product","offers":{"priceCurrency":"USD","price":"19.99","@type":"Offer"}}]"#,
        r#"[{"extractorID":"3","jsonLD":{"@context":"http://schema.org","@type":"Product","offers":{"@type":"Offer"}}}]"#,
        r#"[{"@context":"https://schema.org","@graph":[{"@type":"WebSite","@id":"https://shop.example/#website","url":"https://shop.example/"}]}]"#,
        r#"[{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"item":"https://shop.example/"}]}]"#,
        r#"{"@context":"http://schema.org","@type":"Organization","email":"info@shop.example"}"#,
        r#"{"@context":"http://schema.org","@type":"Organization","sameAs":"https://social.example/@shop"}"#,
        r#"{'@context':'http://schema.org','@type':'Person'}"#,
    ] {
        assert!(!confused(v), "{v}: {:?}", s.scan(v, None, false));
        assert!(score(&s, &v.to_lowercase()) < 7.0, "{v}");
    }
}

/// The same JSON-LD in a form body, as a pixel posts it, passes the whole inspector.
#[test]
fn json_ld_in_a_form_value_passes() {
    use crate::inspect::{HttpRequest, Inspector};
    let w = Inspector::new();
    let body = "id=123456789&ev=PageView&cd[JSON-LD]=%5B%7B%22%40context%22%3A%22https%3A%2F%2Fschema.org%22%2C%22%40type%22%3A%22BreadcrumbList%22%2C%22itemListElement%22%3A%5B%7B%22%40type%22%3A%22ListItem%22%2C%22position%22%3A1%2C%22name%22%3A%22Home%22%2C%22item%22%3A%22https%3A%2F%2Fshop.example%2F%22%7D%5D%7D%5D";
    let inspection = w.inspect(&HttpRequest {
        path_and_query: "/tr/",
        headers: &[],
        content_type: Some("application/x-www-form-urlencoded"),
        body: body.as_bytes(),
    });
    assert!(inspection.max_score() < 7.0, "{:?}", inspection.findings);
}

/// A URL in a parameter an application includes a file from, with what cuts off the
/// extension it appends (`?`, `#`) or to a raw address, blocks; the same URL in a URL
/// parameter, and a page's own URL in `page` (analytics, error reports), doesn't.
#[test]
fn a_url_in_a_file_parameter_with_a_cut_is_remote_inclusion() {
    let s = Ssrf::new();
    let sum = |v: &str, p: &str| -> f64 { s.scan(v, Some(p), false).iter().map(|(_, w)| w).sum() };
    for (p, v) in [
        ("page", "http://vexqor.com/shell.txt?"),
        ("file", "https://vexqor.com/x/shell.php??"),
        ("include", "ftp://user@vexqor.com/shell.txt??"),
        ("template", "http://vexqor.com:8080/shell#"),
        ("lang", "https://vexqor.com?"),
        ("PAGE[0]", "http://vexqor.com/shell.jpg?"),
        ("path", "http://203.0.113.7/"),
    ] {
        assert!(sum(v, p) >= 7.0, "{p}={v}: {:?}", s.scan(v, Some(p), false));
    }
    for (p, v) in [
        ("dl", "https://www.example.com/?"),
        ("redirect_uri", "https://example.com/gs/login.aspx?"),
        ("cb", "https://example.com/ht/pixel.gif?"),
        ("oid", "https://example.com/search/?key=chairs#"),
        (
            "page",
            "https://www.example.com/checkout/overview#/enteraddress",
        ),
        ("page", "https://www.example.com/search?q=shoes"),
        ("page", "https://www.example.com/?_gl=1*abc"),
        (
            "page",
            "https://www.example.com/packages?airports[]=lhr&until=&sortby=",
        ),
        ("file", "https://cdn.example.com/files/manual.pdf"),
    ] {
        assert!(sum(v, p) < 7.0, "{p}={v}: {:?}", s.scan(v, Some(p), false));
    }
}
