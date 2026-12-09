use super::*;

fn target(url: &str) -> String {
    wire_target(url.as_bytes()).unwrap()
}

/// What the pinned WCP image sent for these URLs (captured from the wire).
#[test]
fn targets_are_what_requests_and_urllib3_send() {
    assert_eq!(target("/a/./b/../c/%2e%2e/d?x=1#frag"), "/a/c/../d?x=1");
    assert_eq!(
        target("/q?a=%41%2d%7e%2F%3F%25&b=%e2%82%ac&c=%zz"),
        "/q?a=%2541%252D%257E%252F%253F%2525&b=%25E2%2582%25AC&c=%25zz"
    );
    assert_eq!(
        target("/q?a=%41%2d%7e%2F%3F%25&b=%e2%82%ac"),
        "/q?a=A-~%2F%3F%25&b=%E2%82%AC"
    );
    assert_eq!(
        target("/sp ace/é?q=a b|c{d}\"e<f>^g`h\\i[j]k#l"),
        "/sp%20ace/%C3%A9?q=a%20b%7Cc%7Bd%7D%22e%3Cf%3E%5Eg%60h%5Ci%5Bj%5Dk"
    );
    assert_eq!(target("//api/v1/x.json"), "/api/v1/x.json");
    assert_eq!(target("///a/..//b?q=//"), "/b?q=//");
    assert_eq!(target("/x/.."), "/");
    assert_eq!(target("/x/."), "/x/");
    assert_eq!(target("/../../etc/passwd"), "/etc/passwd");
    assert_eq!(target("\\back\\slash"), "/%5Cback%5Cslash");
    assert_eq!(target("?only=query"), "/?only=query");
    assert_eq!(target(""), "/");
    assert_eq!(target("/empty?"), "/empty");
    assert_eq!(target("/emptyfrag?#"), "/emptyfrag");
    assert_eq!(
        target("/pct%2e%2E/%41%5b%5D?x=%5b%5d&y=[1]"),
        "/pct../A%5B%5D?x=%5B%5D&y=%5B1%5D"
    );
    assert_eq!(
        target("/a@b:c;d=e!$&'()*+,~?q=:@/?!$'()*+,;="),
        "/a@b:c;d=e!$&'()*+,~?q=:@/?!$'()*+,;="
    );
    // a lone surrogate (WTF-8 from the file) is escaped as Python's surrogatepass does
    assert_eq!(
        wire_target(b"/lone\xed\xa0\x80surrogate?q=\xed\xb0\x80").unwrap(),
        "/lone%ED%A0%80surrogate?q=%ED%B0%80"
    );
    // another host or port: not sent to the gateway
    assert_eq!(wire_target(b"http://example.com/"), None);
    assert_eq!(wire_target(b"0/x"), None);
}

fn record(method: &str, headers: &[(&str, &str)], data: &str) -> Record {
    let t = |s: &str| Text(s.as_bytes().to_vec());
    Record {
        method: t(method),
        url: t("/p"),
        headers: headers.iter().map(|(k, v)| (t(k), Some(t(v)))).collect(),
        data: Some(t(data)),
    }
}

fn head(w: &Wire) -> Vec<String> {
    (w.headers.iter())
        .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v)))
        .collect()
}

/// Header order, defaults and framing as the pinned WCP image sent them.
#[test]
fn headers_merge_defaults_and_frame_the_body() {
    let w = send(&record(
        "post",
        &[
            ("Host", "shop.example"),
            ("Content-Type", "application/json"),
            ("content-length", "999"),
        ],
        "{\"a\":\"é€\"}",
    ))
    .unwrap();
    assert_eq!(w.method, "POST");
    assert_eq!(
        head(&w),
        [
            "Host: 127.0.0.1:28080",
            "User-Agent: python-requests/2.32.5",
            "Accept-Encoding: gzip, deflate, br",
            "Accept: */*",
            "Connection: keep-alive",
            "Content-Type: application/json",
            "Content-Length: 13",
        ]
    );
    let w = send(&record(
        "GET",
        &[
            ("accept-encoding", "identity"),
            ("CONNECTION", "close"),
            ("user-agent", "rec"),
            ("ACCEPT", "x"),
            ("X-A", "1"),
        ],
        "",
    ))
    .unwrap();
    assert_eq!(
        head(&w),
        [
            "Host: 127.0.0.1:28080",
            "user-agent: rec",
            "accept-encoding: identity",
            "ACCEPT: x",
            "CONNECTION: close",
            "X-A: 1",
        ]
    );
    // no body: Content-Length 0 but for GET and HEAD; a recorded one is kept as it is
    let cl = |m: &str, h: &[(&str, &str)]| {
        send(&record(m, h, ""))
            .unwrap()
            .header("content-length")
            .map(<[u8]>::to_vec)
    };
    assert_eq!(cl("POST", &[]), Some(b"0".to_vec()));
    assert_eq!(cl("DELETE", &[]), Some(b"0".to_vec()));
    assert_eq!(cl("GET", &[]), None);
    assert_eq!(cl("HEAD", &[]), None);
    assert_eq!(cl("PUT", &[("Content-Length", "5")]), Some(b"5".to_vec()));
    assert_eq!(cl("GET", &[("content-length", "12")]), Some(b"12".to_vec()));
    // a body on a GET is framed too
    assert_eq!(cl_body("GET", "a=1"), Some(b"3".to_vec()));
    // Latin-1 values travel as single bytes, trailing white space as it is
    let w = send(&record(
        "GET",
        &[("X-Latin", "café"), ("X-Trail", "v  ")],
        "",
    ))
    .unwrap();
    assert_eq!(w.header("x-latin"), Some(&b"caf\xe9"[..]));
    assert_eq!(w.header("x-trail"), Some(&b"v  "[..]));
}

fn cl_body(m: &str, body: &str) -> Option<Vec<u8>> {
    send(&record(m, &[], body))
        .unwrap()
        .header("content-length")
        .map(<[u8]>::to_vec)
}

/// Requests the pinned WCP image never sent (status 0).
#[test]
fn what_the_client_cannot_send() {
    let refused = |h: &[(&str, &str)]| send(&record("GET", h, "")).is_err();
    assert!(refused(&[("X-Euro", "price €")]));
    assert!(refused(&[("X-Lead", " leading")]));
    assert!(refused(&[("X-NL", "a\nb")]));
    assert!(refused(&[("X-Trail-NL", "abc\n")]));
    assert!(refused(&[("X-Ä", "v")]));
    assert!(!refused(&[("X-Ctl", "a\u{1}b")])); // sent: the gateway's parser refuses it
    assert!(!refused(&[("Bad Name", "v")]));
    let lone = Record {
        data: Some(Text(b"lone \xed\xb0\x80 surrogate".to_vec())),
        ..record("POST", &[], "")
    };
    assert!(send(&lone).is_err());
    let lone = Record {
        headers: vec![(
            Text(b"X-Lone".to_vec()),
            Some(Text(b"a\xed\xb0\x80b".to_vec())),
        )],
        ..record("GET", &[], "")
    };
    assert!(send(&lone).is_err());
}

#[test]
fn records_stream_with_lone_surrogates_and_repeated_names() {
    let json = br#"[{"method":"GET","url":"/a\ud800","headers":{"A":"1","b":null,"A":"2"},"data":"","x":[1]},
                    {"method":"POST","url":"/b","headers":{},"data":null}]"#;
    let mut got = Vec::new();
    each_record(&json[..], &mut |i, r| got.push((i, r))).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].1.url.0, b"/a\xed\xa0\x80");
    assert_eq!(got[0].1.headers.len(), 2);
    assert_eq!(got[0].1.headers[0].1, Some(Text(b"2".to_vec())));
    assert_eq!(got[0].1.headers[1].1, None);
    assert_eq!(got[1].1.data, None);
    assert!(each_record(&br#"[{"method":"GET"}]"#[..], &mut |_, _| {}).is_err());
}
