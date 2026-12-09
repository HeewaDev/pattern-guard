//! Bodies: text files of a multipart body within one budget, XML values.

use crate::inspect::scan::Scan;
use crate::inspect::{HttpRequest, Inspector};

/// Many large text files cost what one file costs: they share one budget of
/// `max_file_len`, and running out of it is not flagged.
#[test]
fn text_files_share_one_budget() {
    use std::fmt::Write as _;
    let w = Inspector::new();
    let file = "word ".repeat(20_000);
    let mut body = String::new();
    for i in 0..20 {
        let _ = write!(
            body,
            "--XyZ\r\nContent-Disposition: form-data; name=\"f{i}\"; filename=\"f{i}.txt\"\r\n\
             Content-Type: text/plain\r\n\r\n{file}\r\n"
        );
    }
    body.push_str("--XyZ--\r\n");
    let scan = Scan::new(w.limits());
    let found = w
        .inspect_multipart(&scan, body.as_bytes(), "XyZ", &mut Vec::new())
        .unwrap();
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(scan.file_bytes.get(), w.max_file_len);
    assert!(scan.oversize_body.get().is_none());
    // 2 names per file and ~10 windows for the 64 KiB inspected (not ~200 windows)
    assert!(scan.values.get() < 64, "{} values", scan.values.get());
    // a smaller budget is kept to as well, and the parameters' budget isn't the files'
    for (limits, inspected) in [
        (w.limits().with_max_file_len(4096), 4096),
        (w.limits().with_max_body_len(4096), w.max_file_len),
    ] {
        let scan = Scan::new(limits);
        w.inspect_multipart(&scan, body.as_bytes(), "XyZ", &mut Vec::new());
        assert_eq!(scan.file_bytes.get(), inspected);
    }
}

#[test]
fn xml_attribute_values_and_text_are_values() {
    let w = Inspector::new();
    let xml = |ct: &str, body: &str| {
        w.inspect(&HttpRequest {
            path_and_query: "/api",
            headers: &[],
            content_type: Some(ct),
            body: body.as_bytes(),
        })
    };
    // a payload that is an attribute's or an element's whole value: in the document it
    // starts in the middle of markup, where no breakout is found
    for (ct, body, location) in [
        (
            "application/xml",
            r#"<?xml version="1.0"?><root><a probe="1' or '1'='1"></a></root>"#,
            "body:probe",
        ),
        (
            "text/xml",
            "<root><cmd>;cat /etc/passwd</cmd></root>",
            "body:cmd",
        ),
        (
            "application/soap+xml",
            "<e><q><![CDATA[1) or (1=1]]></q></e>",
            "body:q",
        ),
        (
            "text/plain",
            "<?xml version=\"1.0\"?><a b=\"x&#39; union select 1,2--\"/>",
            "body:b",
        ),
    ] {
        let r = xml(ct, body);
        let top = r.top().expect("a finding");
        assert!(top.score >= 7.0, "{body}: {:?}", r.findings);
        assert_eq!(top.location, location, "{body}");
    }
    // ordinary documents stay below the block score, value by value
    for body in [
        r#"<?xml version="1.0"?><methodCall><methodName>wp.getPosts</methodName><params><param><value><string>admin</string></value></param><param><value><string>post</string></value></param></params></methodCall>"#,
        r#"<?xml version="1.0"?><order><customer name="O'Neil &amp; Sons"/><line sku="A-100" qty="2">Blue widget, 10% off</line><notes>Leave at the door; ring twice &amp; wait. Don't knock -- the dog barks.</notes></order>"#,
        r#"<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://www.example.com/products?id=3&amp;sort=desc</loc></url></urlset>"#,
    ] {
        let r = xml("application/xml", body);
        assert!(r.max_score() < 7.0, "{body}: {:?}", r.findings);
    }
}
