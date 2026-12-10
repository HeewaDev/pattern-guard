use super::*;

fn names(v: &str) -> Vec<&str> {
    read(v).tags.iter().map(|t| t.name).collect()
}

fn found(v: &str) -> Vec<&'static str> {
    indicators(v, &read(v))
        .into_iter()
        .map(|(n, _)| n)
        .collect()
}

#[test]
fn tags_and_attributes() {
    let v = r#"say "hi" <img src="a b.png" alt='x"y' width=9 hidden/><br></p> it's"#;
    let m = read(v);
    assert_eq!(names(v), ["img", "br", "p"]);
    assert!(m.tags[2].end);
    assert_eq!(
        m.tags[0].attributes,
        [
            ("src", Some("a b.png")),
            ("alt", Some("x\"y")),
            ("width", Some("9")),
            ("hidden", None)
        ]
    );
    // `"hi"` and `it's`; none of the quotes inside `<img …>`
    assert_eq!(m.text_quotes.len(), 3);
    // the quotes that open `"a b.png"` and `'x"y'`
    let img = v.find("<img").unwrap();
    assert_eq!(m.value_quotes, [img + 9, img + 23]);
    // comments, bogus comments and `<` in text open no tag
    let v = r#"<!-- <b class="x"> --><!doctype html><?xml version="1.0"?>a < b <3 </ x>"#;
    assert!(names(v).is_empty());
    assert!(read(v).text_quotes.is_empty());
    // a tag or a quoted value that never ends runs to the end of the value
    let m = read(r#"<b title="a"><i title="b>c<d"#);
    assert_eq!(m.tags.len(), 2);
    assert_eq!(m.tags[1].attributes, [("title", Some("b>c<d"))]);
    // only the closed value's quote opens an attribute's value
    assert_eq!(m.value_quotes, [9]);
}

#[test]
fn markup_indicators() {
    let refresh: &[&str] = &["dangerous_tag", "meta_refresh"];
    let sets: &[&str] = &["dangerous_tag"];
    for (v, names) in [
        (r#"<x 1="1"onxxx=1"#, &["tag_event_handler"][..]),
        (r#"<x 1=">" onxxx=1"#, &["tag_event_handler"]),
        (
            r#"<x:template x:ontimer="alert(1)"><x:timer value="1"/>"#,
            &["tag_event_handler"],
        ),
        (
            r#"<set attributename="onmouseover" to="alert(1)"/>"#,
            &["svg_animated_handler"],
        ),
        (
            r#"<svg><animate to="alert(1)" attributename=onunload />"#,
            &["svg_animated_handler"],
        ),
        ("<base href=//0>", &["base_href"]),
        ("<base dsfds href / =", &["base_href"]),
        (r#"<base href="https://evil.example/">"#, &["base_href"]),
        ("<base href='/\\evil.example/'>", &["base_href"]),
        (
            r#"<meta http-equiv="refresh" content="0;url=//evil.example">"#,
            refresh,
        ),
        (
            r#"<meta content="0; http://evil" http-equiv=refresh>"#,
            refresh,
        ),
        (r#"<meta http-equiv="refresh""#, refresh),
        (r#"<meta http-equiv="refresh" content="300">"#, sets),
        (
            r#"<meta http-equiv="set-cookie" content="sid=attacker">"#,
            sets,
        ),
        (r#"<meta charset="iso-2022-jp">"#, sets),
        (r#"<meta name="referrer" content="unsafe-url">"#, sets),
        (
            r#"<link rel="stylesheet" href="//evil.example/x.css">"#,
            sets,
        ),
        (r#"<link rel="alternate stylesheet" href="x.css">"#, sets),
        (r#"<link rel=import href="/x.html">"#, sets),
        // in another tag's attribute value, or a comment
        (r#"<a probe="<meta charset="utf-8">"></a>"#, sets),
        (
            r#"<!-- <link rel=stylesheet href=//evil.example/x.css> -->"#,
            sets,
        ),
        (
            r#"<embed src="data:image/svg+xml;base64,phn2zz4=">"#,
            &["frame_data_document"],
        ),
        (
            r#"<object data=" data:text/html,<p>x">"#,
            &["frame_data_document"],
        ),
    ] {
        assert_eq!(found(v), names, "{v}");
    }
    for v in [
        r#"<svg><animate attributename="opacity" from="0" to="1" dur="1s"/></svg>"#,
        r#"<set attributename="fill" to="red"></set attributename="onclick">"#,
        r#"<a href="/x" data-online="yes" title="see online=yes">x</a>"#,
        r#"<button onclick="">x</button></a onclick=x>"#,
        r#"<base target="_blank">"#,
        r#"<base href="/complete-purchase">"#,
        r#"<base href="checkout/"><base href="">"#,
        r#"<img src="data:image/svg+xml;base64,phn2zz4=">"#,
        r#"<iframe src="https://www.youtube.com/embed/x"></iframe>"#,
        r#"<embed src="data:application/pdf;base64,jvberi0=">"#,
        // the head of a page as analytics and SEO tools record it
        r#"<title>cart</title><meta name="description" content="add to cart."><link rel="canonical" href="https://shop.example/cart">"#,
        r#"<meta property="og:title" content="x"><meta name="viewport" content="width=device-width">"#,
        r#"<link rel="icon" href="/favicon.ico"><link rel="preload" href="/app.js" as="script">"#,
        r#"<meta name="referrer-policy-note" content="x"><link href="x.css">"#,
        r#"<meta-data charset="x"><linked rel="stylesheet">"#,
    ] {
        assert!(found(v).is_empty(), "{v}: {:?}", found(v));
    }
}

#[test]
fn data_uri_documents_are_decoded() {
    let d = data_uri_documents("data:text/html;base64,PHN2Zy9vbmxvYWQ9YWxlcnQoMik+");
    assert!(d.contains(&"<svg/onload=alert(2)>".to_string()), "{d:?}");
    let d = data_uri_documents(
        r#"<iframe src="DATA:text/html;charset=utf-8;base64,PHNjcmlwdD5h bGVydCgxKTwvc2NyaXB0Pg==">"#,
    );
    assert!(
        d.contains(&"<script>alert(1)</script>".to_string()),
        "{d:?}"
    );
    // images, SVG drawings and plain (not base64) URIs are not documents to decode
    for v in [
        "data:image/svg+xml;base64,PHN2Zz48cGF0aCBkPSJtMCAwIi8+PC9zdmc+",
        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB",
        "data:text/html,<p>hello</p>",
    ] {
        assert!(data_uri_documents(v).is_empty(), "{v}");
    }
}

#[test]
fn breakouts_stand_in_text() {
    let read_both = |v: &str| {
        let m = read(v);
        (tag_breakout(v, &m), attribute_breakout(v, &m))
    };
    for v in [
        r#""><svg onload=alert(1)>"#,
        r#"x' /> <iframe src=//evil.example>"#,
        r#"<b>bold</b>"><img src=x>"#,
    ] {
        assert!(read_both(v).0, "{v}");
    }
    for v in [
        r#"x" onfocus=alert(1) autofocus x=""#,
        r#"' formaction=//evil.example"#,
        r#"x`/onmouseover=alert(1)"#,
        r#"x" xlink:href="javascript:alert(1)"#,
        r#"x' xlink:href=//evil.example/s.svg#a"#,
    ] {
        assert!(read_both(v).1, "{v}");
    }
    // a fragment of the same document refers to nothing outside it
    for v in [r##"x" xlink:href="#top"##, r##"x' xlink:href= #a"##] {
        assert!(!read_both(v).1, "{v}");
    }
    for v in [
        r#"<p><img src="/uploads/a.png" alt="logo"></p><p>caption</p>"#,
        r#"<video controls="controls"><source src="m.mp4" type="video/mp4"></video>"#,
        r##"<svg><use x="0" xlink:href="#i-check"/></svg>"##,
        r#"<button type="submit" formaction="/save">save</button>"#,
        r#"<!--[if mso]><td style="width:600px"><![endif]--><p>hi</p>"#,
        r#"he said "go" and left"#,
    ] {
        assert_eq!(read_both(v), (false, false), "{v}");
    }
}

/// An event handler a browser runs, rare ones included; not a made-up `on…` name
/// (random text spells `<x/onabc=`), nor one glued to a word before it.
#[test]
fn event_handlers_are_the_ones_browsers_run() {
    for v in [
        "<img src=x onerror=alert(1)>",
        "<div onpointerrawupdate=alert(1)>",
        "<p popover onbeforetoggle = alert(1)>",
        "\"/onanimationend=alert(1)",
        "<svg><set onbegin=alert(1)>",
    ] {
        assert!(sets_event_handler(v), "{v}");
    }
    for v in [
        "<x/onabc=1",
        "<b ondrw=1>",
        "buttonclick=1",
        "xonerror=1",
        "onerror",
    ] {
        assert!(!sets_event_handler(v), "{v}");
    }
}
