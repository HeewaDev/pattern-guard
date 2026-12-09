use super::super::scan::MAX_FORMS;
use super::*;
use crate::policy::deception::{CommentAt, Decoys};

#[test]
fn a_page_gets_a_hidden_link_a_comment_and_a_field_in_its_post_form() {
    for at in [CommentAt::Link, CommentAt::Head, CommentAt::BodyStart] {
        let d = &decoys_with(at);
        let out = inject_html(PAGE, d).unwrap();
        let link = d.link_html(false);
        let comment = format!("<!-- {} -->", d.comment);
        let at_body_end = if at == CommentAt::Link { &comment } else { "" };
        assert!(
            out.contains(&format!("{link}{at_body_end}</body>")),
            "{out}"
        );
        let after = match at {
            CommentAt::Link => format!("{link}{comment}</body>"),
            CommentAt::Head => format!("<title>Shop</title>{comment}</head>"),
            CommentAt::BodyStart => format!("<body>{comment}<h1>"),
        };
        assert!(out.contains(&after), "{at:?}: {out}");
        assert_eq!(out.matches(&comment).count(), 1);
        let field = format!("{}</form>", d.field_html());
        assert_eq!(out.matches(&field).count(), 1, "only the POST form: {out}");
        assert!(out.find(&field) < out.find("<form action=/search>"));
        // nothing else changed
        let restored = (out.replace(&field, "</form>"))
            .replace(&link, "")
            .replace(&comment, "");
        assert_eq!(restored, PAGE);
        // no script, no inline style: CSP stays intact
        assert!(!out.contains("<script") && !out.contains("style="));
    }
}

#[test]
fn the_comment_falls_back_to_the_link_and_stays_out_of_raw_text() {
    let comment_after_link = |d: &Decoys, html: &str| {
        let out = inject_html(html, d).unwrap();
        let link = d.link_html(false);
        assert_eq!(out.matches(d.comment.as_str()).count(), 1, "{out}");
        out.contains(&format!("{link}<!-- {} -->", d.comment))
    };
    // no `</head>` / `<body>` in markup (optional tags; or inside a script or a
    // comment): next to the link
    let head = &decoys_with(CommentAt::Head);
    let body = &decoys_with(CommentAt::BodyStart);
    for html in [
        "<!doctype html><p>hi</p></body>",
        "<!doctype html><script>var s = \"</head><body>\";</script><!-- </head> <body> --><p>hi</p></body>",
    ] {
        assert!(comment_after_link(head, html), "{html}");
        assert!(comment_after_link(body, html), "{html}");
    }
    // the real ones, not those in a script before them
    let html = "<!doctype html><head><script>\"</head>\"</script></head><body class=\"a>b\"><p>hi</p></body>";
    let out = inject_html(html, head).unwrap();
    assert!(
        out.contains(&format!("</script><!-- {} --></head>", head.comment)),
        "{out}"
    );
    let out = inject_html(html, body).unwrap();
    assert!(
        out.contains(&format!("<body class=\"a>b\"><!-- {} --><p>", body.comment)),
        "{out}"
    );
}

#[test]
fn astro_pages_tell_astro_not_to_prefetch_the_link() {
    let d = decoys();
    let astro = "<!doctype html><html><head><script type=\"module\" src=\"/_astro/page.Bx1.js\"></script></head><body><a href=\"/blog\">Blog</a></body></html>";
    let out = inject(astro).unwrap();
    assert!(out.contains(&d.link_html(true)), "{out}");
    let out = inject(PAGE).unwrap();
    assert!(out.contains(&d.link_html(false)) && !out.contains("data-astro-prefetch"));
}

#[test]
fn markup_inside_scripts_comments_attributes_and_raw_text_is_left_alone() {
    let html = "<!doctype html><html><body>\
            <script>var t = \"<form method=post></form></body>\";</script>\
            <!-- <form method=post></form> </body> -->\
            <div title=\"</form></body>\"></div>\
            <textarea></form></body></textarea><style>p::after{content:\"</body>\"}</style>\
            <SCRIPT type=text/template><form method=post></form></SCRIPTX></SCRIPT >\
            <p>a < b and c > d</p><div a=><script>var s = \"</body>\";</script></body></html>";
    let out = inject(html).unwrap();
    let d = decoys();
    assert_eq!(out.matches(d.field.as_str()).count(), 0, "{out}");
    assert_eq!(out.matches(d.link.as_str()).count(), 1);
    let at = out.find(&d.link).unwrap();
    assert!(out[at..].starts_with(&format!("{}\"", d.link)));
    assert!(out.ends_with(&format!("<!-- {} --></body></html>", d.comment)));
}

#[test]
fn unquoted_values_end_where_browsers_end_them() {
    // `x="y` is one unquoted value, so the tag ends at the first `>` and what follows
    // is a script: its `</body>` and `</form>` are not markup. (Read as a quoted value,
    // the tag would end at `a>b` and the link would land inside the script.)
    let html = "<!doctype html><body><form method=post><a href=x=\"y><script>var q=\"1\"; \
            if (a>b) s=\"</form></body>\";</script>";
    let out = inject(html).unwrap();
    let d = decoys();
    assert!(out.contains("s=\"</form></body>\";</script>"), "{out}");
    assert!(out.ends_with(&format!("<!-- {} -->", d.comment)), "{out}");
    assert!(!out.contains(d.field.as_str()), "the form has no </form>");
    let out = inject("<!doctype html><body><a href=a'b>t</a></body>").unwrap();
    assert!(out.ends_with(&format!("<!-- {} --></body>", d.comment)));
}

#[test]
fn forms_that_post_elsewhere_or_get_are_not_changed() {
    for form in [
        "<form method=get action=/x></form>",
        "<form></form>",
        "<form method=post action=\"https://pay.example/checkout\"></form>",
        "<form method=post action=\"//pay.example/checkout\"></form>",
        "<form method=post action=\"javascript:void(0)\"></form>",
        "<form method=dialog></form>",
    ] {
        let out = inject(&format!("<!doctype html><body>{form}</body>")).unwrap();
        assert!(!out.contains(decoys().field.as_str()), "{form}");
    }
    for form in [
        "<FORM METHOD=\"POST\"></FORM>",
        "<form method='post' action='/a?b=c'></form>",
        "<form action=\"account/save\" method=post></form>",
        "<form method=post action=\"?step=2\"></form>",
        "<form method=post action=\"/c:d\"></form>",
    ] {
        let out = inject(&format!("<!doctype html><body>{form}</body>")).unwrap();
        assert!(out.contains(decoys().field.as_str()), "{form}");
    }
}

#[test]
fn missing_or_malformed_parts_are_safe() {
    let d = decoys();
    // no </body>: a document that ends cleanly gets the link at its end
    let out = inject("<!DOCTYPE html><html><p>hi").unwrap();
    assert!(out.ends_with(&format!("<!-- {} -->", d.comment)));
    // a fragment without </body> gets nothing (it may be inserted anywhere)
    assert_eq!(inject("<tr><td>1</td></tr>"), None);
    // a fragment's own POST form still gets its field
    let out = inject("<form method=post><input name=a></form>").unwrap();
    assert!(out.contains(d.field.as_str()) && !out.contains(d.link.as_str()));
    // a form without </form> gets no field
    let out = inject("<!doctype html><body><form method=post><input name=a></body>").unwrap();
    assert!(!out.contains(d.field.as_str()));
    // unterminated tag, comment, script, attribute: nothing at the end
    for bad in [
        "<!doctype html><body><div class=\"x",
        "<!doctype html><body><!-- never closed",
        "<!doctype html><body><script>var a = 1;",
        "<!doctype html><body><div title='</form>",
        "<!doctype html><body><plaintext></body>",
    ] {
        assert_eq!(inject(bad), None, "{bad}");
    }
    // what comes before a malformed end is still found
    let out =
        inject("<!doctype html><body><form method=post></form></body><div class=\"x").unwrap();
    assert!(out.contains(d.field.as_str()) && out.contains(d.link.as_str()));
    // stray end tags, a lone `<`, an empty page
    assert!(inject("<!doctype html></form></body><").is_some());
    assert_eq!(inject(""), None);
    assert_eq!(inject("<"), None);
    assert_eq!(inject("plain text, no markup"), None);
    // NUL bytes (UTF-16 that happens to be valid UTF-8)
    assert_eq!(inject("<\0h\0t\0m\0l\0>\0</body>"), None);
}

#[test]
fn pages_with_speculation_rules_get_no_link() {
    let d = decoys();
    let page = PAGE.replace(
        "</head>",
        "<script type=\"SpeculationRules\">{\"prerender\":[{\"where\":{\"href_matches\":\"/*\"},\"eagerness\":\"immediate\"}]}</script></head>",
    );
    let out = inject(&page).unwrap();
    assert!(!out.contains(d.link.as_str()), "{out}");
    assert_eq!(out.matches(&format!("<!-- {} -->", d.comment)).count(), 1);
    for at in [CommentAt::Link, CommentAt::Head, CommentAt::BodyStart] {
        let d = &decoys_with(at);
        let out = inject_html(&page, d).unwrap();
        assert!(!out.contains(d.link.as_str()), "{out}");
        assert_eq!(out.matches(&format!("<!-- {} -->", d.comment)).count(), 1);
    }
    assert!(
        out.contains(d.field.as_str()),
        "the form field still goes in"
    );
}

#[test]
fn hydrated_apps_are_left_alone() {
    for marker in [
        "<div id=\"__next\"></div>",
        "<script id=\"__NEXT_DATA__\" type=\"application/json\">{}</script>",
        "<div id=\"__nuxt\"></div>",
        "<div data-server-rendered=\"true\"></div>",
        "<app-root ng-version=\"17.0.0\"></app-root>",
        "<!--$--><p>streamed</p><!--/$-->",
    ] {
        let html = format!("<!doctype html><body>{marker}<form method=post></form></body>");
        assert_eq!(inject(&html), None, "{marker}");
    }
}

#[test]
fn many_forms_are_capped() {
    let forms = "<form method=post></form>".repeat(100);
    let out = inject(&format!("<!doctype html><body>{forms}</body>")).unwrap();
    assert_eq!(out.matches(decoys().field.as_str()).count(), MAX_FORMS);
}

#[test]
fn robots_txt_disallows_the_decoys_for_every_crawler() {
    let d = decoys();
    let lines = d.disallowed().map(|p| format!("Disallow: {p}\n")).concat();
    assert_eq!(robots(None, d), format!("User-agent: *\n{lines}"));
    assert_eq!(robots(Some("  \n"), d), format!("User-agent: *\n{lines}"));
    let site = "# shop\nUser-agent: *\nDisallow: /cart\n\nUser-agent: Googlebot\nUser-agent: Bingbot\nAllow: /\n\nSitemap: https://shop.example/sitemap.xml";
    let out = robots(Some(site), d);
    assert_eq!(
        out,
        format!(
            "# shop\nUser-agent: *\n{lines}Disallow: /cart\n\nUser-agent: Googlebot\nUser-agent: Bingbot\n{lines}Allow: /\n\nSitemap: https://shop.example/sitemap.xml"
        )
    );
    // no `*` group: one is added; CRLF files stay CRLF
    let out = robots(Some("User-agent: Googlebot\r\nDisallow: /x\r\n"), d);
    let crlf = lines.replace('\n', "\r\n");
    assert_eq!(
        out,
        format!("User-agent: Googlebot\r\n{crlf}Disallow: /x\r\n\r\nUser-agent: *\r\n{crlf}")
    );
    // rules without any group
    let out = robots(Some("Sitemap: /s.xml"), d);
    assert_eq!(out, format!("Sitemap: /s.xml\n\nUser-agent: *\n{lines}"));
    // a group at the very end without rules, and a commented agent value
    let out = robots(Some("User-agent: * # all"), d);
    assert_eq!(out, format!("User-agent: * # all\n{lines}"));
    // RFC 9309: blank and comment lines may stand between one group's User-agent
    // lines; the rules go after the last of them, never splitting the group
    let site = "User-agent: Googlebot\n# and Bing\n\nUser-agent: Bingbot\nDisallow: /private/\n\n# everyone else\nUser-agent: *\n  # nothing\nAllow: /\n";
    let out = robots(Some(site), d);
    assert_eq!(
        out,
        format!(
            "User-agent: Googlebot\n# and Bing\n\nUser-agent: Bingbot\n{lines}Disallow: /private/\n\n# everyone else\nUser-agent: *\n{lines}  # nothing\nAllow: /\n"
        )
    );
    // a group that only has comments after its User-agent line
    let out = robots(Some("User-agent: *\n# todo\n"), d);
    assert_eq!(out, format!("User-agent: *\n{lines}# todo\n"));
}
