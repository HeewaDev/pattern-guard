//! Markup in a value read the way a browser's HTML tokenizer reads it: where tags start
//! and end, their names and attributes, and which characters stand in text outside every
//! tag and comment.
//!
//! The XSS indicators are patterns over the value's text. Some attacks are only plain in
//! the markup's structure, which attribute belongs to which element: an SVG animation
//! that writes an event handler (`<set attributeName="onmouseover" to="alert(1)">`), an
//! event handler glued to a quoted value (`<x a="1"onclick=…>`) or after a `>` inside a
//! quoted value (`<x a=">" onclick=…>`), a `<base href>` that moves every relative URL of
//! the page, a `<meta>` refresh that navigates, a frame that loads an HTML or SVG
//! document from a `data:` URI. And some patterns mean an attack in one place of the
//! markup only: a quote followed by `>` and a tag (`"><svg …`) breaks out of an HTML
//! attribute when it stands in text, where the value was put into an attribute of the
//! page; inside the value's own tag (`<img src="a.png"><br>`, every rich-text body with
//! an image) the same characters end an attribute that the value opened itself.
//!
//! The reading is the tokenizer's: a tag is `<` and a letter (or `</` and a letter); its
//! attribute values are quoted with `"` or `'`, or unquoted up to white space or `>`; a
//! comment is `<!--` to `-->`; `<!…>`, `<?…>` and `</` without a letter are bogus
//! comments up to `>`. A value that never closes a tag or a quoted attribute value runs
//! on to its end, as in a browser.

use crate::decode::base64_variants;

/// What a value's markup holds.
#[derive(Default)]
pub(crate) struct Markup<'a> {
    /// Start and end tags, in order.
    pub(crate) tags: Vec<Tag<'a>>,
    /// Byte offsets of the quotes (`"`, `'`, `` ` ``) that stand in text, outside every
    /// tag and comment.
    pub(crate) text_quotes: Vec<usize>,
    /// Byte offsets of the quotes that open a quoted attribute value of a tag (`"` in
    /// `href="#a"`), when the same quote closes it within the value.
    pub(crate) value_quotes: Vec<usize>,
}

/// A start or end tag: its name and attributes as written (the inspected values are
/// already decoded and lower-cased).
pub(crate) struct Tag<'a> {
    pub(crate) name: &'a str,
    /// `</name …>`: browsers ignore an end tag's attributes.
    pub(crate) end: bool,
    /// Name and value; the value is `None` when no `=` follows the name.
    pub(crate) attributes: Vec<(&'a str, Option<&'a str>)>,
}

impl Tag<'_> {
    /// The value of the first attribute called `name`, if it has one.
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| *v)
    }
}

/// Reads `v`'s markup.
pub(crate) fn read(v: &str) -> Markup<'_> {
    let b = v.as_bytes();
    let mut m = Markup::default();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' | b'\'' | b'`' => {
                m.text_quotes.push(i);
                i += 1;
            }
            b'<' => {
                let letter_at = |k: usize| b.get(k).is_some_and(u8::is_ascii_alphabetic);
                if b[i + 1..].starts_with(b"!--") {
                    // a comment, to `-->` (`<!-->` closes at once)
                    let body = i + 4;
                    i = if b[body..].starts_with(b">") {
                        body + 1
                    } else {
                        find(b, body, b"-->").map_or(b.len(), |e| e + 3)
                    };
                } else if letter_at(i + 1) || (b.get(i + 1) == Some(&b'/') && letter_at(i + 2)) {
                    let end = b[i + 1] == b'/';
                    let start = if end { i + 2 } else { i + 1 };
                    let (tag, next) = read_tag(v, start, end, &mut m.value_quotes);
                    m.tags.push(tag);
                    i = next;
                } else if matches!(b.get(i + 1), Some(b'!' | b'?' | b'/')) {
                    // a bogus comment: `<!doctype html>`, `<?xml …?>`, `</ x>`
                    i = find(b, i + 2, b">").map_or(b.len(), |e| e + 1);
                } else {
                    i += 1; // `<` in text: `a < b`, `<3`
                }
            }
            _ => i += 1,
        }
    }
    m
}

/// The tag whose name starts at `start`, and the offset after its `>` (or the end). The
/// opening quotes of its closed quoted values go to `value_quotes`.
fn read_tag<'a>(
    v: &'a str,
    start: usize,
    end: bool,
    value_quotes: &mut Vec<usize>,
) -> (Tag<'a>, usize) {
    let b = v.as_bytes();
    let space = |c: u8| c.is_ascii_whitespace();
    let mut i = start;
    while i < b.len() && !space(b[i]) && b[i] != b'/' && b[i] != b'>' {
        i += 1;
    }
    let mut tag = Tag {
        name: &v[start..i],
        end,
        attributes: Vec::new(),
    };
    loop {
        while i < b.len() && (space(b[i]) || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() {
            return (tag, i);
        }
        if b[i] == b'>' {
            return (tag, i + 1);
        }
        // the name: its first character may be anything but white space, `/` and `>`
        let name_start = i;
        i += 1;
        while i < b.len() && !space(b[i]) && !matches!(b[i], b'/' | b'>' | b'=') {
            i += 1;
        }
        let name = &v[name_start..i];
        while i < b.len() && space(b[i]) {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            tag.attributes.push((name, None));
            continue;
        }
        i += 1;
        while i < b.len() && space(b[i]) {
            i += 1;
        }
        let value = match b.get(i) {
            Some(&q @ (b'"' | b'\'')) => {
                let closed = find(b, i + 1, &[q]);
                if closed.is_some() {
                    value_quotes.push(i);
                }
                let end = closed.unwrap_or(b.len());
                let value = &v[i + 1..end];
                i = (end + 1).min(b.len());
                value
            }
            _ => {
                let value_start = i;
                while i < b.len() && !space(b[i]) && b[i] != b'>' {
                    i += 1;
                }
                &v[value_start..i]
            }
        };
        tag.attributes.push((name, Some(value)));
    }
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    b.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// `onclick`, `onxxx`, `x:ontimer`: an event handler attribute's name (a namespace
/// prefix aside), `on` and at least three letters.
fn event_handler_name(name: &str) -> bool {
    let local = name.rsplit(':').next().unwrap_or(name);
    local.len() >= 5
        && local.starts_with("on")
        && local[2..].bytes().all(|c| c.is_ascii_alphabetic())
}

/// Media types of documents that run script when a frame, embed or object shows them.
const SCRIPT_DOCUMENTS: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/xml",
    "application/xml",
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/ecmascript",
    "application/ecmascript",
];

/// The media type of a `data:` URI (`data:text/html;base64,…` → `text/html`), if `uri`
/// is one.
fn data_uri_type(uri: &str) -> Option<&str> {
    let rest = uri.trim_start().strip_prefix("data:")?.trim_start();
    let end = rest.find([';', ',']).unwrap_or(rest.len());
    Some(rest[..end].trim())
}

/// Whether `after` (what follows an attribute's `=`) is a URL that refers outside the
/// document: a value, quoted or not, that doesn't start with `#`. A fragment (`"#icon"`,
/// `#a`) refers to an element of the same document (an SVG sprite's `<use>`, an in-page
/// link, a gradient), which loads, runs and navigates to nothing; an empty value refers
/// to nothing.
pub(crate) fn outside_reference(after: &str) -> bool {
    let v = after.trim_start();
    let v = v.strip_prefix(['"', '\'']).unwrap_or(v).trim_start();
    v.starts_with(|c: char| !matches!(c, '#' | '"' | '\''))
}

/// Whether the URL `u` can lead to another host: it has a scheme (`https:`, `data:`) or
/// starts with two slashes, which browsers also read with backslashes (`//x`, `\\x`,
/// `/\x`). Tabs and line breaks inside are dropped, as browsers do.
fn off_site(u: &str) -> bool {
    let u: String = u
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let slashes = u.chars().take(2).all(|c| c == '/' || c == '\\') && u.len() >= 2;
    let scheme = u.split_once(':').is_some_and(|(s, _)| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    slashes || scheme
}

/// The XSS indicators that `v`'s markup gives (start tags only: browsers ignore an end
/// tag's attributes):
/// - `tag_event_handler`: an event handler attribute with a value, wherever the
///   tokenizer finds one, also where the pattern of that name doesn't: glued to a quoted
///   value (`<x a="1"onclick=…>`), after a `>` inside a quoted value (`<x a=">" b
///   onclick=…>`), with a namespace prefix (`x:ontimer=`);
/// - `svg_animated_handler`: an SVG `set` or `animate…` element whose `attributeName` is
///   an event handler (`<set attributename="onmouseover" to="alert(1)">`): the animation
///   writes script into the handler. Animations of drawings change `opacity`, `fill`,
///   `transform`, never a handler;
/// - `base_href`: a `<base href>` to another host (or without a value: a probe), which
///   moves every relative URL of the page after it, scripts included, there. A path
///   (`<base href="/checkout">`, a single-page app's base in a session-replay tool's
///   copy of the page) stays on the page's own host;
/// - `dangerous_tag` for a `<meta>` or `<link>`, wherever it stands, that sets something
///   of the page (the pattern of that name counts the other tags; see
///   [`head_tag_that_sets`]): a `<meta>` with `http-equiv` (a header: a refresh, a
///   cookie, the content type and its encoding, a document mode), `charset` (the page's
///   encoding, where the page declares none) or `name="referrer"` (whether the page's
///   full URL, its tokens with it, goes to every site it links to or loads from); a
///   `<link>` whose `rel` applies what it loads to the page, a `stylesheet` (which can
///   cover the page or read its attributes through selectors) or an `import` (which ran
///   the imported page's script). The head of a page as analytics and SEO
///   tools record it, `<meta name="description" content="…">`, `<meta property="og:…">`,
///   `<link rel="canonical" href="…">`, names the page and sets nothing; a `canonical`,
///   `alternate`, `icon` or `preload` link names or fetches a resource the page doesn't
///   apply;
/// - `meta_refresh`: a `<meta http-equiv="refresh">` with a URL (or no `content`), which
///   navigates the page (`content="0;url=javascript:…"`, an open redirect);
/// - `frame_data_document`: a frame, embed or object that shows an HTML, SVG, XML or
///   script document from a `data:` URI (`<embed src="data:image/svg+xml;base64,…">`),
///   which runs the document's script.
///
/// `base_href`, `meta_refresh` and `frame_data_document` come with `dangerous_tag` for
/// the same tag and only add to it. A rich-text fragment has no `<base>` or `<meta>`; a
/// whole e-mail template or page has a `<meta>` content type, `<base target>`, or a
/// refresh that reloads it, none of which these three count. Images in rich text come as `<img src="data:image/png;…">`, not in frames,
/// and a PDF preview's `data:application/pdf` is no script document.
pub(crate) fn indicators(v: &str, m: &Markup<'_>) -> Vec<(&'static str, f64)> {
    let mut out = Vec::new();
    let mut add = |name, w| {
        if !out.iter().any(|(n, _)| *n == name) {
            out.push((name, w));
        }
    };
    if head_tag_that_sets(v) {
        add("dangerous_tag", 4.0);
    }
    for tag in m.tags.iter().filter(|t| !t.end) {
        if tag
            .attributes
            .iter()
            .any(|(n, v)| event_handler_name(n) && v.is_some_and(|v| !v.trim().is_empty()))
        {
            add("tag_event_handler", 8.0);
        }
        match tag.name {
            "set" | "animate" | "animatemotion" | "animatetransform" | "animatecolor" => {
                if tag
                    .attribute("attributename")
                    .is_some_and(|a| event_handler_name(a.trim()))
                {
                    add("svg_animated_handler", 7.0);
                }
            }
            "base" => {
                let elsewhere = tag
                    .attributes
                    .iter()
                    .find(|(n, _)| *n == "href")
                    .is_some_and(|(_, h)| h.is_none_or(off_site));
                if elsewhere {
                    add("base_href", 3.0);
                }
            }
            "meta" => {
                let refresh = tag
                    .attribute("http-equiv")
                    .is_some_and(|e| e.trim() == "refresh");
                // `content="5"` reloads the page; a URL after the seconds navigates. No
                // `content` at all: the value ends there (a probe, or a tag cut short).
                let url = tag.attribute("content").is_none_or(|c| {
                    !c.trim_start()
                        .trim_start_matches(|c: char| c.is_ascii_digit() || c == '.')
                        .trim_start_matches([';', ',', ' '])
                        .is_empty()
                });
                if refresh && url {
                    add("meta_refresh", 3.0);
                }
            }
            "iframe" | "frame" | "embed" | "object" => {
                let document = ["src", "data"].iter().any(|a| {
                    tag.attribute(a)
                        .and_then(data_uri_type)
                        .is_some_and(|t| SCRIPT_DOCUMENTS.contains(&t))
                });
                if document {
                    add("frame_data_document", 3.0);
                }
            }
            _ => {}
        }
    }
    out
}

/// Whether a `<meta>` or `<link>` in `v` sets something of the page (see
/// [`indicators`]). Each `<meta` and `<link` counts wherever it stands, in another tag's
/// attribute value or in a comment too, as the pattern counts the other tags there: a
/// value put into an attribute or a script reads otherwise than alone.
fn head_tag_that_sets(v: &str) -> bool {
    let mut value_quotes = Vec::new();
    v.match_indices('<').any(|(i, _)| {
        let name = &v[i + 1..];
        let name = &name[..name
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(name.len())];
        if !matches!(name, "meta" | "link") {
            return false;
        }
        let (tag, _) = read_tag(v, i + 1, false, &mut value_quotes);
        let has = |a| tag.attributes.iter().any(|(n, _)| *n == a);
        if tag.name != name {
            false // `<meta-data …>`, a custom element
        } else if name == "meta" {
            has("http-equiv")
                || has("charset")
                || tag
                    .attribute("name")
                    .is_some_and(|n| n.trim() == "referrer")
        } else {
            tag.attribute("rel").is_some_and(|r| {
                r.split_ascii_whitespace()
                    .any(|t| matches!(t, "stylesheet" | "import"))
            })
        }
    })
}

/// The documents that base64 `data:` URIs of [`SCRIPT_DOCUMENTS`] types other than SVG
/// in `v` carry (`data:text/html;base64,PHN2Zy9vbmxvYWQ9…` → `<svg/onload=…`), decoded
/// and lower-cased, so the indicators read the page a frame or link would show. White
/// space inside the base64 is dropped, as browsers do. SVG is left out: an SVG image
/// in rich text (`<img src="data:image/svg+xml;base64,…">`) is a drawing, often with
/// links and embedded images inside, and runs nothing as an image.
pub(crate) fn data_uri_documents(v: &str) -> Vec<String> {
    let lower = v.to_ascii_lowercase();
    let mut out = Vec::new();
    for (i, _) in lower.match_indices("data:") {
        // the media type and its parameters end at a comma, not far after `data:`
        let head = &lower.as_bytes()[i..lower.len().min(i + 256)];
        let Some(comma) = head.iter().position(|&c| c == b',') else {
            continue;
        };
        let head = &lower[i..i + comma];
        let script = data_uri_type(head)
            .is_some_and(|t| t != "image/svg+xml" && SCRIPT_DOCUMENTS.contains(&t));
        if !script || !head.contains(";base64") {
            continue;
        }
        let payload: String = v[i + comma + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "+/=-_ \t\r\n".contains(*c))
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        for d in base64_variants(&payload) {
            if !out.contains(&d) {
                out.push(d);
            }
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// Whether a quote in `v`'s text, outside every tag and comment, is followed by `>` and
/// a tag (`"><svg …`, `'/> <iframe …`): the quote ends the HTML attribute the value was
/// put into, `>` the tag, and the value's own markup follows.
pub(crate) fn tag_breakout(v: &str, m: &Markup<'_>) -> bool {
    m.text_quotes.iter().any(|&q| {
        if v.as_bytes()[q] == b'`' {
            return false;
        }
        let rest = v[q + 1..].trim_start();
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        rest.strip_prefix('>')
            .is_some_and(|r| r.trim_start().starts_with('<'))
    })
}

/// Whether a quote in `v`'s text, outside every tag and comment, is followed by an event
/// handler or a navigating attribute (`" onfocus=…`, `' formaction=…`, an `xlink:href`
/// that refers outside the document): the quote ends the HTML attribute the value was
/// put into, and the value adds attributes of its own.
pub(crate) fn attribute_breakout(v: &str, m: &Markup<'_>) -> bool {
    m.text_quotes.iter().any(|&q| {
        let rest = v[q + 1..].trim_start();
        let rest = rest.strip_prefix('/').map_or(rest, str::trim_start);
        let name_len = rest
            .find(|c: char| !(c.is_ascii_alphabetic() || c == ':'))
            .unwrap_or(rest.len());
        let name = &rest[..name_len];
        let handler = name.len() <= 42 && !name.contains(':') && event_handler_name(name);
        let Some(after) = rest[name_len..].trim_start().strip_prefix('=') else {
            return false;
        };
        handler
            || matches!(name, "formaction" | "srcdoc")
            || (name == "xlink:href" && outside_reference(after))
    })
}

#[cfg(test)]
mod tests {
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
}
