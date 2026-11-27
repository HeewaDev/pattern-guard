//! Whether a request was made by a browser (or a link previewer) for a page, rather than
//! by a client that chose to make it.
//!
//! A third party can make a victim's browser request any URL: an image in a comment that
//! every viewer's browser fetches, a link or a redirect on another site, a link in an
//! email or a chat message (which the messenger's previewer or the mail provider's link
//! scanner fetches as well). Decoy touches and trap hits that look like that are logged,
//! never banned ([`made_for_a_page`]).
//!
//! A client can send any of these signs to walk past the decoys and traps; that is the
//! price of never banning a victim. Tools don't send them by default.

use hyper::HeaderMap;
use hyper::http::request::Parts;

use crate::util::header_str;

/// Link previewers and mail link scanners that fetch a URL someone posted or mailed
/// (lower-case substrings of their `User-Agent`): Slack, Microsoft Teams / Skype and
/// Office (also its link checks before opening a link), Discord, Telegram, WhatsApp,
/// LinkedIn, Facebook (whose `facebookexternalhit … Twitterbot` string iMessage previews
/// use too), Twitter / X, Gmail's image proxy and Google-Safety. Previewers that send a
/// browser's user agent (many mail scanners do) can't be recognised.
const PREVIEWERS: &[&str] = &[
    "slackbot",
    "slack-imgproxy",
    "skypeuripreview",
    "microsoftpreview",
    "ms-office",
    "microsoft office",
    "discordbot",
    "telegrambot",
    "whatsapp",
    "linkedinbot",
    "facebookexternalhit",
    "facebot",
    "twitterbot",
    "googleimageproxy",
    "google-safety",
];

/// Why a request looks like one a browser made for a page, or a previewer for a posted
/// link, rather than one its client chose to make; `None` when nothing says so.
///
/// * Fetch Metadata: `Sec-Fetch-Site` other than `none` (a page, a script or another site
///   caused it); `Sec-Fetch-User: ?1` (a navigation the user started: a link click, also
///   in an email or chat application, which opens with `Sec-Fetch-Site: none`); a
///   subresource `Sec-Fetch-Dest`; a prefetch or prerender purpose.
/// * Browsers without Fetch Metadata: an `Origin` header (a cross-origin form post or
///   fetch), an `Accept` that asks for an image, media or a stylesheet first, a `Referer`
///   from another host, a Safari or iOS user agent older than 16.4 (the first with Fetch
///   Metadata).
/// * A link previewer's or mail scanner's user agent (`PREVIEWERS`).
///
/// What remains are clients that chose the request: curl, scripts, scanners and most
/// agents' HTTP tools (no Fetch Metadata; a `Referer` from this host, as crawling scanners
/// send, doesn't change that), and `Sec-Fetch-Site: none` without user activation
/// (browser automation navigating to a URL, an extension; also, unverified, some in-app
/// WebViews loading a tapped link and a restored or reloaded tab).
pub fn made_for_a_page(parts: &Parts) -> Option<&'static str> {
    let h = &parts.headers;
    let get = |n: &str| header_str(h, n).map(|v| v.trim().to_ascii_lowercase());
    match get("sec-fetch-site").as_deref() {
        None | Some("none") => {}
        Some("same-origin") => return Some("sec-fetch-site=same-origin"),
        Some("same-site") => return Some("sec-fetch-site=same-site"),
        Some("cross-site") => return Some("sec-fetch-site=cross-site"),
        Some(_) => return Some("sec-fetch-site"),
    }
    if get("sec-fetch-user").as_deref() == Some("?1") {
        return Some("sec-fetch-user");
    }
    if get("sec-fetch-dest").is_some_and(|d| d != "document" && d != "empty") {
        return Some("sec-fetch-dest");
    }
    let speculative = |v: String| {
        ["prefetch", "prerender", "preview"]
            .iter()
            .any(|p| v.contains(p))
    };
    if ["sec-purpose", "purpose", "x-purpose", "x-moz"]
        .iter()
        .any(|n| get(n).is_some_and(speculative))
    {
        return Some("prefetch");
    }
    if h.contains_key("origin") {
        return Some("origin");
    }
    let subresource = get("accept").is_some_and(|a| {
        let first = a.split(',').next().unwrap_or("").trim();
        ["image/", "video/", "audio/", "text/css"]
            .iter()
            .any(|p| first.starts_with(p))
    });
    if subresource {
        return Some("accept");
    }
    if foreign_referer(parts) {
        return Some("referer");
    }
    let ua = get("user-agent").unwrap_or_default();
    if PREVIEWERS.iter().any(|p| ua.contains(p)) {
        return Some("previewer");
    }
    if old_webkit(&ua) {
        return Some("old-safari");
    }
    None
}

/// A `Referer` naming another host than the one asked (a link on another site, a page
/// there that embeds this one). The port is ignored.
fn foreign_referer(parts: &Parts) -> bool {
    let h: &HeaderMap = &parts.headers;
    let asked = header_str(h, "host").or_else(|| parts.uri.authority().map(|a| a.as_str()));
    let (Some(referer), Some(asked)) = (header_str(h, "referer"), asked) else {
        return false;
    };
    let Some((_, rest)) = referer.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    match (host_of(authority), host_of(asked)) {
        (Some(from), Some(to)) => !from.eq_ignore_ascii_case(to),
        _ => false,
    }
}

/// The host of `host[:port]` or `[v6]:port`.
fn host_of(authority: &str) -> Option<&str> {
    let a = authority.trim();
    let host = match a.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => a.split(':').next()?,
    };
    (!host.is_empty()).then_some(host)
}

/// A WebKit older than Safari 16.4, which sends no Fetch Metadata: any iOS browser or
/// WebView on iOS before 16.4 (they all use the system's WebKit), or Safari on macOS
/// before 16.4. `ua` is lower-cased.
fn old_webkit(ua: &str) -> bool {
    let version = |s: &str, sep: char| -> Option<(u32, u32)> {
        let v: String = s
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == sep)
            .collect();
        let mut parts = v.split(sep);
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next().and_then(|m| m.parse().ok()).unwrap_or(0);
        Some((major, minor))
    };
    let old = |v: Option<(u32, u32)>| v.is_some_and(|v| v < (16, 4));
    if ua.contains("like mac os x") {
        let os = ["iphone os ", "cpu os "]
            .iter()
            .find_map(|m| ua.split_once(m).map(|(_, rest)| rest));
        if let Some(rest) = os {
            return old(version(rest, '_'));
        }
    }
    let other = [
        "chrome/",
        "chromium/",
        "crios/",
        "fxios/",
        "edg",
        "opr/",
        "android",
    ];
    if ua.contains("safari/") && !other.iter().any(|o| ua.contains(o)) {
        if let Some((_, rest)) = ua.split_once("version/") {
            return old(version(rest, '.'));
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Request;

    fn page(headers: &[(&str, &str)]) -> Option<&'static str> {
        let mut b = Request::builder().uri("/");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        made_for_a_page(&b.body(()).unwrap().into_parts().0)
    }

    #[test]
    fn fetch_metadata_says_a_page_caused_it() {
        // an image a comment embeds, a stylesheet, an iframe
        assert_eq!(
            page(&[
                ("sec-fetch-site", "same-origin"),
                ("sec-fetch-mode", "no-cors"),
                ("sec-fetch-dest", "image")
            ]),
            Some("sec-fetch-site=same-origin")
        );
        for dest in ["image", "script", "style", "iframe", "font", "video"] {
            let h = [("sec-fetch-site", "none"), ("sec-fetch-dest", dest)];
            assert_eq!(page(&h), Some("sec-fetch-dest"), "{dest}");
        }
        // a link on another site, a redirect, a cross-site form post
        assert_eq!(
            page(&[
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "navigate")
            ]),
            Some("sec-fetch-site=cross-site")
        );
        assert_eq!(
            page(&[("Sec-Fetch-Site", "Same-Site")]),
            Some("sec-fetch-site=same-site")
        );
        assert_eq!(page(&[("sec-fetch-site", "bogus")]), Some("sec-fetch-site"));
        // a link clicked in an email or chat application: `none`, but user activation
        assert_eq!(
            page(&[
                ("sec-fetch-site", "none"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
                ("sec-fetch-user", "?1")
            ]),
            Some("sec-fetch-user")
        );
        // prefetches and prerenders (speculation rules, `<link rel=prefetch>`, Firefox)
        for (h, v) in [
            ("sec-purpose", "prefetch"),
            ("sec-purpose", "prefetch;prerender"),
            ("purpose", "prefetch"),
            ("x-purpose", "preview"),
            ("x-moz", "prefetch"),
        ] {
            assert_eq!(page(&[(h, v)]), Some("prefetch"), "{h}: {v}");
        }
    }

    #[test]
    fn browsers_without_fetch_metadata_and_previewers_are_recognised() {
        // a cross-origin form post or fetch, an embedded image or stylesheet
        assert_eq!(page(&[("origin", "https://evil.example")]), Some("origin"));
        assert_eq!(page(&[("origin", "null")]), Some("origin"));
        assert_eq!(
            page(&[(
                "accept",
                "image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5"
            )]),
            Some("accept")
        );
        assert_eq!(page(&[("accept", "text/css,*/*;q=0.1")]), Some("accept"));
        // a link or a frame on another site (the port doesn't matter, the host does)
        let on = |host: &str, referer: &str| page(&[("host", host), ("referer", referer)]);
        for (host, referer) in [
            ("shop.example", "https://evil.example/post/1"),
            ("shop.example", "https://user@evil.example:8443/x?y"),
            ("shop.example", "https://blog.shop.example/"),
            ("[2001:db8::1]:8080", "http://[2001:db8::2]/"),
        ] {
            assert_eq!(on(host, referer), Some("referer"), "{host} {referer}");
        }
        // ... but a crawling scanner's Referer from this very site is no sign
        for (host, referer) in [
            ("shop.example", "https://shop.example/products"),
            ("SHOP.example:443", "https://shop.EXAMPLE:443/"),
            ("[2001:db8::1]:8080", "http://[2001:db8::1]/"),
            ("shop.example", "/relative"),
            ("shop.example", "not a url"),
        ] {
            assert_eq!(on(host, referer), None, "{host} {referer}");
        }
        // link previewers and mail scanners
        for ua in [
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            "Slack-ImgProxy (+https://api.slack.com/robots)",
            "Mozilla/5.0 (Windows NT 6.1; WOW64) SkypeUriPreview Preview/0.5 skype-url-preview@microsoft.com",
            "MicrosoftPreview/2.0 (+https://aka.ms/MicrosoftPreview)",
            "Microsoft Office Existence Discovery",
            "Mozilla/4.0 (compatible; ms-office; MSOffice 16)",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            "TelegramBot (like TwitterBot)",
            "WhatsApp/2.23.20.0 A",
            "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)",
            "facebookexternalhit/1.1 Facebot Twitterbot/1.0",
            "Twitterbot/1.0",
            "Mozilla/5.0 (Windows NT 5.1; rv:11.0) Gecko Firefox/11.0 (via ggpht.com GoogleImageProxy)",
            "Mozilla/5.0 (compatible; Google-Safety)",
        ] {
            assert_eq!(page(&[("user-agent", ua)]), Some("previewer"), "{ua}");
        }
        // WebKit before 16.4: iOS (any browser or WebView there), Safari on macOS
        for ua in [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.6 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPad; CPU OS 16_3_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/112.0 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.3 Safari/605.1.15",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.2 Safari/605.1.15",
        ] {
            assert_eq!(page(&[("user-agent", ua)]), Some("old-safari"), "{ua}");
        }
        for ua in [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 16_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.4 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1.2 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
            // old Chrome and Firefox are left alone: scanners commonly send such strings
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/58.0.3029.110 Safari/537.36",
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0 Mobile Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64; rv:78.0) Gecko/20100101 Firefox/78.0",
            "curl/8.5.0",
            "python-requests/2.31.0",
        ] {
            assert_eq!(page(&[("user-agent", ua)]), None, "{ua}");
        }
    }

    #[test]
    fn clients_that_chose_the_request_are_not_taken_for_a_page() {
        for h in [
            &[][..],
            &[("accept", "*/*"), ("user-agent", "curl/8.5.0")][..],
            &[("accept", "text/html,application/xhtml+xml,*/*;q=0.8")][..],
            &[
                ("host", "shop.example"),
                ("referer", "https://shop.example/"),
                ("accept", "application/json"),
            ][..],
            // browser automation navigating, an extension
            &[
                ("sec-fetch-site", "none"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ][..],
            &[
                ("sec-fetch-site", "none"),
                ("sec-fetch-dest", "empty"),
                ("sec-fetch-user", "?0"),
            ][..],
        ] {
            assert_eq!(page(h), None, "{h:?}");
        }
    }
}
