//! Session fixation: a session id planted on a victim through a parameter of a request
//! their browser was led to make.

use super::body::decode_name;
use super::{Finding, Inspector};
use crate::indicators::AttackClass::SessionFixation;

/// Session-id parameter names that are words rather than one framework's own name: what
/// payment, chat and fraud-check widgets call the id of their own session with the page
/// that embeds them (`/buttons?…&sessionId=…`, `/fp/check.html?session_id=…`).
const GENERIC_NAMES: &[&str] = &["sessionid", "session_id", "session-id"];

impl Inspector {
    /// A session-id parameter is how an attacker plants a known session on a victim
    /// (session fixation): a link the victim follows, a form the attacker's page submits
    /// or a frame it loads, carrying an id the attacker knows. Legitimate URL-rewritten
    /// sessions come from links on the same site, so the request is flagged only without
    /// a Referer or with one from another site, and only when it may be such a
    /// navigation from another site.
    ///
    /// Not a navigation: a request the browser marks as fetched by a page's script or as
    /// a subresource (`Sec-Fetch-Mode` `cors`, `no-cors` or `same-origin` with a
    /// `Sec-Fetch-Dest` that never renders a document: analytics beacons, API calls,
    /// pixels carrying the page's own `sessionId`). Not from another site: one the
    /// browser marks `Sec-Fetch-Site` `same-origin` or `same-site` (a page of this site,
    /// or of a sibling subdomain, which can set a cookie for the whole site anyway: a
    /// surer fixation than any parameter). Who controls what:
    /// - The attacker chooses the URL, a form's body, and how the victim's browser loads
    ///   it. The victim's browser sets the `Sec-Fetch-*` headers to what it is doing; no
    ///   page can set, change or remove them (forbidden `Sec-` headers), so for a link,
    ///   a form or a frame they say `navigate` and `cross-site` (`none` for a link opened
    ///   from a mail client), through any redirects, and the request stays flagged. A
    ///   browser that sends no fetch metadata (before 2020–2023) is treated as
    ///   navigating from another site: the rule as it was.
    /// - Anyone sending a request directly can set any header, but that plants nothing:
    ///   fixation needs the victim's browser to carry the id.
    /// - An attacker who picks a subresource on purpose (`<img>`, `fetch`) gets a
    ///   response that is never rendered (no URL-rewritten links to follow on), and a
    ///   session cookie set in reply to a cross-site subresource is dropped when it is
    ///   SameSite Lax (the default in Chromium) or Strict, partitioned by Firefox and
    ///   blocked by Safari. Not flagged any more: an application that adopts a session id
    ///   from a parameter and issues its session cookie `SameSite=None`, in a browser that
    ///   still accepts third-party cookies.
    ///
    /// A generic name (`sessionid`, `session_id`) in a frame another site embeds is how
    /// payment, chat and fraud-check widgets get the embedding page's id: there it scores
    /// 5 (logged, not blocked). A frame's cookies are third-party ones, dropped,
    /// partitioned or blocked as above, so what is left is an application that takes its
    /// session from such a parameter and either issues a `SameSite=None` cookie (the
    /// victim's browser then sends the session cookie it may already have with the
    /// frame's request, and a cookie named like the parameter keeps the 8), or keeps the
    /// id in its links and gets the victim to log in inside the attacker's frame. A
    /// framework's own name (`JSESSIONID`, `PHPSESSID`, `ASP.NET_SessionId`, `CFID`, …)
    /// keeps 8 in a frame too: URL-rewriting sessions are called so, nothing else is.
    ///
    /// `names` are the request's parameter names (lower case). A path parameter
    /// (`/login;jsessionid=…`, where a Java servlet container reads the session id) counts
    /// with another site's Referer: URL rewriting writes it into every link of a page, so
    /// bookmarks, shared links and crawlers carry it without one.
    pub(super) fn session_fixation(
        &self,
        path: &str,
        names: &[String],
        headers: &[(String, String)],
    ) -> Option<Finding> {
        // fetch destinations that never render a document (not `document`, `iframe`,
        // `frame`, `embed`, `object`, `fencedframe`, nor one added later)
        const SUBRESOURCE: &[&str] = &[
            "empty", "image", "script", "style", "font", "audio", "video", "track", "manifest",
            "report",
        ];
        let mut found: Vec<&String> = names
            .iter()
            .filter(|n| self.session_names.is_match(n))
            .collect();
        let in_path: Vec<String> = (path.split('/'))
            .flat_map(|segment| segment.split(';').skip(1))
            .map(|p| decode_name(p.split('=').next().unwrap_or(p)).to_ascii_lowercase())
            .filter(|n| self.session_names.is_match(n))
            .collect();
        if found.is_empty() && in_path.is_empty() {
            return None;
        }
        let header = |h: &str| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(h))
                .map(|(_, v)| v.trim().to_ascii_lowercase())
        };
        let mode = header("sec-fetch-mode").unwrap_or_default();
        let dest = header("sec-fetch-dest").unwrap_or_default();
        if matches!(mode.as_str(), "cors" | "no-cors" | "same-origin")
            && SUBRESOURCE.contains(&dest.as_str())
        {
            return None;
        }
        let site = header("sec-fetch-site").unwrap_or_default();
        if matches!(site.as_str(), "same-origin" | "same-site") {
            return None;
        }
        let host = header("host").unwrap_or_default();
        let host = host.split(':').next().unwrap_or("");
        let indicator = match header("referer") {
            None => "session_id_parameter_without_referer",
            Some(r) => {
                let referer_host = r
                    .split_once("://")
                    .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
                    .unwrap_or("");
                let referer_host = referer_host.rsplit('@').next().unwrap_or("");
                let referer_host = referer_host.split(':').next().unwrap_or("");
                // this host or a subdomain of it (not `attackershop.example` for
                // `shop.example`)
                let this_site = referer_host == host
                    || (referer_host.strip_suffix(host)).is_some_and(|sub| sub.ends_with('.'));
                if host.is_empty() || this_site {
                    return None;
                }
                found.extend(&in_path);
                "session_id_parameter_foreign_referer"
            }
        };
        // a framework's own name before a generic one
        let name = (found.iter())
            .find(|n| !GENERIC_NAMES.contains(&n.as_str()))
            .or_else(|| found.first())?;
        let framed = matches!(mode.as_str(), "navigate" | "nested-navigate")
            && matches!(dest.as_str(), "iframe" | "frame");
        let widget = framed && GENERIC_NAMES.contains(&name.as_str()) && !has_cookie(headers, name);
        Some(Finding {
            class: SessionFixation,
            score: if widget { 5.0 } else { 8.0 },
            location: format!("param-name:{name}"),
            indicators: vec![indicator],
            sample: name.to_string(),
        })
    }
}

/// Whether the request carries a cookie called `name` (in any case): the application's
/// own session cookie, when the parameter is named like it.
fn has_cookie(headers: &[(String, String)], name: &str) -> bool {
    (headers.iter())
        .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .any(|(k, _)| k.trim().eq_ignore_ascii_case(name))
}
