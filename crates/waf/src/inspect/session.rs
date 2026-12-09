//! Session fixation: a session id planted on a victim through a parameter of a request
//! their browser was led to make.

use super::{Finding, Inspector};
use crate::indicators::AttackClass::SessionFixation;

impl Inspector {
    /// A session-id parameter is how an attacker plants a known session on a victim
    /// (session fixation): a link the victim follows, a form the attacker's page submits
    /// or a frame it loads, carrying an id the attacker knows. Legitimate URL-rewritten
    /// sessions come from links on the same site, so the request is flagged only without
    /// a Referer or with one from another site, and only when it may be such a
    /// navigation.
    ///
    /// Not a navigation: a request the browser marks as fetched by a page's script or as
    /// a subresource (`Sec-Fetch-Mode` `cors`, `no-cors` or `same-origin` with a
    /// `Sec-Fetch-Dest` that never renders a document: analytics beacons, API calls,
    /// pixels carrying the page's own `sessionId`). Who controls what:
    /// - The attacker chooses the URL, a form's body, and how the victim's browser loads
    ///   it. The victim's browser sets the `Sec-Fetch-*` headers to what it is doing; no
    ///   page can set, change or remove them (forbidden `Sec-` headers), so for a link,
    ///   a form or a frame they say `navigate` and the request stays flagged. A browser
    ///   that sends no fetch metadata (before 2020–2023) is treated as navigating: the
    ///   rule as it was.
    /// - Anyone sending a request directly can set any header, but that plants nothing:
    ///   fixation needs the victim's browser to carry the id.
    /// - An attacker who picks a subresource on purpose (`<img>`, `fetch`) gets a
    ///   response that is never rendered (no URL-rewritten links to follow on), and a
    ///   session cookie set in reply to a cross-site subresource is dropped when it is
    ///   SameSite Lax (the default in Chromium) or Strict, partitioned by Firefox and
    ///   blocked by Safari. Not flagged any more: an application that adopts a session id
    ///   from a parameter and issues its session cookie `SameSite=None`, in a browser that
    ///   still accepts third-party cookies.
    pub(super) fn session_fixation(
        &self,
        names: &[String],
        headers: &[(String, String)],
    ) -> Option<Finding> {
        // fetch destinations that never render a document (not `document`, `iframe`,
        // `frame`, `embed`, `object`, `fencedframe`, nor one added later)
        const SUBRESOURCE: &[&str] = &[
            "empty", "image", "script", "style", "font", "audio", "video", "track", "manifest",
            "report",
        ];
        let name = names.iter().find(|n| self.session_names.is_match(n))?;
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
                if host.is_empty() || referer_host.ends_with(host) {
                    return None;
                }
                "session_id_parameter_foreign_referer"
            }
        };
        Some(Finding {
            class: SessionFixation,
            score: 8.0,
            location: format!("param-name:{name}"),
            indicators: vec![indicator],
            sample: name.clone(),
        })
    }
}
