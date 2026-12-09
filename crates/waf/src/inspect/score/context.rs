//! What a value's location changes: indicators that mean nothing in the URL path, and the
//! locations where URL analysis doesn't apply.

/// Indicators that are ignored in the URL path.
pub(super) const PATH_EXEMPT: &[&str] = &["dom_sink", "js_cookie_domain", "generic_event_handler"];

/// Locations that carry URLs or addresses of the client itself, often internal ones
/// (`http://localhost:3000` in development, `10.0.0.7` behind a proxy): no SSRF or
/// remote-file-inclusion analysis there.
pub(super) const NO_URL_ANALYSIS: &[&str] = &[
    "path",
    "header:referer",
    "header:origin",
    "header:x-forwarded-for",
    "header:x-real-ip",
    "header:true-client-ip",
    "header:x-client-ip",
    "header:forwarded",
];
