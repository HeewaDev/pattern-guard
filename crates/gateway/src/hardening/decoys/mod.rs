//! Puts the `[deception]` decoys into upstream responses (what they are and what touching
//! one does: `policy::deception`).
//!
//! * **HTML** (`text/html`, status 200, UTF-8, uncompressed, at most `max_body_bytes`): a
//!   hidden link before `</body>`, a comment next to it, before `</head>` or right after
//!   `<body>` (per deployment), and a honeypot field before the `</form>` of every
//!   same-origin POST form.
//! * **robots.txt** (`GET /robots.txt`): the decoy routes as `Disallow:` lines in every
//!   group (plus a `User-agent: *` group if there is none), or a minimal file when the
//!   application has none (404 / 410, or an HTML page served for every path). Listing
//!   the hidden link there keeps search engines, which may follow `nofollow` links,
//!   away from it. The gateway asks the upstream for robots.txt uncompressed.
//!
//! Injection must never break a page:
//! * no script and no inline style, so a Content-Security-Policy stays intact. The
//!   elements are hidden by the `hidden` attribute, `aria-hidden="true"` and
//!   `tabindex="-1"`; the link is `rel="nofollow"`, the field `autocomplete="off"` and
//!   it names a form that doesn't exist, so browsers never submit it;
//! * only into markup, never inside a comment, a tag, an attribute value, `<script>`,
//!   `<style>`, `<textarea>`, `<title>` or other raw-text elements;
//! * nothing when the page is malformed where it matters (an unterminated tag, comment or
//!   script), not UTF-8, contains NUL bytes, declares another charset, or carries a
//!   digest of its body;
//! * nothing into pages of client-hydrated apps (React / Next.js, Vue / Nuxt, Svelte,
//!   Angular, Remix, Gatsby, Qwik, Solid, Inertia): an extra element in hydrated markup
//!   makes the framework throw the markup away or report a mismatch;
//! * no link (the comment and the fields only) into a page with speculation rules
//!   (`<script type="speculationrules">` or a `Speculation-Rules` header): eager rules
//!   make the browser prefetch or prerender every matching link, the hidden one too.
//!   Such requests carry Fetch Metadata and would only be logged (see
//!   `policy::browser::made_for_a_page`), but a page full of them hides real touches.
//!   In Astro pages the link gets `data-astro-prefetch="false"`, which Astro's
//!   `prefetchAll` honours (it prefetches every link on load);
//! * only complete bodies: a response is buffered until it ends, at most
//!   `max_body_bytes` and [`WAIT`]; a longer or slower one (a streamed page), or one that
//!   would take the answers being read over `limits.max_buffered_response_bytes`, is
//!   passed on unchanged, the buffered part first. `Content-Length` is set to the new
//!   length, and a strong `ETag` becomes weak;
//! * never `HEAD`, partial content, compressed bodies (any `Content-Encoding`), JSON or
//!   anything else that is not `text/html`, nor a response the application marked
//!   `Cache-Control: no-transform` or sent as a download (`Content-Disposition:
//!   attachment`).

use std::time::Duration;

mod html;
mod response;
mod robots;
mod scan;
#[cfg(test)]
mod tests;

pub use html::inject_html;
pub use response::inject;
pub use robots::robots;

/// How long a response may take to arrive in full before it is passed on unchanged, so a
/// streamed page is never held back for long.
pub const WAIT: Duration = Duration::from_secs(1);
