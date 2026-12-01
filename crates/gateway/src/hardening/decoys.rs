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

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, StatusCode};

use crate::observability::metrics::Metrics;
use crate::policy::deception::{CommentAt, Decoys};
use crate::proxy::{Body, full};
use crate::server::{BodyReservation, Buffered, Held};

/// How long a response may take to arrive in full before it is passed on unchanged, so a
/// streamed page is never held back for long.
pub const WAIT: Duration = Duration::from_secs(1);

/// The honeypot forms that get a field, at most.
const MAX_FORMS: usize = 16;

/// Markers of server-rendered markup that a framework hydrates in the browser.
const HYDRATION_MARKERS: &[&str] = &[
    "__NEXT_DATA__",
    "self.__next_f",
    "id=\"__next\"",
    "data-reactroot",
    "<!--$-->",
    "<!--$?-->",
    "id=\"__nuxt\"",
    "__NUXT__",
    "data-server-rendered",
    "data-v-app",
    "data-sveltekit",
    "__sveltekit",
    "ng-version",
    "ng-server-context",
    "__remixContext",
    "__reactRouterContext",
    "id=\"___gatsby\"",
    "q:container",
    "_$HY",
    "data-page=",
];

/// Raw-text elements: their content is not markup.
const RAW_TEXT: &[&str] = &[
    "script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript",
];

/// Headers that carry a digest of the body, which a changed body would contradict.
const DIGESTS: &[&str] = &["content-md5", "digest", "content-digest", "repr-digest"];

/// Markers of Astro pages (their scripts and styles live under `/_astro/`).
const ASTRO_MARKERS: &[&str] = &["/_astro/", "<astro-island", "data-astro-"];

/// Where decoys go in an HTML page.
#[derive(Debug, Default, PartialEq)]
struct Spots {
    /// The last `</body>` in markup.
    body_close: Option<usize>,
    /// The first `</head>` in markup.
    head_close: Option<usize>,
    /// Right after the first `<body …>` start tag in markup.
    body_open: Option<usize>,
    /// The `</form>` of each same-origin POST form.
    forms: Vec<usize>,
    /// The scan ended in markup (not inside a tag, comment or raw-text element).
    clean_end: bool,
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let hay = b.get(from..)?;
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

fn find_ci(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let hay = b.get(from..)?;
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|i| from + i)
}

/// The `>` that ends the tag whose attributes start at `i`, skipping quoted values.
fn tag_end(b: &[u8], mut i: usize) -> Option<usize> {
    while i < b.len() {
        match b[i] {
            b'>' => return Some(i),
            b'=' => {
                i += 1;
                while i < b.len() && b[i].is_ascii_whitespace() {
                    i += 1;
                }
                // a quoted value is skipped whole; an unquoted one ends at a space or `>`
                // (whatever it contains, `="` included, as browsers read it)
                if let Some(&q @ (b'"' | b'\'')) = b.get(i) {
                    i = i + 2 + b[i + 1..].iter().position(|&c| c == q)?;
                } else {
                    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                        i += 1;
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// The value of attribute `name` in the attribute text of a start tag.
fn attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let b = attrs.as_bytes();
    let mut i = 0;
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            return None;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let key = &attrs[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if b.get(i) == Some(&b'=') {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some(&q @ (b'"' | b'\'')) = b.get(i) {
                let end = i + 1 + b[i + 1..].iter().position(|&c| c == q)?;
                value = &attrs[i + 1..end];
                i = end + 1;
            } else {
                let s = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = &attrs[s..i];
            }
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }
}

/// A POST form that submits to this site (no `action`, or a relative one): only those
/// get a field, so a form posting to a payment provider or another site is never changed.
fn wants_field(attrs: &str) -> bool {
    let post = attr(attrs, "method").is_some_and(|m| m.trim().eq_ignore_ascii_case("post"));
    let same_origin = attr(attrs, "action").is_none_or(|a| {
        let a = a.trim();
        let scheme = a
            .find(':')
            .is_some_and(|c| !a[..c].contains(['/', '?', '#']));
        !scheme && !a.starts_with("//") && !a.starts_with("\\\\")
    });
    post && same_origin
}

/// Finds where decoys can go: a small HTML tokenizer that knows comments, quoted
/// attribute values and raw-text elements, enough to never insert inside them.
fn scan(html: &str) -> Spots {
    let b = html.as_bytes();
    let mut out = Spots::default();
    let mut forms: Vec<bool> = Vec::new();
    let mut i = 0;
    while let Some(off) = b[i..].iter().position(|&c| c == b'<') {
        let lt = i + off;
        let rest = &b[lt..];
        if rest.starts_with(b"<!--") {
            match find(b, lt + 4, b"-->") {
                Some(e) => i = e + 3,
                None => return out,
            }
            continue;
        }
        if matches!(rest.get(1), Some(b'!' | b'?')) {
            // doctype, CDATA, processing instruction: up to the next `>`
            match b[lt..].iter().position(|&c| c == b'>') {
                Some(e) => i = lt + e + 1,
                None => return out,
            }
            continue;
        }
        let closing = rest.get(1) == Some(&b'/');
        let name_start = lt + 1 + closing as usize;
        if !b.get(name_start).is_some_and(u8::is_ascii_alphabetic) {
            i = lt + 1; // a `<` in text
            continue;
        }
        let name_end = (name_start..b.len())
            .find(|&k| !b[k].is_ascii_alphanumeric())
            .unwrap_or(b.len());
        let name = html[name_start..name_end].to_ascii_lowercase();
        let Some(gt) = tag_end(b, name_end) else {
            return out;
        };
        i = gt + 1;
        if closing {
            match name.as_str() {
                "form" => {
                    if forms.pop() == Some(true) && out.forms.len() < MAX_FORMS {
                        out.forms.push(lt);
                    }
                }
                "body" => out.body_close = Some(lt),
                "head" => {
                    out.head_close.get_or_insert(lt);
                }
                _ => {}
            }
            continue;
        }
        if name == "body" {
            out.body_open.get_or_insert(i);
        }
        if name == "form" {
            forms.push(wants_field(&html[name_end..gt]));
        } else if name == "plaintext" {
            return out; // the rest of the document is text
        } else if RAW_TEXT.contains(&name.as_str()) {
            // up to the matching end tag (`</script` followed by a delimiter)
            let end = format!("</{name}");
            let mut from = i;
            loop {
                let Some(e) = find_ci(b, from, end.as_bytes()) else {
                    return out;
                };
                if matches!(b.get(e + end.len()), Some(b'>' | b'/') | None)
                    || b.get(e + end.len()).is_some_and(u8::is_ascii_whitespace)
                {
                    i = e;
                    break;
                }
                from = e + 1;
            }
        }
    }
    out.clean_end = true;
    out
}

fn comment_html(d: &Decoys) -> String {
    format!("<!-- {} -->", d.comment)
}

/// Whether `html` starts like a whole document (not a fragment for a script to insert).
fn is_document(html: &str) -> bool {
    let t = html.trim_start_matches('\u{feff}').trim_start().as_bytes();
    let starts = |p: &[u8]| t.len() >= p.len() && t[..p.len()].eq_ignore_ascii_case(p);
    starts(b"<!doctype html") || starts(b"<html")
}

/// The page with the decoys in it, or `None` when it gets none.
pub fn inject_html(html: &str, d: &Decoys) -> Option<String> {
    inject_page(html, d, false)
}

/// [`inject_html`]; `speculation`: the response declares speculation rules in a header.
fn inject_page(html: &str, d: &Decoys, speculation: bool) -> Option<String> {
    if html.contains('\0') || HYDRATION_MARKERS.iter().any(|m| html.contains(m)) {
        return None;
    }
    // the browser may prefetch every link of such a page: no link, only the comment
    let speculation = speculation || find_ci(html.as_bytes(), 0, b"speculationrules").is_some();
    let spots = scan(html);
    let link = match spots.body_close {
        Some(at) => Some(at),
        // `</body>` is optional: a document that ends cleanly gets the link at its end
        None if spots.clean_end && is_document(html) => Some(html.len()),
        None => None,
    };
    let field = d.field_html();
    let mut at: Vec<(usize, String)> = (spots.forms.iter())
        .map(|&p| (p, field.to_string()))
        .collect();
    if let Some(p) = link {
        // the comment where this deployment puts it, when the page has that place
        let comment_at = match d.comment_at {
            CommentAt::Link => None,
            CommentAt::Head => spots.head_close,
            CommentAt::BodyStart => spots.body_open,
        }
        .filter(|&c| c <= p);
        let astro = ASTRO_MARKERS.iter().any(|m| html.contains(m));
        let mut here = if speculation {
            String::new()
        } else {
            d.link_html(astro)
        };
        match comment_at {
            Some(c) => at.push((c, comment_html(d))),
            None => here.push_str(&comment_html(d)),
        }
        if !here.is_empty() {
            at.push((p, here));
        }
    }
    if at.is_empty() {
        return None;
    }
    // stable: a comment and a field at the same place keep the order they were added in
    at.sort_by_key(|(p, _)| *p);
    let mut out =
        String::with_capacity(html.len() + at.iter().map(|(_, s)| s.len()).sum::<usize>());
    let mut last = 0;
    for (p, s) in at {
        out.push_str(&html[last..p]);
        out.push_str(&s);
        last = p;
    }
    out.push_str(&html[last..]);
    Some(out)
}

/// A line without content: blank or only a comment (RFC 9309 `emptyline`), which may
/// stand between the `User-agent` lines of one group.
fn is_empty_line(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

fn is_agent_line(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let (k, v) = t.split_once(':')?;
    k.trim()
        .eq_ignore_ascii_case("user-agent")
        .then(|| v.split('#').next().unwrap_or("").trim())
}

/// robots.txt with the decoy routes disallowed for every crawler: after the `User-agent`
/// lines of every group, and in a `User-agent: *` group appended if there is none (a
/// crawler follows the most specific group that names it, only).
pub fn robots(existing: Option<&str>, d: &Decoys) -> String {
    let nl = if existing.is_some_and(|e| e.contains("\r\n")) {
        "\r\n"
    } else {
        "\n"
    };
    let rules: String = d.disallowed().iter().fold(String::new(), |mut s, p| {
        s.push_str("Disallow: ");
        s.push_str(p);
        s.push_str(nl);
        s
    });
    let Some(text) = existing.filter(|t| !t.trim().is_empty()) else {
        return format!("User-agent: *{nl}{rules}");
    };
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut out = String::with_capacity(text.len() + 4 * rules.len());
    let mut star = false;
    for (n, line) in lines.iter().enumerate() {
        out.push_str(line);
        if let Some(agent) = is_agent_line(line) {
            star |= agent == "*";
            // the group's rules start at its first line that isn't a User-agent line,
            // looking past blank and comment lines
            let next = lines[n + 1..].iter().find(|l| !is_empty_line(l));
            let next_is_agent = next.is_some_and(|l| is_agent_line(l).is_some());
            if !next_is_agent {
                if !line.ends_with('\n') {
                    out.push_str(nl);
                }
                out.push_str(&rules);
            }
        }
    }
    if !star {
        if !out.ends_with('\n') {
            out.push_str(nl);
        }
        out.push_str(nl);
        out.push_str("User-agent: *");
        out.push_str(nl);
        out.push_str(&rules);
    }
    out
}

/// A body that yields already-read chunks, then the rest of the stream, or the error
/// reading it ended with.
struct Replay<B> {
    prefix: VecDeque<Bytes>,
    rest: Option<B>,
    error: Option<hyper::Error>,
}

impl<B> hyper::body::Body for Replay<B>
where
    B: hyper::body::Body<Data = Bytes, Error = hyper::Error> + Unpin,
{
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        if let Some(b) = this.prefix.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(b))));
        }
        if let Some(e) = this.error.take() {
            return Poll::Ready(Some(Err(e)));
        }
        match this.rest.as_mut() {
            Some(r) => Pin::new(r).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }
}

fn content_type(h: &HeaderMap) -> String {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// UTF-8 or an ASCII-compatible charset (the decoys are ASCII), or none declared.
fn charset_ok(ct: &str) -> bool {
    ct.split(';').skip(1).all(|p| {
        let Some((k, v)) = p.split_once('=') else {
            return true;
        };
        !k.trim().eq_ignore_ascii_case("charset")
            || matches!(
                v.trim().trim_matches('"'),
                "utf-8" | "utf8" | "us-ascii" | "ascii" | "iso-8859-1" | "windows-1252"
            )
    })
}

enum Rewrite {
    Html,
    /// The application's robots.txt (200): add the decoy lines.
    Robots,
    /// The application has none (404 / 410): serve a minimal one.
    RobotsNew,
}

/// Turns `parts` into those of a minimal robots.txt (the application has none).
fn new_robots(parts: &mut hyper::http::response::Parts) {
    parts.status = StatusCode::OK;
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    for n in [header::ETAG, header::LAST_MODIFIED] {
        parts.headers.remove(n);
    }
}

/// The response with the decoys in it, when it is one that gets them (see the module
/// docs); otherwise unchanged. `path` and `method` are the request's. The bytes read
/// count against `budget` (`limits.max_buffered_response_bytes`, `None` = unlimited) until
/// they are handed on; a page that doesn't fit is passed on unchanged, the part already
/// read first, and counted.
pub async fn inject(
    d: &Decoys,
    max: usize,
    method: &Method,
    path: &str,
    resp: Response<Body>,
    metrics: &Arc<Metrics>,
    budget: Option<usize>,
) -> Response<Body> {
    let h = resp.headers();
    let has = |name: header::HeaderName, word: &str| {
        (h.get_all(name).iter()).any(|v| {
            let v = String::from_utf8_lossy(v.as_bytes()).to_ascii_lowercase();
            v.contains(word)
        })
    };
    if method == Method::HEAD
        || h.contains_key(header::CONTENT_ENCODING)
        || h.contains_key(header::CONTENT_RANGE)
        || DIGESTS.iter().any(|n| h.contains_key(*n))
        || has(header::CACHE_CONTROL, "no-transform")
        || has(header::CONTENT_DISPOSITION, "attachment")
    {
        return resp;
    }
    let ct = content_type(h);
    let speculation = h.contains_key("speculation-rules");
    let status = resp.status();
    let what = if path == "/robots.txt" && method == Method::GET {
        match status.as_u16() {
            200 => Rewrite::Robots,
            404 | 410 => Rewrite::RobotsNew,
            _ => return resp,
        }
    } else if status == StatusCode::OK && ct.starts_with("text/html") && charset_ok(&ct) {
        Rewrite::Html
    } else {
        return resp;
    };
    let (mut parts, body) = resp.into_parts();
    if let Rewrite::RobotsNew = what {
        drop(body);
        new_robots(&mut parts);
        metrics.decoys_injected_robots.fetch_add(1, Relaxed);
        return finish(parts, robots(None, d));
    }
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > max as u64) {
        return Response::from_parts(parts, body);
    }
    let mut held = BodyReservation::new(metrics.clone(), Buffered::Responses, budget);
    let text = match collect(body, max, WAIT, &mut held).await {
        Ok(bytes) => bytes,
        Err((replay, over_budget)) => {
            if over_budget {
                metrics.unread_deception.fetch_add(1, Relaxed);
            }
            return Response::from_parts(parts, Held::new(replay, held).boxed());
        }
    };
    let Ok(s) = std::str::from_utf8(&text) else {
        return Response::from_parts(parts, Held::new(full(text), held).boxed());
    };
    let new = match what {
        Rewrite::Html => match inject_page(s, d, speculation) {
            Some(new) => new,
            None => return Response::from_parts(parts, Held::new(full(text), held).boxed()),
        },
        // an app that answers every path with its HTML page has no robots.txt
        _ if s.trim_start().starts_with('<') => {
            new_robots(&mut parts);
            robots(None, d)
        }
        _ => robots(Some(s), d),
    };
    match what {
        Rewrite::Html => metrics.decoys_injected_html.fetch_add(1, Relaxed),
        _ => metrics.decoys_injected_robots.fetch_add(1, Relaxed),
    };
    // the representation changed: a strong validator would now be wrong
    if let Some(etag) = parts
        .headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
    {
        if !etag.starts_with("W/") {
            if let Ok(v) = HeaderValue::from_str(&format!("W/{etag}")) {
                parts.headers.insert(header::ETAG, v);
            }
        }
    }
    // the page read takes its place until it is handed on
    drop(text);
    let resp = finish(parts, new);
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, Held::new(body, held).boxed())
}

fn finish(mut parts: hyper::http::response::Parts, body: String) -> Response<Body> {
    parts
        .headers
        .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    Response::from_parts(parts, full(body))
}

/// The whole body, if it ends within `max` bytes and `wait`, and each frame read fits in
/// `held`'s budget; otherwise a body that replays what was read and goes on with the rest
/// (or the error that stopped it), and whether the budget was what stopped it.
async fn collect(
    mut body: Body,
    max: usize,
    wait: Duration,
    held: &mut BodyReservation,
) -> Result<Bytes, (Body, bool)> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut chunks: VecDeque<Bytes> = VecDeque::new();
    let mut total = 0usize;
    let replay = |prefix, rest, error| {
        Replay {
            prefix,
            rest,
            error,
        }
        .boxed()
    };
    loop {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => return Err((replay(chunks, Some(body), None), false)),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err((replay(chunks, None, Some(e)), false)),
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    let fits = held.try_reserve(data.len() as u64);
                    total += data.len();
                    chunks.push_back(data);
                    if !fits || total > max {
                        return Err((replay(chunks, Some(body), None), !fits));
                    }
                }
            }
        }
    }
    if chunks.len() == 1 {
        return Ok(chunks.pop_front().unwrap_or_default());
    }
    let mut buf = Vec::with_capacity(total);
    for c in &chunks {
        buf.extend_from_slice(c);
    }
    Ok(Bytes::from(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::Challenger;
    use crate::config::DeceptionConfig;
    use crate::policy::deception::{CommentAt, Deception};

    fn decoys() -> &'static Decoys {
        static D: std::sync::OnceLock<Deception> = std::sync::OnceLock::new();
        let d = D.get_or_init(|| {
            Deception::compile(&DeceptionConfig {
                enabled: true,
                ..Default::default()
            })
            .unwrap()
        });
        d.decoys(&Challenger::new("00112233445566778899aabbccddeeff", 16, 60))
    }

    fn inject(html: &str) -> Option<String> {
        inject_html(html, decoys())
    }

    const PAGE: &str = "<!doctype html><html><head><title>Shop</title></head><body><h1>O'Brien's</h1>\
        <form method=post action=\"/login\"><input name=user><button>Sign in</button></form>\
        <form action=/search><input name=q></form></body></html>";

    /// Decoys whose comment goes `at`, from the first key that puts it there.
    fn decoys_with(at: CommentAt) -> Decoys {
        (0u8..=255)
            .map(|i| Decoys::derive(&[i; 16]))
            .find(|d| d.comment_at == at)
            .unwrap()
    }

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

    /// A body yielding these chunks, without a length (like a chunked upstream answer).
    struct Chunks(VecDeque<Bytes>);

    impl hyper::body::Body for Chunks {
        type Data = Bytes;
        type Error = hyper::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
            Poll::Ready(self.get_mut().0.pop_front().map(|b| Ok(Frame::data(b))))
        }
    }

    fn response(status: u16, headers: &[(&str, &str)], chunks: &[&[u8]]) -> Response<Body> {
        let body = Chunks(chunks.iter().map(|c| Bytes::from(c.to_vec())).collect());
        let mut r = Response::new(body.boxed());
        *r.status_mut() = StatusCode::from_u16(status).unwrap();
        for (k, v) in headers {
            r.headers_mut().insert(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        r
    }

    async fn run(
        method: Method,
        path: &str,
        r: Response<Body>,
        max: usize,
    ) -> (Response<()>, Vec<u8>) {
        let m = Arc::new(Metrics::default());
        let out = super::inject(decoys(), max, &method, path, r, &m, None).await;
        let (parts, body) = out.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes().to_vec();
        (Response::from_parts(parts, ()), bytes)
    }

    const HTML: &str = "text/html; charset=utf-8";

    #[tokio::test]
    async fn content_length_is_fixed_and_etags_turn_weak() {
        let r = response(
            200,
            &[
                ("content-type", HTML),
                ("etag", "\"v1\""),
                ("content-length", "37"),
            ],
            &[b"<!doctype html><body>", b"<p>hi</p></body>"],
        );
        let (r, body) = run(Method::GET, "/", r, 4096).await;
        let text = String::from_utf8(body.clone()).unwrap();
        assert!(text.contains(decoys().link.as_str()));
        assert_eq!(
            r.headers()["content-length"],
            body.len().to_string().as_str()
        );
        assert_eq!(r.headers()["etag"], "W/\"v1\"");
        // speculation rules in a header: no link either
        let r = response(
            200,
            &[
                ("content-type", HTML),
                ("speculation-rules", "\"/rules.json\""),
            ],
            &[b"<!doctype html><body><p>hi</p></body>"],
        );
        let (_, body) = run(Method::GET, "/", r, 4096).await;
        let text = String::from_utf8(body).unwrap();
        assert!(!text.contains(decoys().link.as_str()) && text.contains(&decoys().comment));
    }

    #[tokio::test]
    async fn responses_that_must_not_change_pass_through_byte_for_byte() {
        let page: &[u8] = b"<!doctype html><body><p>hi</p></body>";
        let cases: Vec<(Method, &str, Response<Body>)> = vec![
            (
                Method::HEAD,
                "/",
                response(200, &[("content-type", HTML)], &[page]),
            ),
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[("content-type", HTML), ("content-encoding", "gzip")],
                    &[page],
                ),
            ),
            (
                Method::GET,
                "/",
                response(
                    206,
                    &[("content-type", HTML), ("content-range", "bytes 0-9/99")],
                    &[page],
                ),
            ),
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[("content-type", HTML), ("digest", "sha-256=abc")],
                    &[page],
                ),
            ),
            (
                Method::GET,
                "/",
                response(404, &[("content-type", HTML)], &[page]),
            ),
            (
                Method::GET,
                "/",
                response(200, &[("content-type", "application/json")], &[page]),
            ),
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[("content-type", "text/html; charset=shift_jis")],
                    &[page],
                ),
            ),
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[("content-type", HTML), ("content-length", "999999")],
                    &[page],
                ),
            ),
            // not UTF-8
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[("content-type", "text/html")],
                    &[b"<!doctype html><body>caf\xe9", b"</body>"],
                ),
            ),
            // the application asks intermediaries not to change it
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[
                        ("content-type", HTML),
                        ("cache-control", "private, No-Transform"),
                    ],
                    &[page],
                ),
            ),
            // a download
            (
                Method::GET,
                "/",
                response(
                    200,
                    &[
                        ("content-type", HTML),
                        (
                            "content-disposition",
                            "attachment; filename=\"report.html\"",
                        ),
                    ],
                    &[page],
                ),
            ),
        ];
        for (i, (method, path, r)) in cases.into_iter().enumerate() {
            let expect = if i == 8 {
                b"<!doctype html><body>caf\xe9</body>".to_vec()
            } else {
                page.to_vec()
            };
            let (_, body) = run(method, path, r, 4096).await;
            assert_eq!(body, expect, "case {i} changed");
        }
        // larger than the cap while streaming: passed on unchanged, buffered part first
        let big = format!("<!doctype html><body>{}</body>", "x".repeat(5000));
        let chunks: Vec<&[u8]> = big.as_bytes().chunks(700).collect();
        let (r, body) = run(
            Method::GET,
            "/",
            response(200, &[("content-type", HTML)], &chunks),
            2048,
        )
        .await;
        assert_eq!(body, big.as_bytes());
        assert!(r.headers().get("content-length").is_none());
    }

    /// One chunk, then nothing for a long time (a page streamed slowly).
    struct Stalled(Option<Bytes>);

    impl hyper::body::Body for Stalled {
        type Data = Bytes;
        type Error = hyper::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
            match self.get_mut().0.take() {
                Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                None => Poll::Pending,
            }
        }
    }

    #[tokio::test]
    async fn a_slow_stream_is_passed_on_after_the_wait() {
        let body = Stalled(Some(Bytes::from_static(b"<!doctype html><body>shell"))).boxed();
        let started = std::time::Instant::now();
        let mut held =
            BodyReservation::new(Arc::new(Metrics::default()), Buffered::Responses, None);
        let Err((mut replay, _)) = collect(body, 4096, Duration::from_millis(20), &mut held).await
        else {
            panic!("a stalled body is never complete");
        };
        assert!(started.elapsed() < Duration::from_secs(1));
        let first = replay.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, Bytes::from_static(b"<!doctype html><body>shell"));
    }

    #[tokio::test]
    async fn a_page_over_the_response_budget_is_passed_on_unchanged_and_counted() {
        let m = Arc::new(Metrics::default());
        let used = || m.buffered_response_bytes.load(Relaxed);
        let page = format!("<!doctype html><body><p>{}</p></body>", "x".repeat(3000));
        let chunks: Vec<&[u8]> = page.as_bytes().chunks(1000).collect();
        let html = [("content-type", HTML)];
        // other answers being read hold 8 500 bytes of a 10 000-byte budget
        let mut others = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(others.try_reserve(8_500));
        let r = response(200, &html, &chunks);
        let out = super::inject(decoys(), 4096, &Method::GET, "/", r, &m, Some(10_000)).await;
        assert_eq!(m.unread_deception.load(Relaxed), 1);
        assert_eq!(
            used(),
            9_500,
            "the first frame fitted; held until handed on"
        );
        assert!(out.headers().get("content-length").is_none());
        let body = out.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, page.as_bytes(), "unchanged, the part read first");
        assert_eq!(used(), 8_500);
        // with room, the same page gets the decoys; its bytes are given back once sent
        drop(others);
        let r = response(200, &html, &chunks);
        let out = super::inject(decoys(), 4096, &Method::GET, "/", r, &m, Some(10_000)).await;
        assert_eq!(used(), page.len() as u64, "held until handed on");
        let len = out.headers()["content-length"]
            .to_str()
            .unwrap()
            .to_string();
        let body = out.into_body().collect().await.unwrap().to_bytes();
        assert!(body.len() > page.len(), "decoys added");
        assert_eq!(len, body.len().to_string());
        assert_eq!(used(), 0);
        assert_eq!(m.unread_deception.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn robots_txt_is_extended_or_served() {
        let d = decoys();
        let site = "User-agent: *\nDisallow: /cart\n";
        let r = response(200, &[("content-type", "text/plain")], &[site.as_bytes()]);
        let (r, body) = run(Method::GET, "/robots.txt", r, 4096).await;
        assert_eq!(
            String::from_utf8(body.clone()).unwrap(),
            robots(Some(site), d)
        );
        assert_eq!(
            r.headers()["content-length"],
            body.len().to_string().as_str()
        );
        for (status, ct) in [(404, "text/html"), (410, "text/plain"), (200, "text/html")] {
            let r = response(
                status,
                &[("content-type", ct), ("etag", "\"e\"")],
                &[b"<h1>Not found</h1>"],
            );
            let (r, body) = run(Method::GET, "/robots.txt", r, 4096).await;
            assert_eq!(r.status(), 200);
            assert_eq!(String::from_utf8(body).unwrap(), robots(None, d));
            assert_eq!(r.headers()["content-type"], "text/plain; charset=utf-8");
            assert!(r.headers().get("etag").is_none());
        }
        // rules served with the wrong type are still rules
        let rules = "User-agent: *\nDisallow: /x\n";
        let r = response(200, &[("content-type", "text/html")], &[rules.as_bytes()]);
        let (r, body) = run(Method::GET, "/robots.txt", r, 4096).await;
        assert_eq!(String::from_utf8(body).unwrap(), robots(Some(rules), d));
        assert_eq!(r.headers()["content-type"], "text/html");
        // an error is left as it is, and so is a HEAD
        let (r, _) = run(
            Method::GET,
            "/robots.txt",
            response(503, &[], &[b"down"]),
            4096,
        )
        .await;
        assert_eq!(r.status(), 503);
        let (r, _) = run(Method::HEAD, "/robots.txt", response(404, &[], &[]), 4096).await;
        assert_eq!(r.status(), 404);
    }
}
