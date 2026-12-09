//! The small website the decoys go into, the gateway in front of it, and how an
//! attacker reads the decoys from a page.

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::harness::{Gw, between, start_gateway_for};

/// The home page of the small website `start_site` serves.
pub(super) const SITE_HOME: &str = "<!doctype html><html><head><title>Shop</title></head><body>\
    <nav><a href=\"/products\">Products</a> <a href=\"/about\">About</a></nav>\
    <form method=\"post\" action=\"/contact\"><input name=\"email\" type=\"email\">\
    <textarea name=\"message\"></textarea><button>Send</button></form>\
    <form action=\"/search\"><input name=\"q\"></form></body></html>";

/// A body sent in these chunks, without a length (chunked).
struct Chunked(std::collections::VecDeque<Bytes>);

impl hyper::body::Body for Chunked {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        std::task::Poll::Ready(
            self.get_mut()
                .0
                .pop_front()
                .map(|b| Ok(hyper::body::Frame::data(b))),
        )
    }
}

type SiteBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn site_page(ctype: &str, body: impl Into<Bytes>) -> Response<SiteBody> {
    let mut r = Response::new(Full::new(body.into()).boxed());
    r.headers_mut()
        .insert("content-type", ctype.parse().unwrap());
    r
}

/// A small website: HTML pages with links and forms, robots.txt (404 with `x-robots:
/// none`; gzip-encoded when the request accepts gzip), a gzip page, a large page, a
/// streamed page (small and large) and a JSON API.
pub(super) async fn start_site() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let html = "text/html; charset=utf-8";
                    let gzip = req
                        .headers()
                        .get("accept-encoding")
                        .is_some_and(|v| v.to_str().unwrap_or("").contains("gzip"));
                    let r = match req.uri().path() {
                        "/" => site_page(html, SITE_HOME),
                        "/products" => site_page(
                            html,
                            "<!doctype html><body><a href=\"/products/1\">Cup</a> <a href=\"/\">Home</a></body>",
                        ),
                        "/robots.txt" if req.headers().contains_key("x-robots") => {
                            let mut r = site_page(html, "<h1>Not found</h1>");
                            *r.status_mut() = StatusCode::NOT_FOUND;
                            r
                        }
                        "/robots.txt" if gzip => {
                            let mut r = site_page("text/plain", &b"\x1f\x8b\x08\x00compressed"[..]);
                            r.headers_mut()
                                .insert("content-encoding", "gzip".parse().unwrap());
                            r
                        }
                        "/robots.txt" => {
                            site_page("text/plain", "User-agent: *\nDisallow: /private/\n")
                        }
                        "/gz" => {
                            let mut r = site_page(html, &b"\x1f\x8b\x08\x00<body></body>"[..]);
                            r.headers_mut()
                                .insert("content-encoding", "gzip".parse().unwrap());
                            r
                        }
                        "/big" => site_page(
                            html,
                            format!("<!doctype html><body>{}</body>", "x".repeat(10_000)),
                        ),
                        p @ ("/stream" | "/stream-small") => {
                            let n = if p == "/stream" { 3000 } else { 200 };
                            let chunks = [
                                Bytes::from("<!doctype html><body>"),
                                Bytes::from("y".repeat(n)),
                                Bytes::from("y".repeat(n)),
                                Bytes::from("</body>"),
                            ];
                            let mut r = Response::new(Chunked(chunks.into()).boxed());
                            r.headers_mut()
                                .insert("content-type", html.parse().unwrap());
                            r
                        }
                        p if p.starts_with("/api/") => {
                            site_page("application/json", "{\"items\":[\"</body>\"]}")
                        }
                        p => site_page(
                            html,
                            format!("<!doctype html><body><p>{} {p}</p></body>", req.method()),
                        ),
                    };
                    Ok::<_, Infallible>(r)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// The start tag around position `at` of `page` (`at` may be the space after `open`).
pub(super) fn tag_around<'a>(page: &'a str, at: usize, open: &str) -> &'a str {
    let start = page[..=at].rfind(open).unwrap();
    &page[start..start + page[start..].find('>').unwrap()]
}

/// The decoys as an attacker reads them from a page: (hidden link, endpoint, key, field).
/// Their attributes come in an order of the deployment's.
pub(super) fn read_decoys(page: &str) -> (String, String, String, String) {
    let link_tag = tag_around(page, page.find(" rel=\"nofollow\"").unwrap(), "<a ");
    let link = between(link_tag, "href=\"", "\"").to_string();
    let comment = between(page, "<!-- ", " -->");
    let endpoint = comment
        .split([' ', '=', '(', ')', ','])
        .find(|w| w.starts_with('/'))
        .unwrap()
        .to_string();
    let key = comment
        .split([' ', '=', '(', ')', ','])
        .rfind(|w| w.len() >= 30)
        .unwrap()
        .to_string();
    let field_tag = tag_around(page, page.find(" autocomplete=\"off\"").unwrap(), "<input ");
    let field = between(field_tag, "name=\"", "\"").to_string();
    (link, endpoint, key, field)
}

/// The links a browser shows (not the `hidden` ones), as paths.
pub(super) fn visible_links(page: &str) -> Vec<String> {
    page.split("<a ")
        .skip(1)
        .map(|t| &t[..t.find('>').unwrap()])
        .filter(|t| !t.split_whitespace().any(|a| a == "hidden"))
        .map(|t| between(t, "href=\"", "\"").to_string())
        .collect()
}

pub(super) async fn decoy_gateway(extra: &str) -> Gw {
    start_gateway_for(
        start_site().await,
        &format!(
            "{extra}\n[deception]\nenabled = true\nmax_body_bytes = 4096\n[[operations]]\nname = \"account\"\npath = \"/account\"\naccount = \"header:authorization\"\n"
        ),
    )
    .await
}

pub(super) fn html_from(ip: &'static str) -> [(&'static str, &'static str); 2] {
    [("accept", "text/html"), ("x-forwarded-for", ip)]
}
