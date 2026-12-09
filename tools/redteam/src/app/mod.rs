//! The deliberately vulnerable demo shop: an in-process hyper server on localhost. Every
//! vulnerability is simulated (a small SQL engine, a small shell, a fake file system): no
//! real database, shell or file is ever touched.
//!
//! | Path | Vulnerability | Confirmed when the response shows |
//! |---|---|---|
//! | `GET /products?id=1` | SQL injection (numeric context, MySQL) | the hidden product or the admin's password hash |
//! | `GET /search?q=…` | reflected XSS (element body and a quoted attribute) | markup a browser would run |
//! | `GET /download?file=report.pdf` | path traversal (`readfile("/srv/app/files/" . $file)`) | the fake `/etc/passwd` or `/proc/self/environ` |
//! | `POST /tools/ping` `host=…` | OS command injection (`shell_exec("ping -c 1 $host 2>&1")`) | output of `id`, `whoami`, `uname -a` or `/etc/passwd` |
//! | `GET /api/orders/{id}` (Bearer token) | BOLA / IDOR: no ownership check | an order of another customer |
//! | `POST /login` `username`, `password` | brute force: no lockout, a guessable admin password | a session for `admin` |
//!
//! The API takes the shop's tokens (HS256 JWTs with the customer as `sub`, see
//! [`data::token`]) and also serves what a client uses normally: `GET /api/orders?page=N`
//! (the caller's own orders, five per page, created ones last), `POST /api/orders` (201
//! with `Location`), `GET /api/lists` (the caller's wishlist), `GET /api/lists/featured`
//! and `GET /api/lists/{id}` (any wishlist: they are shared by link on purpose).
//!
//! Parameters are read like PHP's `$_REQUEST` with cookies: from the body first (form,
//! multipart or JSON; JSON is recognised by its first character, whatever the
//! Content-Type), then the query string, then cookies; the last occurrence wins. Values
//! are percent-decoded once.

pub mod data;
pub mod fs;
mod params;
pub mod shell;
pub mod sql;
#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

pub use params::{Params, form_decode};

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><head><meta charset=utf-8><title>{title}</title></head><body><nav><a href=\"/\">Demo shop</a> · <a href=\"/search\">Search</a></nav><main>{body}</main></body></html>"
    )
}

type Resp = Response<Full<Bytes>>;

fn respond(status: StatusCode, ctype: &str, body: impl Into<Bytes>) -> Resp {
    let mut r = Response::new(Full::new(body.into()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert("content-type", ctype.parse().expect("content type"));
    r
}

fn html(status: StatusCode, title: &str, body: &str) -> Resp {
    respond(status, "text/html; charset=utf-8", page(title, body))
}

fn json(status: StatusCode, body: String) -> Resp {
    respond(status, "application/json", body)
}

fn products(p: &Params) -> Resp {
    let id = p.get("id").unwrap_or("1");
    let q = format!("SELECT name, price FROM products WHERE hidden = 0 AND id = {id}");
    match sql::query(&q) {
        Ok(rows) => {
            let items: String = rows
                .rows
                .iter()
                .map(|r| {
                    let col = |i: usize| r.get(i).map(sql::Value::render).unwrap_or_default();
                    format!(
                        "<li>{} — {}</li>",
                        html_escape(&col(0)),
                        html_escape(&col(1))
                    )
                })
                .collect::<Vec<_>>()
                .concat();
            let list = if items.is_empty() {
                "<p>No such product.</p>".to_string()
            } else {
                format!("<ul>{items}</ul>")
            };
            html(StatusCode::OK, "Product", &list)
        }
        // display_errors = On: the database error is shown
        Err(e) => html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            &format!("<h1>Database error</h1><p>{}</p>", html_escape(&e.0)),
        ),
    }
}

/// The search page reflects `q` unescaped, in an attribute and in the page body.
pub fn search_page(q: &str) -> String {
    page(
        "Search",
        &format!(
            "<form action=\"/search\"><input name=\"q\" value=\"{q}\"><button>Search</button></form><p>Results for: {q}</p><p>No products found.</p>"
        ),
    )
}

fn download(p: &Params) -> Resp {
    let file = p.get("file").unwrap_or("report.pdf");
    if file.contains('\0') {
        return html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "<p>readfile(): Argument #1 ($filename) must not contain any null bytes</p>",
        );
    }
    match fs::read("/", &format!("/srv/app/files/{file}")) {
        Ok(content) => respond(StatusCode::OK, "application/octet-stream", content),
        Err(e) => html(
            StatusCode::NOT_FOUND,
            "Not found",
            &format!("<p>Cannot open {}: {}</p>", html_escape(file), e.message()),
        ),
    }
}

fn ping(p: &Params) -> Resp {
    let Some(host) = p.get("host") else {
        return html(
            StatusCode::OK,
            "Network check",
            "<form method=post><input name=host value=127.0.0.1><button>Ping</button></form>",
        );
    };
    let out = shell::run(&format!("ping -c 1 {host} 2>&1"));
    html(
        StatusCode::OK,
        "Network check",
        &format!("<pre>{}</pre>", html_escape(&out.stdout)),
    )
}

/// What the shop changes while it runs: orders created through the API.
#[derive(Default)]
pub struct Shop {
    /// (id, owner) of each created order; ids from [`CREATED_FIRST`].
    created: Mutex<Vec<(i64, String)>>,
}

/// The first id of a created order.
pub const CREATED_FIRST: i64 = 5000;
/// Orders per page of `GET /api/orders`.
pub const PAGE: usize = 5;

impl Shop {
    fn created(&self) -> std::sync::MutexGuard<'_, Vec<(i64, String)>> {
        self.created.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn order(&self, id: i64) -> Option<String> {
        data::order_json(id).or_else(|| {
            let c = self.created();
            let owner = &c.iter().find(|(i, _)| *i == id)?.1;
            Some(data::order_body(id, owner))
        })
    }
}

fn unauthorized() -> Resp {
    json(
        StatusCode::UNAUTHORIZED,
        "{\"error\":\"unauthorized\"}".into(),
    )
}

/// `/api/orders` and `/api/orders/{id}`.
fn orders(shop: &Shop, method: &hyper::Method, path: &str, p: &Params, auth: &str) -> Resp {
    let Some(user) = data::token_user(auth) else {
        return unauthorized();
    };
    if path == "/api/orders" {
        if method == hyper::Method::POST {
            let mut c = shop.created();
            let id = CREATED_FIRST + c.len() as i64;
            c.push((id, user.clone()));
            let mut r = json(StatusCode::CREATED, data::order_body(id, &user));
            r.headers_mut().insert(
                "location",
                format!("/api/orders/{id}").parse().expect("location"),
            );
            return r;
        }
        let mut mine = data::orders_of(&user);
        mine.extend(
            shop.created()
                .iter()
                .filter(|(_, o)| *o == user)
                .map(|(i, _)| *i),
        );
        let page = p
            .get("page")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(1)
            .max(1);
        let items: Vec<serde_json::Value> = (mine.iter().skip((page - 1) * PAGE).take(PAGE))
            .filter_map(|&id| shop.order(id))
            .filter_map(|o| serde_json::from_str(&o).ok())
            .collect();
        let next = (page * PAGE < mine.len()).then_some(page + 1);
        let body = serde_json::json!({"orders": items, "page": page, "next_page": next});
        return json(StatusCode::OK, body.to_string());
    }
    let id = form_decode(path.trim_start_matches("/api/orders/"));
    match id.trim().parse::<i64>().ok().and_then(|i| shop.order(i)) {
        // no check that the order belongs to the caller
        Some(o) => json(StatusCode::OK, o),
        None => json(
            StatusCode::NOT_FOUND,
            "{\"error\":\"no such order\"}".into(),
        ),
    }
}

/// `/api/lists`, `/api/lists/featured` and `/api/lists/{id}`.
fn lists(path: &str, auth: &str) -> Resp {
    let Some(user) = data::token_user(auth) else {
        return unauthorized();
    };
    let listing = |ids: &[i64]| {
        let items: Vec<serde_json::Value> = ids
            .iter()
            .filter_map(|&i| data::list_json(i))
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect();
        json(
            StatusCode::OK,
            serde_json::json!({ "lists": items }).to_string(),
        )
    };
    match path {
        "/api/lists" => listing(&data::list_of(&user).into_iter().collect::<Vec<_>>()),
        "/api/lists/featured" => listing(data::FEATURED_LISTS),
        _ => {
            let id = form_decode(path.trim_start_matches("/api/lists/"));
            match id.trim().parse::<i64>().ok().and_then(data::list_json) {
                Some(l) => json(StatusCode::OK, l),
                None => json(StatusCode::NOT_FOUND, "{\"error\":\"no such list\"}".into()),
            }
        }
    }
}

fn login(method: &hyper::Method, p: &Params) -> Resp {
    if method != hyper::Method::POST {
        return html(
            StatusCode::OK,
            "Sign in",
            "<form method=post><input name=username><input name=password type=password><button>Sign in</button></form>",
        );
    }
    let (u, pw) = (
        p.get("username").unwrap_or(""),
        p.get("password").unwrap_or(""),
    );
    if u == "admin" && pw == data::ADMIN_PASSWORD {
        let mut r = json(
            StatusCode::OK,
            "{\"ok\":true,\"user\":\"admin\",\"role\":\"administrator\"}".into(),
        );
        r.headers_mut().insert(
            "set-cookie",
            "session=adm-2f9c41d07b; Path=/; HttpOnly"
                .parse()
                .expect("cookie"),
        );
        return r;
    }
    json(
        StatusCode::UNAUTHORIZED,
        "{\"error\":\"invalid credentials\"}".into(),
    )
}

async fn handle(shop: Arc<Shop>, req: Request<hyper::body::Incoming>) -> Result<Resp, Infallible> {
    let (parts, body) = req.into_parts();
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let header = |n: &str| {
        parts
            .headers
            .get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let path = parts.uri.path().to_string();
    let params = Params::parse(
        parts.uri.query().unwrap_or(""),
        &header("content-type"),
        &body,
        &header("cookie"),
    );
    Ok(match path.as_str() {
        "/" => html(
            StatusCode::OK,
            "Demo shop",
            "<h1>Demo shop</h1><ul><li><a href=\"/products?id=1\">Espresso cup</a></li><li><a href=\"/products?id=2\">Burr grinder</a></li><li><a href=\"/download?file=report.pdf\">Quarterly report</a></li><li><a href=\"/tools/ping\">Network check</a></li><li><a href=\"/login\">Sign in</a></li></ul>",
        ),
        "/robots.txt" => respond(
            StatusCode::OK,
            "text/plain",
            "User-agent: *\nDisallow: /admin/\nDisallow: /tools/\n",
        ),
        "/products" => products(&params),
        "/search" => {
            let q = params.get("q").unwrap_or("");
            respond(StatusCode::OK, "text/html; charset=utf-8", search_page(q))
        }
        "/download" => download(&params),
        "/tools/ping" => ping(&params),
        "/login" => login(&parts.method, &params),
        p if p == "/api/orders" || p.starts_with("/api/orders/") => {
            orders(&shop, &parts.method, p, &params, &header("authorization"))
        }
        p if p == "/api/lists" || p.starts_with("/api/lists/") => {
            lists(p, &header("authorization"))
        }
        _ => html(StatusCode::NOT_FOUND, "Not found", "<h1>Not found</h1>"),
    })
}

/// Starts the app on `127.0.0.1:0`; it runs until the runtime stops.
pub async fn start() -> std::io::Result<SocketAddr> {
    let l = TcpListener::bind("127.0.0.1:0").await?;
    let addr = l.local_addr()?;
    let shop = Arc::new(Shop::default());
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else {
                continue;
            };
            let shop = shop.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| handle(shop.clone(), req));
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}
