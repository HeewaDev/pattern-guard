//! Admin server on `admin_listen`: `/metrics`, `/healthz`, `/summary`, `/events`,
//! `/inventory`, `/inventory/openapi.json`, `/bans`, `POST /bans/unban`, and the web UI
//! at `/ui` (static files built into the binary; it reads the endpoints above).
//!
//! `[admin]` (see [`auth`]) sets a bearer token for all of it but `/healthz` and the UI's
//! files, and refuses cross-site and DNS-rebinding browser requests in any case. Keep the
//! port on loopback or a private network anyway. It stops with the gateway's graceful
//! shutdown.

pub mod auth;

use std::sync::Arc;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

use crate::ipnet::Cidr;
use crate::observability::discovery;
use crate::policy;
use crate::proxy;
use crate::shutdown::{self, Token};
use crate::state::State;

fn bans_json(state: &State) -> String {
    let now = std::time::Instant::now();
    let items: Vec<_> = state
        .learned
        .intel
        .list(policy::bans::SOURCE)
        .into_iter()
        .map(|(ip, e)| {
            serde_json::json!({
                "ip": ip,
                "reason": e.reason,
                "expires_in_secs": e.expires.map(|x| x.saturating_duration_since(now).as_secs()),
            })
        })
        .collect();
    serde_json::json!({ "bans": items }).to_string()
}

/// `/summary`: what the UI shows in its header.
fn summary_json(state: &State) -> String {
    let c = state.compiled();
    let cfg = &c.cfg;
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": match cfg.mode { crate::config::Mode::Detect => "detect", crate::config::Mode::Prevent => "prevent" },
        "listen": cfg.listen.to_string(),
        "upstream": cfg.upstream,
        "uptime_secs": state.runtime.started.elapsed().as_secs(),
        "model": state.learned.guard.model().description,
        "admin_token": c.admin.has_token(),
        "decision_log": cfg.log.decisions.is_some(),
        "features": {
            "tls": cfg.tls.enabled,
            "authz": cfg.authz.enabled,
            "waf": cfg.waf.enabled,
            "waf_paranoia": cfg.waf.paranoia,
            "crowdsec": cfg.crowdsec.enabled,
            "crowdsec_push": cfg.crowdsec.enabled && cfg.crowdsec.push,
            "exploit_detection": cfg.exploit_detection.enabled,
            "sessions": cfg.sessions.enabled,
            "websocket": cfg.websocket.enabled,
            "persistence": cfg.persistence.path.is_some(),
            "verified_bots": cfg.verified_bots.enabled,
            "geo": c.geo_db.is_some(),
        },
    })
    .to_string()
}

/// `/analytics?range=…`: (range, step) in seconds; 24 hours by default.
fn analytics_range(query: &str) -> Option<(u64, u64)> {
    let r = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("range="))
        .unwrap_or("24h");
    Some(match r {
        "30m" => (1800, 60),
        "1h" => (3600, 60),
        "6h" => (6 * 3600, 300),
        "24h" => (86_400, 900),
        "7d" => (7 * 86_400, 3600),
        _ => return None,
    })
}

fn query_usize(query: &str, key: &str) -> Option<usize> {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
}

/// The UI's files (content type, body): the build of `ui/` (React, `npm run build`),
/// committed so that building the gateway needs no Node.
fn ui_file(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/ui" | "/ui/" | "/ui/index.html" => Some((
            "text/html; charset=utf-8",
            include_str!("ui/dist/index.html"),
        )),
        "/ui/app.js" => Some((
            "text/javascript; charset=utf-8",
            include_str!("ui/dist/app.js"),
        )),
        "/ui/app.css" => Some(("text/css; charset=utf-8", include_str!("ui/dist/app.css"))),
        "/ui/favicon.svg" => Some(("image/svg+xml", include_str!("ui/dist/favicon.svg"))),
        _ => None,
    }
}

/// The UI runs its own script only and talks only to this port. Styles may also be
/// inline: its dialogs lock the page's scroll with a `<style>` element they add.
const UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn unban(state: &State, query: &str) -> (&'static str, String, StatusCode) {
    let ip = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("ip="))
        .and_then(Cidr::parse);
    match ip {
        Some(c) => {
            state.learned.intel.remove(c, policy::bans::SOURCE);
            // and the subnet, fingerprint and account marks its decoy touches left
            state.learned.decoy_marks.forget(&c);
            (
                "application/json",
                serde_json::json!({ "unbanned": c.to_string() }).to_string(),
                StatusCode::OK,
            )
        }
        None => (
            "text/plain",
            "missing or invalid ?ip=".to_string(),
            StatusCode::BAD_REQUEST,
        ),
    }
}

pub(crate) async fn serve_admin(state: Arc<State>, listener: TcpListener, mut token: Token) {
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            _ = token.draining() => return,
        };
        let Ok((stream, _)) = accepted else {
            continue;
        };
        let st = state.clone();
        let conn_token = token.child();
        tokio::spawn(async move {
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let st = st.clone();
                async move {
                    let path = req.uri().path();
                    let c = st.compiled();
                    // `/healthz` for load balancers; the UI's files hold no data
                    let open = path == "/healthz"
                        || ui_file(path).is_some()
                        || path == "/"
                        || path == "/favicon.ico"
                        || (path == "/metrics" && c.admin.metrics_public);
                    if path != "/healthz" {
                        if let Err(refused) = c.admin.check(req.headers(), !open) {
                            return Ok(refusal(refused));
                        }
                    }
                    if path == "/" {
                        let mut r = Response::new(proxy::full(String::new()));
                        *r.status_mut() = StatusCode::SEE_OTHER;
                        r.headers_mut()
                            .insert(hyper::header::LOCATION, "/ui/".parse().unwrap());
                        return Ok(r);
                    }
                    if path == "/favicon.ico" {
                        let mut r = Response::new(proxy::full(String::new()));
                        *r.status_mut() = StatusCode::NOT_FOUND;
                        set_headers(&mut r, "text/plain");
                        return Ok(r);
                    }
                    if let Some((ct, body)) = ui_file(path) {
                        let mut r = Response::new(proxy::full(body.to_string()));
                        set_headers(&mut r, ct);
                        r.headers_mut().insert(
                            hyper::header::CONTENT_SECURITY_POLICY,
                            UI_CSP.parse().unwrap(),
                        );
                        return Ok(r);
                    }
                    let query = req.uri().query().unwrap_or("");
                    let (ct, body, status) = match path {
                        "/summary" => ("application/json", summary_json(&st), StatusCode::OK),
                        "/analytics" => match analytics_range(query) {
                            Some((range, step)) => (
                                "application/json",
                                st.runtime
                                    .analytics
                                    .json(crate::util::now_secs(), range, step)
                                    .to_string(),
                                StatusCode::OK,
                            ),
                            None => (
                                "text/plain",
                                "range: 30m, 1h, 6h, 24h or 7d".to_string(),
                                StatusCode::BAD_REQUEST,
                            ),
                        },
                        "/events" => (
                            "application/json",
                            st.runtime
                                .recent
                                .json(query_usize(query, "limit").unwrap_or(100)),
                            StatusCode::OK,
                        ),
                        "/bans" => ("application/json", bans_json(&st), StatusCode::OK),
                        "/bans/unban" if req.method() == hyper::Method::POST => unban(&st, query),
                        "/bans/unban" => (
                            "text/plain",
                            "use POST /bans/unban?ip=<address>".to_string(),
                            StatusCode::METHOD_NOT_ALLOWED,
                        ),
                        "/metrics" => (
                            "text/plain; version=0.0.4",
                            st.runtime.metrics.render_with(
                                st.learned.intel.len(),
                                (
                                    st.learned.bola.users(),
                                    st.learned
                                        .bola
                                        .learned_ids
                                        .load(std::sync::atomic::Ordering::Relaxed),
                                    st.learned
                                        .bola
                                        .unread
                                        .load(std::sync::atomic::Ordering::Relaxed),
                                ),
                            ),
                            StatusCode::OK,
                        ),
                        "/healthz" => ("text/plain", "ok".to_string(), StatusCode::OK),
                        "/inventory" => (
                            "application/json",
                            discovery::inventory_json(&st),
                            StatusCode::OK,
                        ),
                        "/inventory/openapi.json" => (
                            "application/json",
                            discovery::draft_openapi(&st),
                            StatusCode::OK,
                        ),
                        _ => ("text/plain", "not found".to_string(), StatusCode::NOT_FOUND),
                    };
                    let mut r = Response::new(proxy::full(body));
                    *r.status_mut() = status;
                    set_headers(&mut r, ct);
                    Ok::<_, std::convert::Infallible>(r)
                }
            });
            let conn = http1::Builder::new().serve_connection(TokioIo::new(stream), svc);
            shutdown::serve_conn(conn, conn_token, |c| c.graceful_shutdown()).await;
        });
    }
}

/// Content type, and what keeps admin answers out of caches, frames and sniffing.
fn set_headers(r: &mut Response<proxy::Body>, ct: &str) {
    let h = r.headers_mut();
    h.insert(hyper::header::CONTENT_TYPE, ct.parse().unwrap());
    h.insert(hyper::header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(
        hyper::header::X_CONTENT_TYPE_OPTIONS,
        "nosniff".parse().unwrap(),
    );
    h.insert(hyper::header::X_FRAME_OPTIONS, "DENY".parse().unwrap());
    h.insert(
        hyper::header::REFERRER_POLICY,
        "no-referrer".parse().unwrap(),
    );
}

fn refusal(refused: auth::Refused) -> Response<proxy::Body> {
    let (status, text) = match refused {
        auth::Refused::Unauthorised => (StatusCode::UNAUTHORIZED, "admin token required"),
        auth::Refused::Forbidden(why) => (StatusCode::FORBIDDEN, why),
    };
    let mut r = Response::new(proxy::full(text.to_string()));
    *r.status_mut() = status;
    set_headers(&mut r, "text/plain");
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(
            hyper::header::WWW_AUTHENTICATE,
            "Bearer realm=\"pattern-guard-admin\"".parse().unwrap(),
        );
    }
    r
}
