//! `[authz]`: decisions without forwarding, for a proxy in front that asks first: nginx's
//! `auth_request` or Envoy's `ext_authz` (HTTP service). The asking proxy sends the
//! original request's method and target (`X-Original-Method`, `X-Original-URI`, as nginx
//! is told to; without them, the request's own, minus `path_prefix`, as Envoy sends it)
//! and its headers; the gateway judges it like any request and answers:
//!
//! - allow (and delay, after the delay): 200, with `X-Pattern-Guard-Request-Id`,
//!   `-Bot-Score`, `-Risk` and `-Action` for the proxy to pass on;
//! - challenge: `challenge_status` (401: nginx maps it with `error_page 401 = …`);
//! - block: `block_status` (403).
//!
//! Detect mode always answers 200 and logs. No body is inspected (an `auth_request`
//! subrequest has none) and no answer of the application is seen, so the response-side
//! checks don't run and the behavioural engine learns no outcomes.

use hyper::header::{HeaderName, HeaderValue};
use hyper::http::uri::PathAndQuery;
use hyper::{Request, Response, StatusCode, Uri};

use super::Body;
use super::responses::respond;
use crate::config::AuthzConfig;
use pattern_guard::Assessment;

/// Marks a request as an authz check (in its extensions).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Check;

const ORIGINAL_URI: &str = "x-original-uri";
const ORIGINAL_METHOD: &str = "x-original-method";

/// Turns a check into the request it asks about, or the 400 to answer.
pub(crate) fn rewrite<B>(
    cfg: &AuthzConfig,
    req: &mut Request<B>,
) -> Result<(), Box<Response<Body>>> {
    let bad = |why: &str| {
        Err(Box::new(respond(
            StatusCode::BAD_REQUEST,
            "text/plain",
            format!("authz: {why}"),
        )))
    };
    let target = match req.headers().get(ORIGINAL_URI) {
        Some(v) => match v.to_str() {
            Ok(t) => t.to_string(),
            Err(_) => return bad("X-Original-URI is not text"),
        },
        None => {
            let pq = req.uri().path_and_query().map_or("/", PathAndQuery::as_str);
            let rest = pq.strip_prefix(cfg.path_prefix.as_str()).unwrap_or(pq);
            if rest.starts_with('/') {
                rest.to_string()
            } else {
                format!("/{rest}")
            }
        }
    };
    let Ok(pq) = target.parse::<PathAndQuery>() else {
        return bad("the original target is not a path");
    };
    let mut parts = Uri::builder().path_and_query(pq);
    if let Some(a) = req.uri().authority() {
        parts = parts.authority(a.clone());
    }
    if let Some(s) = req.uri().scheme() {
        parts = parts.scheme(s.clone());
    }
    let Ok(uri) = parts.build() else {
        return bad("the original target is not a path");
    };
    if let Some(m) = req.headers().get(ORIGINAL_METHOD) {
        match m.to_str().ok().and_then(|m| m.parse().ok()) {
            Some(m) => *req.method_mut() = m,
            None => return bad("X-Original-Method is not a method"),
        }
    }
    *req.uri_mut() = uri;
    req.headers_mut().remove(ORIGINAL_URI);
    req.headers_mut().remove(ORIGINAL_METHOD);
    req.extensions_mut().insert(Check);
    Ok(())
}

/// The status a decision answers with.
pub(crate) fn status(cfg: &AuthzConfig, enforce: bool, action: super::Action) -> u16 {
    match (enforce, action) {
        (true, super::Action::Block) => cfg.block_status,
        (true, super::Action::Challenge) => cfg.challenge_status,
        _ => 200,
    }
}

/// The answer to a check.
pub(crate) fn answer(
    status: u16,
    id: &str,
    assessment: &Assessment,
    action: super::Action,
) -> Response<Body> {
    let mut r = respond(
        StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN),
        "text/plain",
        "",
    );
    let h = r.headers_mut();
    let mut set = |name: &'static str, v: String| {
        if let Ok(v) = HeaderValue::from_str(&v) {
            h.insert(HeaderName::from_static(name), v);
        }
    };
    set("x-pattern-guard-request-id", id.to_string());
    set("x-pattern-guard-action", action.as_str().to_string());
    set(
        "x-pattern-guard-bot-score",
        assessment.bot_score.to_string(),
    );
    set("x-pattern-guard-risk", format!("{:.3}", assessment.risk));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(prefix: &str) -> AuthzConfig {
        let c = crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n[authz]\nenabled = true\npath_prefix = \"{prefix}\"\n"
        ))
        .unwrap();
        c.authz
    }

    #[test]
    fn rewrites_nginx_and_envoy_checks() {
        // nginx: the original in headers
        let mut r = Request::builder()
            .uri("/authz")
            .header("x-original-uri", "/search?q=1")
            .header("x-original-method", "POST")
            .body(())
            .unwrap();
        rewrite(&cfg(""), &mut r).unwrap();
        assert_eq!(
            (r.method().as_str(), r.uri().to_string().as_str()),
            ("POST", "/search?q=1")
        );
        assert!(r.headers().get("x-original-uri").is_none());
        assert!(r.extensions().get::<Check>().is_some());
        // Envoy: the original path after the prefix, the original method
        let mut r = Request::builder()
            .method("DELETE")
            .uri("/ext_authz/api/orders/7?x=1")
            .body(())
            .unwrap();
        rewrite(&cfg("/ext_authz"), &mut r).unwrap();
        assert_eq!(
            (r.method().as_str(), r.uri().to_string().as_str()),
            ("DELETE", "/api/orders/7?x=1")
        );
        // nonsense is refused
        let mut r = Request::builder()
            .uri("/authz")
            .header("x-original-uri", "not a path")
            .body(())
            .unwrap();
        assert!(rewrite(&cfg(""), &mut r).is_err());
    }
}
