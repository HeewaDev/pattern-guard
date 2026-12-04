//! What the gateway does with a request the benchmark client sent: hyper's HTTP/1.1
//! parser, the body reader, `[protocol]`, then the WAF through the gateway's own
//! `proxy::payload` functions (the ones `proxy::handle` calls).

use hyper::header::{HeaderName, HeaderValue};
use hyper::http::request::Parts;
use pattern_guard::waf::{Finding, Inspector, ValueView};
use pattern_guard_gateway::proxy::payload;
use pattern_guard_gateway::state::Compiled;

use crate::client::{Wire, is_token};

/// hyper 1's limits for a request head (`DEFAULT_MAX_BUFFER_SIZE`, `DEFAULT_MAX_HEADERS`,
/// `MAX_URI_LEN`).
const MAX_HEAD_BYTES: usize = 8192 + 4096 * 100;
const MAX_HEADERS: usize = 100;
const MAX_URI_BYTES: usize = u16::MAX as usize - 1;

/// What happened to a request the client sent.
pub enum Outcome {
    /// The gateway waits for a body that never comes: the client gives up (status 0).
    NoAnswer(&'static str),
    /// Answered with a status other than 403 before the WAF decided (the project counts it
    /// as passed): hyper's parser, the body reader, `[protocol]`.
    Refused(u16, String),
    /// Through the WAF: its findings (at least `log_score`, in order) and whether it blocks
    /// (a 403).
    Inspected {
        findings: Vec<Finding>,
        blocked: bool,
    },
}

/// The request as hyper hands it to the gateway, or hyper's refusal.
pub fn parse(w: &Wire) -> Result<Parts, (u16, &'static str)> {
    let head: usize = w.method.len()
        + w.target.len()
        + 12
        + (w.headers.iter())
            .map(|(k, v)| k.len() + v.len() + 4)
            .sum::<usize>()
        + 2;
    if head > MAX_HEAD_BYTES {
        return Err((431, "hyper: request head over 408 KiB"));
    }
    let mut parts = hyper::Request::new(()).into_parts().0;
    for (k, v) in &w.headers {
        // httparse: a token name, a value of tabs and visible or 8-bit bytes (trailing
        // white space trimmed)
        if k.is_empty() || !k.bytes().all(is_token) {
            return Err((400, "hyper: invalid header name"));
        }
        let end = v
            .iter()
            .rposition(|b| *b != b' ' && *b != b'\t')
            .map_or(0, |i| i + 1);
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes()),
            HeaderValue::from_bytes(&v[..end]),
        ) else {
            return Err((400, "hyper: invalid header"));
        };
        parts.headers.append(name, value);
    }
    if w.headers.len() > MAX_HEADERS {
        return Err((431, "hyper: over 100 header fields"));
    }
    if w.target.len() > MAX_URI_BYTES {
        return Err((414, "hyper: request target over 65 534 bytes"));
    }
    parts.uri = (w.target.parse()).map_err(|_| (400, "hyper: invalid request target"))?;
    parts.method = (w.method.parse()).map_err(|_| (400, "hyper: invalid method"))?;
    Ok(parts)
}

/// hyper's reading of a `Content-Length` value (comma-separated copies must agree).
fn content_length(v: &HeaderValue) -> Option<u64> {
    let mut n = None;
    for part in v.to_str().ok()?.split(',') {
        let p = part.trim();
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let x: u64 = p.parse().ok()?;
        if n.is_some_and(|m| m != x) {
            return None;
        }
        n = Some(x);
    }
    n
}

/// The gateway's decision on `w` under `c`, as far as `[protocol]` and the WAF make it.
/// `observe`: as for `payload::inspect_waf` (`--show` reads the values through it).
pub fn judge(
    c: &Compiled,
    waf: &Inspector,
    w: &Wire,
    observe: Option<&mut dyn FnMut(&ValueView<'_>)>,
) -> Outcome {
    let parts = match parse(w) {
        Ok(p) => p,
        Err((status, why)) => return Outcome::Refused(status, why.to_string()),
    };
    // the body: hyper reads what Content-Length announces; the gateway refuses more than
    // `max_body_bytes` before reading it (413), and waits for a body that doesn't come
    if let Some(v) = parts.headers.get(hyper::header::CONTENT_LENGTH) {
        let Some(n) = content_length(v) else {
            return Outcome::Refused(400, "hyper: invalid Content-Length".into());
        };
        if n > c.cfg.max_body_bytes as u64 {
            return Outcome::Refused(413, "body over max_body_bytes".into());
        }
        if n > w.body.len() as u64 {
            return Outcome::NoAnswer("Content-Length without its body (the gateway waits)");
        }
    }
    if let Some(v) = c.protocol.check(&parts) {
        // `[protocol]` is raised first: it keeps the attribution and its status
        let reason = crate::tally::digits_as_n(&v.reason);
        return Outcome::Refused(v.status.as_u16(), format!("[protocol] {reason}"));
    }
    let path_q = (parts.uri.path_and_query()).map_or("/", |p| p.as_str());
    let findings = if c.cfg.waf.enabled && payload::inspected(c, parts.uri.path(), false) {
        payload::inspect_waf(c, waf, &parts, path_q, &w.body, observe).findings
    } else {
        Vec::new()
    };
    let blocked = payload::waf_block(c, &findings).is_some();
    Outcome::Inspected { findings, blocked }
}

/// The strongest finding as `causes.py` reads it from the decision log: the first of
/// equal scores. (The gateway's own reason names the last; only ties differ.)
pub fn strongest(findings: &[Finding]) -> Option<&Finding> {
    let mut top: Option<&Finding> = None;
    for f in findings {
        if top.is_none_or(|t| f.score > t.score) {
            top = Some(f);
        }
    }
    top
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Record, Text, send};

    fn compiled() -> Compiled {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../eval/openappsec/gateway.toml"
        );
        let cfg = pattern_guard_gateway::config::GatewayConfig::load(path).unwrap();
        Compiled::compile(cfg).unwrap()
    }

    fn wire(method: &str, url: &str, headers: &[(&str, &str)], data: &str) -> Wire {
        let t = |s: &str| Text(s.as_bytes().to_vec());
        send(&Record {
            method: t(method),
            url: t(url),
            headers: headers.iter().map(|(k, v)| (t(k), Some(t(v)))).collect(),
            data: Some(t(data)),
        })
        .unwrap()
    }

    #[test]
    fn hyper_the_body_reader_protocol_and_the_waf_decide_in_turn() {
        let (c, waf) = (compiled(), Inspector::new());
        let judge = |w: &Wire| judge(&c, &waf, w, None);
        let refused = |w: &Wire| match judge(w) {
            Outcome::Refused(s, why) => Some((s, why)),
            _ => None,
        };
        // a benign request passes, with nothing found
        let ok = wire(
            "GET",
            "/search?q=O'Brien",
            &[("Referer", "https://shop.example/")],
            "",
        );
        assert!(matches!(
            judge(&ok),
            Outcome::Inspected { blocked: false, .. }
        ));
        // an attack in the query is blocked
        let attack = wire("GET", "/search?q=' OR '1'='1' --", &[], "");
        assert!(matches!(
            judge(&attack),
            Outcome::Inspected { blocked: true, .. }
        ));
        // the session-id check sees the gateway's Host, not the recorded site's
        let sid = wire(
            "GET",
            "/p?sessionid=abc",
            &[
                ("Host", "shop.example"),
                ("Referer", "https://shop.example/"),
            ],
            "",
        );
        let Outcome::Inspected { findings, blocked } = judge(&sid) else {
            panic!("inspected");
        };
        assert!(blocked);
        assert_eq!(
            strongest(&findings).unwrap().indicators,
            ["session_id_parameter_foreign_referer"]
        );
        // a recorded Content-Length without its body: no answer
        let hang = wire("POST", "/form", &[("Content-Length", "12")], "");
        assert!(matches!(judge(&hang), Outcome::NoAnswer(_)));
        // a Content-Length over max_body_bytes: refused before reading
        let big = wire("POST", "/up", &[("Content-Length", "99999999")], "");
        assert_eq!(refused(&big).unwrap().0, 413);
        // [protocol]: a target over 8 KiB, a NUL byte
        let long = wire("GET", &format!("/{}", "a".repeat(9000)), &[], "");
        assert_eq!(refused(&long).unwrap().0, 414);
        let nul = wire("GET", "/a%00b", &[], "");
        assert_eq!(
            refused(&nul).unwrap(),
            (400, "[protocol] NUL byte in request target".into())
        );
        // hyper: a header name that isn't a token, a control byte in a value
        assert_eq!(
            refused(&wire("GET", "/", &[("Bad Name", "v")], ""))
                .unwrap()
                .0,
            400
        );
        assert_eq!(
            refused(&wire("GET", "/", &[("X-Ctl", "a\u{1}b")], ""))
                .unwrap()
                .0,
            400
        );
        let huge = wire("GET", &format!("/{}", "a".repeat(70_000)), &[], "");
        assert_eq!(refused(&huge).unwrap().0, 414);
        assert!(refused(&huge).unwrap().1.starts_with("hyper"));
    }
}
