//! Where an identifier comes from (header, cookie, query, form or JSON field), and reading
//! it from a request.

use hyper::http::request::Parts;

use super::AMBIENT_AUTH;
use super::body::Body;
use crate::util::form_decode;

/// Where an identifier comes from.
#[derive(Debug, Clone)]
pub(in crate::policy) enum Field {
    Header(String),
    Cookie(String),
    Query(String),
    Form(String),
    Json(Vec<String>),
}

impl Field {
    pub(in crate::policy) fn parse(spec: &str) -> Result<Self, String> {
        let (kind, name) = spec
            .split_once(':')
            .filter(|(_, n)| !n.is_empty())
            .ok_or_else(|| {
                format!("{spec:?}: expected header:, cookie:, query:, form: or json:")
            })?;
        Ok(match kind {
            "header" => Field::Header(name.to_ascii_lowercase()),
            "cookie" => Field::Cookie(name.to_string()),
            "query" => Field::Query(name.to_string()),
            "form" => Field::Form(name.to_string()),
            "json" => Field::Json(name.split('.').map(str::to_string).collect()),
            _ => return Err(format!("{spec:?}: unknown source {kind:?}")),
        })
    }

    /// The path of a body field: `[name]` for `form:`, the segments for `json:`.
    pub(in crate::policy) fn body_path(&self) -> Option<&[String]> {
        match self {
            Field::Form(f) => Some(std::slice::from_ref(f)),
            Field::Json(path) => Some(path),
            _ => None,
        }
    }

    /// The value of a credential identifier (`header:` or `cookie:`), and whether a
    /// browser attaches it by itself to any request to the site, also to one a third party
    /// makes it send (`true`: a cookie, or `Authorization` with cached Basic, Digest,
    /// Negotiate or NTLM credentials; `false`: a bearer token, an API key header). `None`
    /// for query, form and JSON identifiers, in which a client can name anyone's account.
    pub(in crate::policy) fn credential(&self, parts: &Parts) -> Option<(String, bool)> {
        let ambient = |v: &str| match self {
            Field::Cookie(_) => true,
            Field::Header(h) if h == "cookie" => true,
            Field::Header(h) if h == "authorization" || h == "proxy-authorization" => {
                let scheme = v.split_ascii_whitespace().next().unwrap_or("");
                AMBIENT_AUTH.iter().any(|s| scheme.eq_ignore_ascii_case(s))
            }
            _ => false,
        };
        match self {
            Field::Header(_) | Field::Cookie(_) => {
                let v = self.extract(parts, &Body::new(&[], parts, Vec::new()))?;
                let ambient = ambient(&v);
                Some((v, ambient))
            }
            Field::Query(_) | Field::Form(_) | Field::Json(_) => None,
        }
    }

    pub(in crate::policy) fn extract(&self, parts: &Parts, body: &Body<'_>) -> Option<String> {
        let v = match self {
            Field::Header(h) => parts.headers.get(h)?.to_str().ok()?.to_string(),
            Field::Cookie(c) => parts
                .headers
                .get_all("cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(';'))
                .find_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    (k.trim() == c).then(|| v.trim().to_string())
                })?,
            Field::Query(q) => form_value(parts.uri.query()?, q)?,
            Field::Form(_) | Field::Json(_) => body.get(self.body_path()?)?.to_string(),
        };
        let v = v.trim().to_string();
        (!v.is_empty()).then_some(v)
    }
}

fn form_value(s: &str, name: &str) -> Option<String> {
    s.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (form_decode(k) == name).then(|| form_decode(v))
    })
}
