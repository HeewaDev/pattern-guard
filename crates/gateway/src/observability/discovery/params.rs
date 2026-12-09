//! What a request carries: its route template, its parameters (named, typed, never
//! valued) and its credentials.

use std::borrow::Cow;

use hyper::header::HeaderMap;
use hyper::http::request::Parts;

use super::infer::{infer_json, infer_text, is_date, is_datetime, is_email, is_uuid};
use crate::observability::inventory::{ValueType, auth};
use crate::observability::jsonwalk::{self, Limits};
use crate::observability::template;
use crate::util::{form_decode, header_str};

/// Most parameters read from one request.
pub(super) const MAX_REQUEST_PARAMS: usize = 64;
/// Values longer than this are typed `string` without a closer look.
pub(super) const MAX_TYPED_VALUE: usize = 256;
/// Request JSON bodies are read this deep (deeper containers are typed, not entered);
/// keys that are values become placeholders (see [`name_part`]): a map keyed by ids,
/// e-mail addresses or dates is one field, and never names a value.
const BODY_LIMITS: Limits = Limits {
    depth: 4,
    nodes: 512,
    key_bytes: 64,
    keys: name_part,
};

/// The discovery template of a path (a request target; the query is dropped): the
/// engine's route template
/// (`pattern_guard::normalize`: numbers, UUIDs, hex and tokens become `{n}`, `{uuid}`,
/// `{hex}`, `{token}`), except that API version segments (`v1`, `V2`, `v10`) are kept,
/// so `/api/v1/…` and `/api/v2/…` stay apart, e-mail addresses (also with `%40`) become
/// `{email}`, and segments that look generated (`V1StGXR8_Z5jdHi6B-myT`, `9DbyByTvJ0`,
/// see [`template::generated`] and [`template::short_token`]) become `{token}`, so a
/// route never names one. The query string is dropped. The inventory also templates
/// documented requests from their operation and collapses literal segments by their number
/// ([`template::Collapse`], see `Inventory::prepare`).
pub fn template(path_and_query: &str) -> String {
    let path = path_and_query.split(['?', '#']).next().unwrap_or("");
    let t = pattern_guard::normalize::normalize_path(path).template;
    let email = |s: &str| {
        (s.contains('@') && is_email(s)) || (s.contains("%40") && is_email(&s.replace("%40", "@")))
    };
    let token = |s: &str| template::generated(s) || template::short_token(s);
    if !path
        .split('/')
        .any(|s| template::is_version(s) || email(s) || token(s))
    {
        return t;
    }
    path.split('/')
        .zip(t.split('/'))
        .map(|(raw, tm)| {
            if template::is_version(raw) {
                raw
            } else if email(raw) {
                "{email}"
            } else if token(raw) {
                "{token}"
            } else {
                tm
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// A key or name part that is a value (a number, UUID, e-mail address, date, hex string,
/// generated token or short id) as its placeholder (`{n}`, `{uuid}`, `{email}`, `{date}`,
/// `{hex}`, `{token}`, `{id}`), else itself.
pub(super) fn name_part(k: &str) -> Cow<'_, str> {
    if template::short_token(k) {
        return "{token}".into();
    }
    if !k.bytes().any(|b| b.is_ascii_digit() || b == b'@') {
        return k.into();
    }
    let placeholder = if k.len() <= 19 && k.bytes().all(|b| b.is_ascii_digit()) {
        "{n}"
    } else if is_uuid(k) {
        "{uuid}"
    } else if is_email(k) {
        "{email}"
    } else if is_date(k) || is_datetime(k) {
        "{date}"
    } else if k.len() >= 16 && k.bytes().all(|b| b.is_ascii_hexdigit()) {
        "{hex}"
    } else if (k.len() >= 24 && k.bytes().any(|b| b.is_ascii_digit())) || template::generated(k) {
        "{token}"
    } else if template::short_id(k) {
        "{id}"
    } else {
        return k.into();
    };
    placeholder.into()
}

/// A query or form name with its values replaced: numeric indexes become `[]`
/// (`items[0][sku]` → `items[][sku]`), other value-like parts their placeholder
/// (`filter[2024-01-31]` → `filter[{date}]`).
pub(super) fn field_name(name: &str) -> Cow<'_, str> {
    if !name.bytes().any(|b| b.is_ascii_digit() || b == b'@') {
        return name.into();
    }
    let (head, mut rest) = name.split_at(name.find('[').unwrap_or(name.len()));
    let mut out = name_part(head).into_owned();
    while let Some(open) = rest.strip_prefix('[') {
        let Some(close) = open.find(']') else {
            break;
        };
        let inner = &open[..close];
        if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
            out.push_str("[]");
        } else {
            out.push('[');
            out.push_str(&name_part(inner));
            out.push(']');
        }
        rest = &open[close + 1..];
    }
    out.push_str(rest);
    out.into()
}

/// Parameters that aren't part of an API: campaign and click trackers, cache busters.
fn ignored(name: &str) -> bool {
    name.starts_with("utm_")
        || matches!(
            name,
            "_" | "fbclid" | "gclid" | "dclid" | "msclkid" | "yclid" | "mc_cid" | "mc_eid"
        )
}

fn usable_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && !name.chars().any(char::is_control)
}

/// The parameters of a request with their types: query parameters (`query:<name>`),
/// URL-encoded and multipart form fields (`form:<name>`) and JSON body fields
/// (`json:<path>`), at most `MAX_REQUEST_PARAMS`, each key once. `body` is cut to
/// `body_cap` bytes; a cut JSON body still yields the fields before the cut.
pub fn request_params(parts: &Parts, body: &[u8], body_cap: usize) -> Vec<(String, ValueType)> {
    let mut out: Vec<(String, ValueType)> = Vec::new();
    let add = |out: &mut Vec<(String, ValueType)>, key: String, t: ValueType| {
        if out.len() < MAX_REQUEST_PARAMS && !out.iter().any(|(k, _)| *k == key) {
            out.push((key, t));
        }
    };
    if let Some(q) = parts.uri.query() {
        for pair in q
            .split('&')
            .filter(|p| !p.is_empty())
            .take(MAX_REQUEST_PARAMS)
        {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let name = form_decode(k);
            if !usable_name(&name) || ignored(&name) {
                continue;
            }
            let t = infer_text(&form_decode(v)).unwrap_or(ValueType::String);
            add(&mut out, format!("query:{}", field_name(&name)), t);
        }
    }
    let body = &body[..body.len().min(body_cap)];
    if body.is_empty() {
        return out;
    }
    let ct = header_str(&parts.headers, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let first = body.iter().find(|b| !b.is_ascii_whitespace()).copied();
    if ct.contains("json") || (ct.is_empty() && matches!(first, Some(b'{' | b'['))) {
        jsonwalk::walk(body, BODY_LIMITS, |path, v| {
            if !path.is_empty() && path.len() <= 120 && !path.chars().any(char::is_control) {
                add(&mut out, format!("json:{path}"), infer_json(v));
            }
            out.len() < MAX_REQUEST_PARAMS
        });
    } else if ct.starts_with("application/x-www-form-urlencoded")
        || ct.starts_with("multipart/form-data")
    {
        let ctype = header_str(&parts.headers, "content-type").unwrap_or("");
        for (name, value) in pattern_guard::waf::form_fields(body, ctype)
            .into_iter()
            .take(MAX_REQUEST_PARAMS)
        {
            if usable_name(&name) {
                let t = infer_text(&value).unwrap_or(ValueType::String);
                add(&mut out, format!("form:{}", field_name(&name)), t);
            }
        }
    }
    out
}

/// The kinds of credentials a request carries (see [`auth`]); 0 for none.
pub fn auth_flags(h: &HeaderMap) -> u8 {
    let mut f = 0;
    if let Some(a) = h.get("authorization") {
        let scheme = a
            .as_bytes()
            .split(|b| *b == b' ')
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        f |= match scheme.as_slice() {
            b"bearer" => auth::BEARER,
            b"basic" => auth::BASIC,
            b"digest" => auth::DIGEST,
            _ => auth::OTHER,
        };
    }
    for (name, flag) in [
        ("x-api-key", auth::X_API_KEY),
        ("api-key", auth::API_KEY),
        ("x-auth-token", auth::X_AUTH_TOKEN),
    ] {
        if h.contains_key(name) {
            f |= flag;
        }
    }
    f
}
