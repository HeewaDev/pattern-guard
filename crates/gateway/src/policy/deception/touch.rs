//! What counts as a touch of a decoy: its routes, the key as a whole value (headers,
//! target, form, JSON), a filled honeypot field.

use std::cell::Cell;
use std::fmt;

use hyper::http::request::Parts;
use pattern_guard::waf::{body_text, form_fields};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::decoys::{DecoyKind, Decoys};
use crate::policy::fields::{AMBIENT_AUTH, Body, Field};
use crate::policy::path::PathView;
use crate::util::{form_decode, header_str};

impl Decoys {
    /// Which decoy this request touches, if any. Names in `excluded`
    /// (`waf.exclude_params`) are not looked at for the key or the field. `payload`:
    /// whether the target and the body are inspected; not when `waf.exclude_paths` or a
    /// `skip_waf` rule exempts the request (their echoes of a page are what operators
    /// exempt). The decoy routes and the key in a request header count either way.
    pub fn touched(
        &self,
        parts: &Parts,
        body: &[u8],
        payload: bool,
        excluded: &[String],
    ) -> Option<Touch> {
        let touch = |kind| {
            Some(Touch {
                kind,
                in_header: false,
            })
        };
        let path = PathView::new(parts.uri.path());
        if path.protects_route(&self.link) {
            return touch(DecoyKind::Link);
        }
        if path.protects_route(&self.endpoint) {
            return touch(DecoyKind::Endpoint);
        }
        if self.robots.iter().any(|r| path.protects_route(r)) {
            return touch(DecoyKind::Robots);
        }
        let skip = |name: &str| excluded.iter().any(|x| x.eq_ignore_ascii_case(name));
        if let Some(deliberate) = self.key_in_headers(parts, &skip) {
            return Some(Touch {
                kind: DecoyKind::Key,
                in_header: deliberate,
            });
        }
        if !payload {
            return None;
        }
        if self.key_in_target(parts, &skip) || self.body_carries(parts, body, &skip) {
            return touch(DecoyKind::Key);
        }
        // A form builder that fills every field fills this one; a browser never sends it.
        let target = parts.uri.path_and_query().map_or("", |p| p.as_str());
        if !skip(&self.field)
            && (self.field_re.is_match(target.as_bytes()) || self.field_re.is_match(body))
        {
            let form = Field::Form(self.field.clone());
            let query = Field::Query(self.field.clone());
            let b = Body::new(body, parts, form.body_path().into_iter().collect());
            if form.extract(parts, &b).is_some() || query.extract(parts, &b).is_some() {
                return touch(DecoyKind::Field);
            }
        }
        None
    }

    /// The key as a path segment, a query value, or a bare `?<key>`: whole values, the
    /// way a client that read the comment would send it.
    fn key_in_target(&self, parts: &Parts, skip: &dyn Fn(&str) -> bool) -> bool {
        let is_key = |v: &str| unquote(v.trim()) == self.key;
        let target = parts.uri.path_and_query().map_or("", |p| p.as_str());
        if !target.contains(self.key.as_str()) && !target.contains('%') {
            return false;
        }
        let segment = |s: &str| s == self.key || (s.contains('%') && form_decode(s) == self.key);
        if parts.uri.path().split('/').any(segment) {
            return true;
        }
        parts
            .uri
            .query()
            .unwrap_or("")
            .split('&')
            .any(|pair| match pair.split_once('=') {
                Some((k, v)) => !skip(&form_decode(k)) && is_key(&form_decode(v)),
                None => is_key(&form_decode(pair)),
            })
    }

    /// Whether a request header carries the key, and if so whether the client's own code
    /// must have set it (`true`: any header but `Authorization` with a scheme a browser
    /// fills in from its cache). Never a header a browser fills in by itself from what a
    /// page or another site chose: a cookie (attribution scripts copy landing URLs into
    /// them), the referrer, the origin.
    fn key_in_headers(&self, parts: &Parts, skip: &dyn Fn(&str) -> bool) -> Option<bool> {
        for (name, v) in &parts.headers {
            let name = name.as_str();
            if matches!(name, "cookie" | "referer" | "origin") || skip(name) {
                continue;
            }
            let v = String::from_utf8_lossy(v.as_bytes());
            // a proxy may have joined several values with commas
            let found = (self.value_carries(&v))
                .or_else(|| v.split(',').find_map(|part| self.value_carries(part)));
            if let Some(scheme) = found {
                let auth = name == "authorization" || name == "proxy-authorization";
                let cached =
                    scheme.is_some_and(|s| AMBIENT_AUTH.iter().any(|a| s.eq_ignore_ascii_case(a)));
                return Some(!(auth && cached));
            }
        }
        None
    }

    /// Whether a header value carries the key, and the auth scheme in front of it:
    /// `<key>`, `<scheme> <key>` (`Bearer <key>`), an auth parameter (`Token
    /// token="<key>"`), or Basic credentials whose user or password is the key.
    fn value_carries<'v>(&self, v: &'v str) -> Option<Option<&'v str>> {
        let key = self.key.as_str();
        let v = v.trim();
        if unquote(v) == key {
            return Some(None);
        }
        let (scheme, rest) = v.split_once(|c: char| c.is_ascii_whitespace())?;
        // a name: `Bearer`, `token` (not `Mozilla/5.0`, `/a?b`)
        let name = |n: &str| {
            !n.is_empty()
                && (n.bytes()).all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        };
        if !name(scheme) {
            return None;
        }
        let rest = rest.trim();
        let param = |p: &str| {
            p.split_once('=')
                .is_some_and(|(n, val)| name(n.trim()) && unquote(val.trim()) == key)
        };
        let basic = || {
            scheme.eq_ignore_ascii_case("basic")
                && base64_decode(rest.as_bytes()).is_some_and(|d| {
                    let s = String::from_utf8_lossy(&d);
                    let (user, password) = s.split_once(':').unwrap_or((&s, ""));
                    user == key || password == key
                })
        };
        (unquote(rest) == key || rest.split(',').any(param) || basic()).then_some(Some(scheme))
    }

    /// The key as a form field (URL-encoded or a multipart text part; never a file), a
    /// JSON string, or the whole body.
    fn body_carries(&self, parts: &Parts, body: &[u8], skip: &dyn Fn(&str) -> bool) -> bool {
        if !self.key_re.is_match(body) {
            return false;
        }
        let ct = header_str(&parts.headers, "content-type").unwrap_or("");
        let lower = ct.trim_start().to_ascii_lowercase();
        if lower.starts_with("multipart/") || lower.starts_with("application/x-www-form-urlencoded")
        {
            return (form_fields(body, ct).iter())
                .any(|(k, v)| !skip(k) && unquote(v.trim()) == self.key);
        }
        let text = body_text(body, ct);
        let t = text.trim();
        if unquote(t) == self.key {
            return true;
        }
        let json = lower.contains("json") || t.starts_with('{') || t.starts_with('[');
        json && {
            // what was found before a syntax error counts (an application reads it too)
            let found = Cell::new(false);
            let mut de = serde_json::Deserializer::from_str(t);
            let find = FindKey {
                key: &self.key,
                skip,
                found: &found,
            };
            let _ = find.deserialize(&mut de);
            found.get()
        }
    }
}

/// A decoy touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Touch {
    pub kind: DecoyKind,
    /// The key came in a request header that only the client's own code sets
    /// (`X-Api-Key`, `Authorization: Bearer`; not a cookie, the referrer, the origin or
    /// cached HTTP authentication). A page on another site can't add one without a CORS
    /// preflight, so the client chose to send it, with every credential on the request.
    pub in_header: bool,
}

/// `v` without one pair of surrounding double quotes.
fn unquote(v: &str) -> &str {
    v.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(v)
}

/// Looks for a JSON string that is the key (values only, not under a key `skip` names),
/// anywhere in the document; `found` is set when it is. After a match the rest of each
/// open object and array is read past (a parser checks it ends properly).
#[derive(Clone, Copy)]
struct FindKey<'a> {
    key: &'a str,
    skip: &'a dyn Fn(&str) -> bool,
    found: &'a Cell<bool>,
}

impl<'de> DeserializeSeed<'de> for FindKey<'_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for FindKey<'_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E>(self, v: &str) -> Result<bool, E> {
        let hit = v.trim() == self.key;
        if hit {
            self.found.set(true);
        }
        Ok(hit)
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        while let Some(k) = map.next_key::<String>()? {
            if (self.skip)(&k) {
                map.next_value::<IgnoredAny>()?;
            } else if map.next_value_seed(self)? {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        while let Some(found) = seq.next_element_seed(self)? {
            if found {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Standard base64 (padding optional); `None` on any other character.
pub(super) fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s
        .strip_suffix(b"==")
        .or_else(|| s.strip_suffix(b"="))
        .unwrap_or(s);
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}
