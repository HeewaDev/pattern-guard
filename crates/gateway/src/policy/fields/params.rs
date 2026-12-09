//! Every value a parameter has in a request (query, form, top-level JSON field), for
//! checks that look at all of them.

use std::fmt;

use hyper::http::request::Parts;
use pattern_guard::waf::{body_text, form_fields};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::util::form_decode;

/// Whether `f` holds for any value of a top-level body field named one of `names`
/// (`[bola]`'s pollution check). Every value of a repeated field counts, whichever one
/// the application reads (PHP, Django and Rack the last, others the first), and the
/// whole body is read. The body is read the way [`Body`] reads it, except that a body
/// that parses as JSON is never also read as form fields (a JSON string holding
/// `&id=…` is not a parameter):
///
/// * `multipart/*`: the form fields of its parts;
/// * `application/x-www-form-urlencoded`: form fields, then the JSON reading if no
///   field has one of the names and the text looks like JSON;
/// * anything else: JSON when the type says JSON or the text starts with `{` / `[`
///   (top-level fields, scalars only), else (or when it isn't valid JSON) form fields.
pub(in crate::policy) fn any_value(
    raw: &[u8],
    parts: &Parts,
    names: &[&str],
    mut f: impl FnMut(&str) -> bool,
) -> bool {
    let ct = (parts.headers.get("content-type"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let lower = ct.trim_start().to_ascii_lowercase();
    if lower.starts_with("multipart/") {
        return (form_fields(raw, ct).iter())
            .any(|(k, v)| names.iter().any(|n| pollution_key_is(k, n)) && f(v));
    }
    let text = body_text(raw, ct);
    let looks_json = text.trim_start().starts_with(['{', '[']);
    let mut found = false;
    let form = |found: &mut bool, f: &mut dyn FnMut(&str) -> bool| {
        text.split(['&', ';'])
            .filter(|p| !p.is_empty())
            .any(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                let named = names.iter().any(|n| pollution_key_is(k, n));
                *found |= named;
                named && f(&form_decode(v))
            })
    };
    if lower.starts_with("application/x-www-form-urlencoded") {
        if form(&mut found, &mut f) {
            return true;
        }
        return !found && looks_json && json_any(&text, names, &mut f) == Some(true);
    }
    if lower.contains("json") || looks_json {
        if let Some(hit) = json_any(&text, names, &mut f) {
            return hit;
        }
    }
    form(&mut found, &mut f)
}

/// Whether `f` holds for a scalar of a top-level field of the JSON object `text` named
/// one of `names` (every duplicate counts); `None` when `text` isn't valid JSON.
fn json_any(text: &str, names: &[&str], f: &mut dyn FnMut(&str) -> bool) -> Option<bool> {
    let mut de = serde_json::Deserializer::from_str(text);
    let hit = TopLevel {
        names,
        all: false,
        f,
    }
    .deserialize(&mut de)
    .ok()?;
    de.end().ok()?;
    Some(hit)
}

/// The top-level object of a JSON document, read for [`json_any`].
struct TopLevel<'a, 'f> {
    names: &'a [&'a str],
    /// Every key, not only `names`.
    all: bool,
    f: &'f mut dyn FnMut(&str) -> bool,
}

impl<'de> DeserializeSeed<'de> for TopLevel<'_, '_> {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for TopLevel<'_, '_> {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut hit = false;
        while let Some(k) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if !hit && (self.all || self.names.iter().any(|n| pollution_key_is(&k, n))) {
                if let Some(v) = map.next_value_seed(Scalar)? {
                    hit = (self.f)(&v);
                }
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(hit)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(false)
    }

    fn visit_str<E>(self, _: &str) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }
}

/// A JSON scalar as text (`None` for null, objects and arrays, which are skipped).
struct Scalar;

impl<'de> DeserializeSeed<'de> for Scalar {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Scalar {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(serde_json::Number::from_f64(v).map(|n| n.to_string()))
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

/// Whether a raw parameter key (form, query or JSON) is `name` the way a lenient
/// framework binds it: decoded, case-insensitive (ASP.NET, Newtonsoft), with `.` and
/// spaces read as `_` (PHP turns `order.id` and `order id` into `order_id`).
pub(in crate::policy) fn pollution_key_is(raw: &str, name: &str) -> bool {
    if raw.len() > name.len() * 3 + 8 {
        return false;
    }
    let k = if raw.contains(['%', '+']) {
        form_decode(raw)
    } else {
        raw.to_string()
    };
    k.len() == name.len()
        && k.bytes().zip(name.bytes()).all(|(a, b)| {
            let a = if matches!(a, b'.' | b' ') { b'_' } else { a };
            a.eq_ignore_ascii_case(&b)
        })
}

/// The values a request names: up to `max` values of its top-level fields (form and
/// multipart fields; the scalars of a JSON object's top-level keys), read from the first
/// `max_bytes` of the body, each passed to `f`. A JSON body is read as JSON, anything else
/// as form fields.
pub(in crate::policy) fn each_value(
    raw: &[u8],
    parts: &Parts,
    max_bytes: usize,
    max: usize,
    f: &mut dyn FnMut(&str),
) {
    let raw = &raw[..raw.len().min(max_bytes)];
    let ct = (parts.headers.get("content-type"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("multipart/")
    {
        for (_, v) in form_fields(raw, ct).iter().take(max) {
            f(v);
        }
        return;
    }
    let text = body_text(raw, ct);
    if text.trim_start().starts_with('{') {
        let mut n = 0;
        let mut each = |v: &str| {
            if n < max {
                n += 1;
                f(v);
            }
            false
        };
        let mut de = serde_json::Deserializer::from_str(&text);
        // a body cut at `max_bytes` gives the values before the cut
        let _ = TopLevel {
            names: &[],
            all: true,
            f: &mut each,
        }
        .deserialize(&mut de);
        return;
    }
    for pair in text.split(['&', ';']).filter(|p| !p.is_empty()).take(max) {
        let (_, v) = pair.split_once('=').unwrap_or((pair, ""));
        f(&form_decode(v));
    }
}

/// Whether a raw form key decodes to `name`. Decodes only keys that could: `%XX`
/// shrinks three bytes to one, so the decoded length lies between a third of the raw
/// length and the raw length.
pub(in crate::policy) fn form_key_is(raw: &str, name: &str) -> bool {
    if !raw.contains(['%', '+']) {
        return raw == name;
    }
    raw.len() >= name.len() && raw.len() <= name.len() * 3 && form_decode(raw) == name
}
