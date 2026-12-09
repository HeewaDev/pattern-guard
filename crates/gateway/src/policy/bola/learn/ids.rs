//! What a value must look like to be an id, and which keys name an owner.

use std::borrow::Cow;

/// Longest id value kept (longer values are not ids).
const MAX_ID_BYTES: usize = 256;

/// The canonical text of an id: what precedes a `;` (matrix parameters, which servlet
/// containers strip before routing: `1077;x=y` is 1077), trimmed; digits without leading
/// zeros (stripped before the length cap, so `000…0001077` is 1077, as the application's
/// integer parsing reads it) and without a zero fraction (`5.0`); UUIDs in lower case.
/// Empty or over-long values are not ids.
pub fn normalize(raw: &str) -> Option<Cow<'_, str>> {
    let v = raw.split(';').next().unwrap_or("").trim();
    if v.is_empty() {
        return None;
    }
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let v = match v.split_once('.') {
        Some((int, frac)) if digits(int) && digits(frac) && frac.bytes().all(|b| b == b'0') => int,
        _ => v,
    };
    if digits(v) {
        let t = v.trim_start_matches('0');
        let t = if t.is_empty() { "0" } else { t };
        return (t.len() <= MAX_ID_BYTES).then_some(Cow::Borrowed(t));
    }
    if v.len() > MAX_ID_BYTES {
        return None;
    }
    if is_uuid(v) && v.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(Cow::Owned(v.to_ascii_lowercase()));
    }
    Some(Cow::Borrowed(v))
}

/// Whether a normalised path value is a word (`me`, `featured`, `recent`, a slug):
/// lower-case letters, `-` and `_` only. Words name routes, not enumerable objects, so
/// they are not judged.
pub fn is_word(v: &str) -> bool {
    v.bytes()
        .all(|b| b.is_ascii_lowercase() || b == b'-' || b == b'_')
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether a path segment looks like an object id (a number, a UUID, long hex).
pub fn id_like_segment(s: &str) -> bool {
    (!s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()))
        || is_uuid(s)
        || (s.len() >= 16 && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a JSON key names an object's owner (lower-case, `_` dropped).
pub(super) fn owner_key(k: &str) -> bool {
    let k: String = k
        .chars()
        .filter(|c| *c != '_')
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        k.as_str(),
        "owner"
            | "ownerid"
            | "user"
            | "userid"
            | "username"
            | "customer"
            | "customerid"
            | "account"
            | "accountid"
            | "member"
            | "memberid"
            | "author"
            | "authorid"
            | "createdby"
            | "sub"
            | "email"
    )
}

/// Whether a key of an owner object names who it is (`"owner": {"id": 42}`).
pub(super) fn owner_field(k: &str) -> bool {
    matches!(
        k.to_ascii_lowercase().as_str(),
        "id" | "uuid" | "sub" | "username" | "login" | "email"
    )
}
