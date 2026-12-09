//! The type of a parameter's value, inferred from its text or its JSON value.

use super::params::MAX_TYPED_VALUE;
use crate::observability::inventory::ValueType;
use crate::observability::jsonwalk;

/// The type of a query or form value (`None` for an empty one).
pub fn infer_text(v: &str) -> Option<ValueType> {
    if v.is_empty() {
        return None;
    }
    if v.len() > MAX_TYPED_VALUE {
        return Some(ValueType::String);
    }
    Some(if is_integer(v) {
        ValueType::Integer
    } else if is_number(v) {
        ValueType::Number
    } else if v == "true" || v == "false" {
        ValueType::Boolean
    } else {
        string_format(v)
    })
}

/// The type of a JSON value. A string keeps its format (`uuid`, `email`, `date`,
/// `date-time`) but is never an integer or a boolean.
pub fn infer_json(v: &jsonwalk::Value<'_>) -> ValueType {
    match v {
        jsonwalk::Value::Object => ValueType::Object,
        jsonwalk::Value::Array => ValueType::Array,
        jsonwalk::Value::Bool(_) => ValueType::Boolean,
        jsonwalk::Value::Null => ValueType::Null,
        jsonwalk::Value::Num(n) if n.contains(['.', 'e', 'E']) => ValueType::Number,
        jsonwalk::Value::Num(_) => ValueType::Integer,
        jsonwalk::Value::Str(s) if s.len() > MAX_TYPED_VALUE => ValueType::String,
        jsonwalk::Value::Str(s) => string_format(s),
    }
}

fn string_format(v: &str) -> ValueType {
    if is_uuid(v) {
        ValueType::Uuid
    } else if is_email(v) {
        ValueType::Email
    } else if is_date(v) {
        ValueType::Date
    } else if is_datetime(v) {
        ValueType::DateTime
    } else {
        ValueType::String
    }
}

/// `-?[0-9]{1,18}` without leading zeros (`007` is a code, not a number).
fn is_integer(v: &str) -> bool {
    let d = v.strip_prefix('-').unwrap_or(v);
    (1..=18).contains(&d.len())
        && d.bytes().all(|b| b.is_ascii_digit())
        && (d.len() == 1 || !d.starts_with('0'))
}

/// `-?[0-9]+.[0-9]+` with an optional exponent, or `[0-9]+e[0-9]+`; not `1.2.3`.
fn is_number(v: &str) -> bool {
    if v.len() > 32 {
        return false;
    }
    let d = v.strip_prefix('-').unwrap_or(v);
    let (mantissa, exp) = match d.find(['e', 'E']) {
        Some(i) => (&d[..i], Some(&d[i + 1..])),
        None => (d, None),
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let mantissa_ok = match mantissa.split_once('.') {
        Some((a, b)) => digits(a) && digits(b),
        None => exp.is_some() && digits(mantissa),
    };
    mantissa_ok && exp.is_none_or(|e| digits(e.strip_prefix(['+', '-']).unwrap_or(e)))
}

pub(crate) fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// `local@domain.tld`: a dotted domain of letters, digits and hyphens, and a top-level
/// domain of letters that isn't a file extension (`logo@2x.png` is an image).
pub(crate) fn is_email(s: &str) -> bool {
    const FILE_TYPES: [&str; 12] = [
        "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "css", "js", "pdf", "avif", "bmp",
    ];
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    (1..=64).contains(&local.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b))
        && !local.starts_with('.')
        && (3..=253).contains(&domain.len())
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && (2..=24).contains(&tld.len())
        && tld.bytes().all(|b| b.is_ascii_alphabetic())
        && !FILE_TYPES.contains(&tld.to_ascii_lowercase().as_str())
}

/// `YYYY-MM-DD` with a real month and day.
pub(super) fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let p = &s[r];
        p.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| p.parse().ok())
            .flatten()
    };
    matches!((num(0..4), num(5..7), num(8..10)), (Some(_), Some(m), Some(d)) if (1..=12).contains(&m) && (1..=31).contains(&d))
}

/// A date, `T` or a space, `HH:MM`, optional `:SS` and fraction, optional `Z` or offset.
pub(super) fn is_datetime(s: &str) -> bool {
    if s.len() < 16 || s.len() > 35 || !s.is_char_boundary(10) || !is_date(&s[..10]) {
        return false;
    }
    let rest = &s.as_bytes()[10..];
    if !matches!(rest[0], b'T' | b't' | b' ') {
        return false;
    }
    let two = |i: usize, max: u8| -> bool {
        rest.get(i..i + 2).is_some_and(|d| {
            d.iter().all(u8::is_ascii_digit) && (d[0] - b'0') * 10 + (d[1] - b'0') <= max
        })
    };
    if !(two(1, 23) && rest.get(3) == Some(&b':') && two(4, 59)) {
        return false;
    }
    let mut i = 6;
    if rest.get(i) == Some(&b':') {
        if !two(i + 1, 60) {
            return false;
        }
        i += 3;
        if rest.get(i) == Some(&b'.') {
            i += 1;
            let start = i;
            while rest.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
            if i == start {
                return false;
            }
        }
    }
    match rest.get(i) {
        None => true,
        Some(b'Z' | b'z') => i + 1 == rest.len(),
        Some(b'+' | b'-') => {
            let off = &rest[i + 1..];
            two(i + 1, 23)
                && match off.len() {
                    2 => true,
                    4 => two(i + 3, 59),
                    5 => off[2] == b':' && two(i + 4, 59),
                    _ => false,
                }
        }
        _ => false,
    }
}
