//! Endpoint labels: the class of a value under its name, and the classes of a JSON
//! response.

use std::collections::HashMap;

use super::Class;
use super::card::card;
use super::hint::{Hint, hint};
use super::iban::iban;
use super::looks::{
    national_id_like, password_like, phone_like, pin_like, strong_secret, token_like,
};
use crate::observability::discovery::is_email;
use crate::observability::jsonwalk::{self, Limits};

/// The class of a value under a name with hint `h`. `string`: a JSON string, a query or
/// form value (a JSON number is never a password or a token).
fn class_of(h: &Hint, v: &str, string: bool) -> Option<Class> {
    if h.pin && pin_like(v) {
        return Some(Class::Secret);
    }
    if string && !h.not_secret && ((h.password && password_like(v)) || (h.secret && token_like(v)))
    {
        return Some(Class::Secret);
    }
    if let Some(grouped) = card(v) {
        if !h.ident && (h.card || grouped) {
            return Some(Class::Card);
        }
    }
    if h.national_id && national_id_like(v) {
        return Some(Class::NationalId);
    }
    if string && iban(v) {
        return Some(Class::Iban);
    }
    if h.phone && phone_like(v) {
        return Some(Class::Phone);
    }
    if string && strong_secret(v) {
        return Some(Class::Secret);
    }
    if string && v.contains('@') && is_email(v) {
        return Some(Class::Email);
    }
    None
}

/// The class of the value `v` of the field `name` (`card_number`, `user.email`,
/// `items[].card.number`).
pub fn classify(name: &str, v: &str) -> Option<Class> {
    class_of(&hint(name), v, true)
}

/// Response JSON values longer than this are not classified (images, documents).
const MAX_VALUE: usize = 16 * 1024;
const WALK: Limits = Limits {
    depth: 32,
    nodes: 20_000,
    key_bytes: 64,
    keys: jsonwalk::raw_key,
};

/// The classes (see [`Class::bit`]) of the values in a JSON document, which may be cut at
/// an inspection cap. At most 20 000 values, 32 levels deep.
pub fn classify_json(body: &[u8]) -> u8 {
    let mut bits = 0u8;
    let mut hints: HashMap<String, Hint> = HashMap::new();
    jsonwalk::walk(body, WALK, |path, v| {
        let (s, string) = match v {
            jsonwalk::Value::Str(s) => (s.as_ref(), true),
            jsonwalk::Value::Num(n) => (*n, false),
            _ => return true,
        };
        if s.is_empty() || s.len() > MAX_VALUE {
            return true;
        }
        let h = match hints.get(path) {
            Some(h) => *h,
            None => {
                let h = hint(path);
                if hints.len() < 4096 {
                    hints.insert(path.to_string(), h);
                }
                h
            }
        };
        if let Some(c) = class_of(&h, s, string) {
            bits |= c.bit();
        }
        true
    });
    bits
}
