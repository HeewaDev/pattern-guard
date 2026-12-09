//! What a field's name says about its value: its words, and the [`Hint`] they give.

use super::words::{
    CARD, CARD_JOINED, IDENT, NATIONAL_ID, NATIONAL_ID_JOINED, NOT_SECRET, OTP, OTP_JOINED,
    PASS_OWNERS, PASSWORD, PHONE, PIN, SECRET, SECRET_JOINED,
};

/// What a field's name says about its value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Hint {
    pub(super) card: bool,
    /// An identifier, reference or order number: a bare number under it is not a card.
    pub(super) ident: bool,
    pub(super) password: bool,
    /// A card security code or a PIN.
    pub(super) pin: bool,
    pub(super) secret: bool,
    /// Its last word is `key` (`key`, `license_key`): a token under it is masked in the
    /// log, though not labelled (a key-value API returns keys of every kind).
    pub(super) key: bool,
    /// Describes a credential, or is a cursor or CSRF token.
    pub(super) not_secret: bool,
    pub(super) national_id: bool,
    pub(super) phone: bool,
    /// A one-time code (`otp`, `mfa_code`).
    pub(super) otp: bool,
}

/// The lower-case words of a name: `cardNumber`, `card_number`, `card-number` and
/// `CARD_NUMBER` give `card`, `number`. At most 128 bytes are read.
pub(super) fn words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars().take(128) {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
            cur.push(c.to_ascii_lowercase());
        } else {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A word in `set`, also as a plural (`cards`, `orders`).
pub(super) fn has(words: &[String], set: &[&str]) -> bool {
    words.iter().any(|w| {
        set.iter()
            .any(|s| w == s || w.strip_suffix('s').is_some_and(|b| b == *s))
    })
}

fn joined_has(joined: &str, set: &[&str]) -> bool {
    set.iter().any(|s| joined.contains(s))
}

/// The hint of the value at `path` (`items[].card.number`, a query or form name, a WAF
/// location's parameter): its own name, and for cards and keys also its parent's.
pub(super) fn hint(path: &str) -> Hint {
    let mut names = path
        .rsplit('.')
        .map(|s| s.trim_end_matches("[]"))
        .filter(|s| !s.is_empty());
    let leaf = words(names.next().unwrap_or(""));
    let parent = words(names.next().unwrap_or(""));
    if leaf.is_empty() {
        return Hint::default();
    }
    let joined = leaf.concat();
    let with_parent = format!("{}{joined}", parent.concat());
    let pass = match leaf.as_slice() {
        [w] => w == "pass" || w == "pw",
        [owners @ .., w] => {
            (w == "pass" || w == "pw") && owners.iter().any(|o| PASS_OWNERS.contains(&o.as_str()))
        }
        [] => false,
    };
    Hint {
        card: has(&leaf, CARD) || joined_has(&joined, CARD_JOINED) || has(&parent, CARD),
        ident: has(&leaf, IDENT),
        password: pass || has(&leaf, PASSWORD) || joined_has(&joined, &["password", "passwd"]),
        pin: has(&leaf, PIN),
        secret: has(&leaf, SECRET) || joined_has(&with_parent, SECRET_JOINED),
        key: leaf.last().is_some_and(|w| w == "key" || w == "keys"),
        not_secret: has(&leaf, NOT_SECRET),
        national_id: has(&leaf, NATIONAL_ID) || joined_has(&joined, NATIONAL_ID_JOINED),
        phone: has(&leaf, PHONE) || joined_has(&joined, &["phonenumber", "telephone"]),
        otp: has(&leaf, OTP) || joined_has(&joined, OTP_JOINED),
    }
}
