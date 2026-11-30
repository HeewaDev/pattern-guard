//! Sensitive-data classification: which kind of sensitive data a value is, judged by its
//! look **and** its field name together. Two uses:
//!
//! - **Endpoint labels.** The JSON of 1 in `[api] classify_one_in` responses is walked (its
//!   first `response_inspection.max_bytes`, on a blocking thread once it has passed), and
//!   the route is labelled with every class found. [`Inventory::sensitivity`] gives the most
//!   sensitive one; risk scoring and BOLA detection read it.
//! - **Masking** of the decision log (`[log] mask`): query values, path segments, WAF
//!   evidence, the user agent (see `proxy/decision_log.rs`).
//!
//! Recognisers, least sensitive first ([`Class`]):
//!
//! | Class | By its look | Needs a field name |
//! |---|---|---|
//! | `email` | `local@domain.tld`, not a file name (`logo@2x.png`) | no |
//! | `phone` | 7–15 digits with `+ ( ) - .` and spaces | `phone`, `mobile`, `tel`, `msisdn`, `fax` |
//! | `iban` | the country's IBAN length, mod 97 | no |
//! | `secret` | a JWT, an AWS access key, a private key, GitHub / GitLab / Slack / Stripe / Google keys | or: a password (any real value), a card code or PIN (3–4 digits), a token, API key or session value with a token's alphabet and ≥ 3 bits of entropy per character |
//! | `national_id` | 5–24 characters, ≥ 5 digits | `ssn`, `national_id`, `tax_id`, `passport`, `nin`, … |
//! | `card` | 13–19 digits, Luhn, a real scheme's prefix and length | yes, or written in groups (`4111 1111 1111 1111`); never under an id / order / reference name |
//!
//! False positives are the hard part: an order number passes Luhn one time in ten, a UUID
//! or a long base64 id has a token's entropy, a page cursor is base64 JSON. So a bare digit
//! string is a card only under a card-like name (`card_number`, `pan`,
//! `primaryAccountNumber`), an id-like name rules a card out, entropy counts only under a
//! credential-like name, and names that describe a credential (`password_policy`,
//! `token_type`, `expires_at`) or are cursors and CSRF tokens don't count. An IBAN's check
//! digits are strong enough on their own. The log masking is more eager than the labels: a
//! card-like number or an IBAN is masked whatever its name says. A masked order number
//! costs a little debugging, an unmasked card number a PCI finding.

use std::borrow::Cow;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::header::HeaderMap;
use regex::Regex;

use super::leaks::{AWS_ACCESS_KEY, PRIVATE_KEY};
use crate::config::GatewayConfig;
use crate::observability::apispec::ApiSpec;
use crate::observability::discovery::is_email;
use crate::observability::inventory::Inventory;
use crate::observability::jsonwalk::{self, Limits};
use crate::observability::metrics::Metrics;
use crate::observability::template::{entropy, generated};
use crate::state::State;
use crate::util::form_decode;

/// A kind of sensitive data, ordered from least to most sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    Email = 0,
    Phone = 1,
    Iban = 2,
    Secret = 3,
    NationalId = 4,
    Card = 5,
}

/// Every class as a bit set.
pub const ALL_BITS: u8 = 0b11_1111;

impl Class {
    /// Least sensitive first.
    pub const ALL: [Class; 6] = [
        Class::Email,
        Class::Phone,
        Class::Iban,
        Class::Secret,
        Class::NationalId,
        Class::Card,
    ];

    /// The name in `/inventory`, the draft OpenAPI and the metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Email => "email",
            Class::Phone => "phone",
            Class::Iban => "iban",
            Class::Secret => "secret",
            Class::NationalId => "national_id",
            Class::Card => "card",
        }
    }

    pub fn bit(self) -> u8 {
        1 << self as u8
    }

    /// The classes in `bits`, least sensitive first.
    pub fn in_bits(bits: u8) -> Vec<Class> {
        Self::ALL
            .into_iter()
            .filter(|c| bits & c.bit() != 0)
            .collect()
    }

    /// The most sensitive class in `bits`.
    pub fn most_sensitive(bits: u8) -> Option<Class> {
        Self::ALL.into_iter().rev().find(|c| bits & c.bit() != 0)
    }
}

// ------------------------------------------------------------------ field names

const CARD: &[&str] = &[
    "card",
    "cc",
    "pan",
    "ccn",
    "ccnum",
    "ccnumber",
    "cardnumber",
    "cardno",
    "creditcard",
    "debitcard",
];
/// Compounds found anywhere in the joined words of a card's name.
const CARD_JOINED: &[&str] = &[
    "creditcard",
    "debitcard",
    "cardnumber",
    "primaryaccountnumber",
];
/// Identifiers and references: a bare number under one is not a card (an account is not:
/// `account_number` can hold a card, an IBAN or a bank account number).
const IDENT: &[&str] = &[
    "id",
    "uuid",
    "guid",
    "order",
    "invoice",
    "ref",
    "reference",
    "tracking",
    "sku",
    "ean",
    "upc",
    "isbn",
    "gtin",
    "imei",
    "iccid",
    "serial",
    "transaction",
    "txn",
    "ticket",
    "booking",
    "confirmation",
    "hash",
    "checksum",
    "nonce",
    "etag",
    "version",
    "build",
    "cursor",
    "page",
    "timestamp",
    "ts",
];
const PASSWORD: &[&str] = &["password", "passwd", "pwd", "passphrase", "passcode"];
/// Words before `pass` or `pw` that make it a password (`user_pass`, `newPw`,
/// `db_root_pass`; not `boarding_pass`).
const PASS_OWNERS: &[&str] = &[
    "user", "login", "admin", "db", "root", "new", "old", "current", "confirm", "my", "account",
    "ftp", "smtp", "mail", "wifi", "ldap", "vpn", "proxy", "ssh", "sudo", "mysql", "redis",
];
/// Names of one-time codes (`otp`, `totp`, `mfa_code`, `verificationCode`): a short run of
/// digits under them is masked.
const OTP: &[&str] = &["otp", "totp", "hotp", "mfa", "2fa"];
const OTP_JOINED: &[&str] = &[
    "verificationcode",
    "verifycode",
    "authcode",
    "mfacode",
    "smscode",
    "onetimecode",
    "securitycode",
];
const PIN: &[&str] = &["cvv", "cvv2", "cvc", "cvc2", "csc", "pin"];
const SECRET: &[&str] = &[
    "secret",
    "token",
    "apikey",
    "credential",
    "auth",
    "authorization",
    "bearer",
    "jwt",
    "otp",
    "session",
    "sessionid",
    "sessid",
    "sid",
    "phpsessid",
    "jsessionid",
];
/// Compounds found anywhere in the joined words (`x-api-key`, `clientSecret`).
const SECRET_JOINED: &[&str] = &[
    "apikey",
    "accesskey",
    "secretkey",
    "privatekey",
    "signingkey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "authtoken",
    "sessionid",
];
/// Words that describe a credential, or name a value that is not one.
const NOT_SECRET: &[&str] = &[
    "policy",
    "hint",
    "length",
    "min",
    "max",
    "strength",
    "required",
    "changed",
    "updated",
    "created",
    "at",
    "date",
    "time",
    "expires",
    "expiry",
    "expiration",
    "ttl",
    "type",
    "count",
    "url",
    "uri",
    "page",
    "next",
    "cursor",
    "continuation",
    "sync",
    "csrf",
    "xsrf",
    "enabled",
    "status",
    "version",
    "label",
    "name",
    "format",
    "prefix",
    "last4",
    "algorithm",
    "scheme",
    "scope",
    "usage",
];
const NATIONAL_ID: &[&str] = &[
    "ssn",
    "sin",
    "nin",
    "tin",
    "bsn",
    "cpf",
    "nif",
    "nie",
    "dni",
    "pesel",
    "aadhaar",
    "passport",
    "personnummer",
];
const NATIONAL_ID_JOINED: &[&str] = &[
    "nationalid",
    "socialsecurity",
    "nationalinsurance",
    "taxid",
    "taxnumber",
    "personalnumber",
    "passportnumber",
];
const PHONE: &[&str] = &[
    "phone",
    "mobile",
    "tel",
    "telephone",
    "msisdn",
    "fax",
    "cell",
    "cellphone",
];

/// What a field's name says about its value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Hint {
    card: bool,
    /// An identifier, reference or order number: a bare number under it is not a card.
    ident: bool,
    password: bool,
    /// A card security code or a PIN.
    pin: bool,
    secret: bool,
    /// Its last word is `key` (`key`, `license_key`): a token under it is masked in the
    /// log, though not labelled (a key-value API returns keys of every kind).
    key: bool,
    /// Describes a credential, or is a cursor or CSRF token.
    not_secret: bool,
    national_id: bool,
    phone: bool,
    /// A one-time code (`otp`, `mfa_code`).
    otp: bool,
}

/// The lower-case words of a name: `cardNumber`, `card_number`, `card-number` and
/// `CARD_NUMBER` give `card`, `number`. At most 128 bytes are read.
fn words(name: &str) -> Vec<String> {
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
fn has(words: &[String], set: &[&str]) -> bool {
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
fn hint(path: &str) -> Hint {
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

// ------------------------------------------------------------------ values

/// The digits of `v` when it is written like a card number: 13–19 digits, alone or in
/// groups split by single spaces or single hyphens (one kind). `true`: written in groups.
fn card_digits(v: &str) -> Option<(Vec<u8>, bool)> {
    let b = v.as_bytes();
    if !(13..=23).contains(&b.len()) {
        return None;
    }
    let mut digits = Vec::with_capacity(19);
    let mut sep: Option<u8> = None;
    let mut after_sep = true; // no leading separator
    for &c in b {
        if c.is_ascii_digit() {
            digits.push(c - b'0');
            after_sep = false;
        } else if matches!(c, b' ' | b'-') && !after_sep && sep.is_none_or(|s| s == c) {
            sep = Some(c);
            after_sep = true;
        } else {
            return None;
        }
    }
    if after_sep || !(13..=19).contains(&digits.len()) {
        return None;
    }
    Some((digits, sep.is_some()))
}

fn luhn(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = u32::from(x);
            match (i % 2, x * 2) {
                (0, _) => x,
                (_, y) if y > 9 => y - 9,
                (_, y) => y,
            }
        })
        .sum();
    sum % 10 == 0
}

/// Starts like a card of a real scheme, with a length that scheme issues: Visa,
/// Mastercard, American Express, Discover, JCB, Diners Club, UnionPay, Mir.
fn card_scheme(d: &[u8]) -> bool {
    let n = |k: usize| d[..k].iter().fold(0u32, |a, &x| a * 10 + u32::from(x));
    let len = d.len();
    let long = (16..=19).contains(&len);
    match d[0] {
        4 => matches!(len, 13 | 16 | 19),
        5 => (51..=55).contains(&n(2)) && len == 16,
        2 => {
            ((2221..=2720).contains(&n(4)) && len == 16) || ((2200..=2204).contains(&n(4)) && long)
        }
        3 => {
            (matches!(n(2), 34 | 37) && len == 15)
                || ((3528..=3589).contains(&n(4)) && long)
                || (((300..=305).contains(&n(3)) || matches!(n(2), 36 | 38 | 39))
                    && (14..=19).contains(&len))
        }
        6 => (n(4) == 6011 || (644..=649).contains(&n(3)) || matches!(n(2), 62 | 65)) && long,
        _ => false,
    }
}

/// A card number (Luhn and a real scheme): `Some(true)` when written in groups.
pub fn card(v: &str) -> Option<bool> {
    let (d, grouped) = card_digits(v)?;
    (luhn(&d) && card_scheme(&d)).then_some(grouped)
}

/// IBAN lengths by country (SWIFT IBAN registry).
const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BG", 22),
    ("BH", 22),
    ("BR", 29),
    ("BY", 28),
    ("CH", 21),
    ("CR", 22),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DK", 18),
    ("DO", 28),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FO", 18),
    ("FR", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GR", 27),
    ("GT", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("LY", 25),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MK", 19),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("NL", 18),
    ("NO", 15),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("SA", 24),
    ("SC", 31),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("ST", 25),
    ("SV", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
];

/// An IBAN: a country's length, check digits, mod 97 = 1. Groups split by single spaces
/// are fine.
pub fn iban(v: &str) -> bool {
    if !(15..=42).contains(&v.len()) {
        return false;
    }
    let mut c: Vec<u8> = Vec::with_capacity(34);
    let mut after_space = true;
    for &b in v.as_bytes() {
        if b == b' ' {
            if after_space {
                return false;
            }
            after_space = true;
        } else if b.is_ascii_alphanumeric() {
            c.push(b.to_ascii_uppercase());
            after_space = false;
        } else {
            return false;
        }
    }
    if after_space || c.len() < 15 || !c[..2].iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    let country = [c[0], c[1]];
    let Some(&(_, len)) = IBAN_LENGTHS
        .iter()
        .find(|(k, _)| k.as_bytes() == country.as_slice())
    else {
        return false;
    };
    if c.len() != len || !c[2].is_ascii_digit() || !c[3].is_ascii_digit() {
        return false;
    }
    let mut r: u32 = 0;
    for &b in c[4..].iter().chain(&c[..4]) {
        r = if b.is_ascii_digit() {
            (r * 10 + u32::from(b - b'0')) % 97
        } else {
            (r * 100 + u32::from(b - b'A') + 10) % 97
        };
    }
    r == 1
}

const JWT: &str = r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*";
const VENDOR_KEYS: &str = r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|(sk|rk)_live_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})";
/// A Telegram bot token, also inside a `/bot<token>/` path segment (no word boundary).
const TELEGRAM_BOT: &str = r"[0-9]{8,10}:AA[A-Za-z0-9_-]{32,33}";

/// Secrets recognised by their format alone: JWTs, AWS access keys (shared with
/// `leaks`), GitHub, GitLab, Slack, Stripe, Google keys and Telegram bot tokens.
fn strong_secrets() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(&format!(
            "{JWT}|{AWS_ACCESS_KEY}|{VENDOR_KEYS}|{TELEGRAM_BOT}"
        ))
        .expect("secret formats compile")
    })
}

fn private_key() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(PRIVATE_KEY).expect("the private key header compiles"))
}

/// Contains a secret of a known format (or a private key).
fn strong_secret(v: &str) -> bool {
    v.len() >= 20
        && (strong_secrets().is_match(v)
            || (v.contains("PRIVATE KEY-----") && private_key().is_match(v)))
}

/// A token: 16–4096 characters of a token alphabet (base64, base64url, hex, JWT, hash
/// formats), two of lower case, upper case and digits, and ≥ 3 bits of entropy per
/// character. Code, SQL and prose are not (quotes, spaces, brackets).
fn token_like(v: &str) -> bool {
    if !(16..=4096).contains(&v.len()) {
        return false;
    }
    let (mut lower, mut upper, mut digit) = (false, false, false);
    for b in v.bytes() {
        match b {
            b'a'..=b'z' => lower = true,
            b'A'..=b'Z' => upper = true,
            b'0'..=b'9' => digit = true,
            b'+' | b'/' | b'=' | b'_' | b'-' | b'.' | b'~' | b'$' => {}
            _ => return false,
        }
    }
    u8::from(lower) + u8::from(upper) + u8::from(digit) >= 2 && entropy(v) >= 3.0
}

/// Values that stand in for a password rather than being one.
const PLACEHOLDERS: &[&str] = &[
    "redacted",
    "[redacted]",
    "<redacted>",
    "hidden",
    "masked",
    "filtered",
    "[filtered]",
    "null",
    "none",
    "n/a",
    "undefined",
];

/// A real password value: not empty, not one repeated character (`********`), not a
/// placeholder.
fn password_like(v: &str) -> bool {
    let t = v.trim();
    !t.is_empty()
        && t.len() <= 1024
        && !t.bytes().all(|b| b == t.as_bytes()[0])
        && !PLACEHOLDERS.iter().any(|p| t.eq_ignore_ascii_case(p))
}

fn pin_like(v: &str) -> bool {
    (3..=4).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}

/// A one-time code: 4–8 digits.
fn otp_like(v: &str) -> bool {
    (4..=8).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}

fn national_id_like(v: &str) -> bool {
    (5..=24).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b' ' | b'.' | b'/'))
        && v.bytes().filter(u8::is_ascii_digit).count() >= 5
}

fn phone_like(v: &str) -> bool {
    let digits = v.bytes().filter(u8::is_ascii_digit).count();
    (7..=15).contains(&digits)
        && v.len() <= 24
        && v.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b' ' | b'-' | b'.' | b'(' | b')'))
        && v.bytes().skip(1).all(|b| b != b'+')
}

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

// ------------------------------------------------------------------ masking

/// `v` with its letters and digits replaced by `*`, except the first `head` and the last
/// `tail` of them; separators stay.
fn mask_keep(v: &str, head: usize, tail: usize) -> String {
    let n = v.chars().filter(char::is_ascii_alphanumeric).count();
    let mut i = 0;
    v.chars()
        .map(|c| {
            if !c.is_ascii_alphanumeric() {
                return c;
            }
            i += 1;
            if i <= head || i > n.saturating_sub(tail) {
                c
            } else {
                '*'
            }
        })
        .collect()
}

/// A character of the local part of an address that masking takes for one: letters,
/// digits and `. _ + -`. RFC 5322 allows `/ = ? # ! $ & ' * ^ { | } ~` too, but in a URL
/// or an attack payload they belong to the text around the address, and masking
/// `?url=http://169.254.169.254/latest/?a@b.co` as `http:/***@b.co` would erase the target
/// from the log: an attacker could append `@x.io` to hide what they asked for.
fn email_local(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-')
}

/// An e-mail address as masking sees one: [`is_email`] with a local part of
/// [`email_local`] characters that doesn't start or end with a dot.
fn plain_email(s: &str) -> bool {
    let Some((local, _)) = s.split_once('@') else {
        return false;
    };
    local.bytes().all(email_local)
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && is_email(s)
}

/// `jane.doe@example.com` → `j***@example.com`.
fn mask_email(v: &str) -> String {
    match v.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => "***".into(),
    }
}

/// A token keeps its first 4 characters (`eyJh`, `AKIA`, `ghp_` tell the kind).
fn mask_secret(v: &str) -> String {
    if v.len() < 16 {
        return "********".into();
    }
    let head: String = v.chars().take(4).collect();
    format!("{head}********")
}

/// Where a value comes from, which decides the rules that apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    /// A query or form value under its name: every rule.
    Field,
    /// WAF evidence (the sample of a finding): an attack payload in a password field is
    /// evidence, not a password.
    Evidence,
    /// A path segment, named by the segment before it (`/cards/…`): what a value's look
    /// says, and a token after a credential word (`/reset/<token>`), so
    /// `/account/password/reset` stays readable.
    Segment,
}

/// Path segments after which a token is a credential (`/reset/<token>`,
/// `/invite/<token>`, `/share/<token>`).
const CREDENTIAL_SEGMENTS: &[&str] = &[
    "reset",
    "password",
    "token",
    "verify",
    "verification",
    "confirm",
    "confirmation",
    "activate",
    "activation",
    "invite",
    "invitation",
    "magic",
    "login",
    "signin",
    "auth",
    "session",
    "key",
    "apikey",
    "secret",
    "otp",
    "unsubscribe",
    "share",
    "hooks",
    "webhooks",
    "download",
];
/// Path segments after which a short run of digits is a one-time code (`/verify/123456`,
/// `/login/otp/482913`).
const OTP_SEGMENTS: &[&str] = &["otp", "verify", "verification", "mfa", "2fa", "totp"];

/// Longest class name kept from a serialised object.
const SERIALISED_CLASS: usize = 64;
/// The .NET BinaryFormatter stream header in base64. Only the header is kept: where the
/// first class name sits depends on the records before it.
const DOTNET_MAGIC: &str = "AAEAAAD/////";

/// The bytes that base64 text `v` starts with, at most `max` of them (standard or URL-safe
/// alphabet; decoding stops at the first other character).
fn base64_head(v: &str, max: usize) -> Vec<u8> {
    let sextet = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    };
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(max), 0u32, 0);
    for c in v.bytes() {
        let Some(s) = sextet(c) else { break };
        acc = (acc << 6) | u32::from(s);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            if out.len() == max {
                break;
            }
        }
    }
    out
}

/// A class name as serialisers write one: letters, digits and `_ $ . \ :`, not a value
/// that looks generated (a token in the class-name slot of a crafted object stays masked).
fn class_name(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= SERIALISED_CLASS
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.' | b'\\' | b':'))
        && std::str::from_utf8(b).is_ok_and(|s| !generated(s))
}

/// Whether `v` starts like a serialised value (Java, .NET, Ruby Marshal, a PHP object,
/// array or string): under a credential name it is masked as a token even where its
/// punctuation keeps it from looking like one (`O:64:"<token>":0:{}`).
fn serialised(v: &str) -> bool {
    let php = |p: &str| {
        v.strip_prefix(p).is_some_and(|r| {
            let d = r.bytes().take_while(u8::is_ascii_digit).count();
            d > 0 && r[d..].starts_with(':')
        })
    };
    ["rO0AB", "BAh", DOTNET_MAGIC]
        .iter()
        .any(|m| v.starts_with(m))
        || v.as_bytes()
            .get(..8)
            .is_some_and(|h| h.eq_ignore_ascii_case(b"aced0005"))
        || php("O:")
        || php("a:")
        || php("s:")
}

/// The length of the head of `v` to keep in WAF evidence when it is a serialised object:
/// the stream header and the first class name, which are the evidence of a
/// deserialisation attack, and never data. Kept only when the head decodes to a class
/// descriptor ([`class_name`]):
///
/// - Java (`rO0ABXNy…` in base64, `aced00057372…` in hex): `TC_OBJECT TC_CLASSDESC`,
///   the name's length and the name;
/// - Ruby Marshal (`BAhvO…`): an object, a symbol and its name;
/// - PHP (`O:8:"stdClass":…`): up to the class name;
/// - .NET BinaryFormatter: the 12-character header only.
///
/// A serialised string (`rO0ABXQ…`), a Python pickle or anything else is masked like any
/// token, since its first bytes can be data.
fn serialised_head(v: &str) -> Option<usize> {
    if let Some(rest) = v.strip_prefix("O:") {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let len: usize = rest[..digits].parse().ok()?;
        let name = rest[digits..].strip_prefix(":\"")?.as_bytes();
        let end = 2 + digits + 2 + len + 1;
        return (name.len() > len
            && name[len] == b'"'
            && class_name(&name[..len])
            && v.len() > end)
            .then_some(end);
    }
    if v.starts_with(DOTNET_MAGIC) {
        return (v.len() > DOTNET_MAGIC.len() + 8).then_some(DOTNET_MAGIC.len());
    }
    // (bytes of the stream, how many characters encode one byte, header length, the
    // offset and width of the name's length)
    let (bytes, per_byte) = if v.starts_with("rO0ABXNy") || v.starts_with("BAhvO") {
        (base64_head(v, 3 + 8 + SERIALISED_CLASS), 0)
    } else if v
        .as_bytes()
        .get(..12)
        .is_some_and(|h| h.eq_ignore_ascii_case(b"aced00057372"))
    {
        let hex = v.as_bytes().chunks(2).take(8 + SERIALISED_CLASS);
        let b: Vec<u8> = hex
            .map_while(|p| {
                std::str::from_utf8(p)
                    .ok()
                    .and_then(|p| u8::from_str_radix(p, 16).ok())
            })
            .collect();
        (b, 2)
    } else {
        return None;
    };
    let (start, len) = match bytes.as_slice() {
        // Java: AC ED 00 05 73 72, then a big-endian u16 length
        [0xAC, 0xED, 0x00, 0x05, 0x73, 0x72, hi, lo, ..] => {
            (8, (usize::from(*hi) << 8) | usize::from(*lo))
        }
        // Ruby: 04 08 'o' ':', then a Marshal integer (n + 5 for 0 < n < 123)
        [0x04, 0x08, b'o', b':', n, ..] if (6..128).contains(n) => (5, usize::from(*n) - 5),
        _ => return None,
    };
    let name = bytes.get(start..start + len)?;
    if !class_name(name) {
        return None;
    }
    let end_byte = start + len;
    let end = if per_byte == 2 {
        end_byte * 2
    } else {
        (end_byte * 4).div_ceil(3)
    };
    (v.len() > end + 8).then_some(end)
}

/// The masked form of `v` (the value of `name`) when it is sensitive.
fn mask_value(name: &str, v: &str, ctx: Ctx) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    let h = hint(name);
    if ctx == Ctx::Segment {
        let w = words(name);
        if has(&w, CREDENTIAL_SEGMENTS) && (token_like(v) || generated(v)) {
            return Some(mask_secret(v));
        }
        if has(&w, OTP_SEGMENTS) && otp_like(v) {
            return Some("******".into());
        }
    } else {
        if h.pin && pin_like(v) {
            return Some("***".into());
        }
        if h.otp && otp_like(v) && ctx == Ctx::Field {
            return Some("******".into());
        }
        if !h.not_secret {
            if ctx == Ctx::Field && h.password && password_like(v) {
                return Some("********".into());
            }
            if h.secret || h.key {
                if let Some(head) = serialised_head(v).filter(|_| ctx == Ctx::Evidence) {
                    return Some(format!("{}********", mask_text(&v[..head])));
                }
                if token_like(v) || serialised(v) {
                    return Some(mask_secret(v));
                }
            }
        }
        if (h.national_id && national_id_like(v)) || (h.phone && phone_like(v)) {
            return Some(mask_keep(v, 0, 2));
        }
    }
    // by its look alone, whatever the name says (an id-like name rules out a label, not
    // masking): Luhn and a scheme, or an IBAN's check digits
    if card(v).is_some() || iban(v) {
        return Some(mask_keep(v, 4, 4));
    }
    if v.contains('@') && plain_email(v) {
        return Some(mask_email(v));
    }
    match mask_text(v) {
        Cow::Owned(m) => Some(m),
        Cow::Borrowed(_) => None,
    }
}

/// Free text (a WAF sample, a user agent, a location or reason) with every card number,
/// IBAN, e-mail address and secret of a known format in it masked. Without a field name to
/// go by, a card-like number is masked whatever it is.
pub fn mask_text(t: &str) -> Cow<'_, str> {
    let b = t.as_bytes();
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    if !b.contains(&b'@') && digits < 13 && t.len() < 20 {
        return t.into();
    }
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    if t.len() >= 20 {
        for m in strong_secrets().find_iter(t) {
            spans.push((m.start(), m.end(), mask_secret(m.as_str())));
        }
    }
    let word = |c: u8| c.is_ascii_alphanumeric();
    // e-mail addresses around each `@`, with a conservative local part (see `email_local`)
    let domain = |c: u8| c.is_ascii_alphanumeric() || c == b'.' || c == b'-';
    for (at, _) in t.match_indices('@') {
        let mut s = at;
        while s > 0 && at - s < 64 && email_local(b[s - 1]) {
            s -= 1;
        }
        while s < at && b[s] == b'.' {
            s += 1;
        }
        let mut e = at + 1;
        while e < b.len() && domain(b[e]) {
            e += 1;
        }
        while e > at + 1 && b[e - 1] == b'.' {
            e -= 1;
        }
        let candidate = &t[s..e];
        if plain_email(candidate) {
            spans.push((s, e, mask_email(candidate)));
        }
    }
    // card numbers: runs of digits with single spaces or hyphens
    if digits >= 13 {
        let mut i = 0;
        while i < b.len() {
            if !b[i].is_ascii_digit() || (i > 0 && word(b[i - 1])) {
                i += 1;
                continue;
            }
            let mut e = i;
            while e < b.len()
                && (b[e].is_ascii_digit()
                    || (matches!(b[e], b' ' | b'-')
                        && b.get(e + 1).is_some_and(u8::is_ascii_digit)))
            {
                e += 1;
            }
            if (e == b.len() || !word(b[e])) && card(&t[i..e]).is_some() {
                spans.push((i, e, mask_keep(&t[i..e], 4, 4)));
            }
            i = e.max(i + 1);
        }
    }
    // IBANs: two letters and two digits, then the country's length
    for i in 0..(b.len() + 1).saturating_sub(15) {
        if !(b[i].is_ascii_uppercase()
            && b[i + 1].is_ascii_uppercase()
            && b[i + 2].is_ascii_digit()
            && b[i + 3].is_ascii_digit())
            || (i > 0 && word(b[i - 1]))
        {
            continue;
        }
        let Some(&(_, len)) = IBAN_LENGTHS
            .iter()
            .find(|(k, _)| k.as_bytes() == &b[i..i + 2])
        else {
            continue;
        };
        let (mut e, mut n) = (i, 0);
        while e < b.len() && n < len {
            if b[e].is_ascii_alphanumeric() {
                n += 1;
            } else if !(b[e] == b' ' && b.get(e + 1).is_some_and(u8::is_ascii_alphanumeric)) {
                break;
            }
            e += 1;
        }
        if n == len && (e == b.len() || !word(b[e])) && iban(&t[i..e]) {
            spans.push((i, e, mask_keep(&t[i..e], 4, 4)));
        }
    }
    if spans.is_empty() {
        return t.into();
    }
    spans.sort_by_key(|s| s.0);
    let mut out = String::with_capacity(t.len());
    let mut at = 0;
    for (s, e, m) in spans {
        if s < at {
            continue; // overlaps one already masked
        }
        out.push_str(&t[at..s]);
        out.push_str(&m);
        at = e;
    }
    out.push_str(&t[at..]);
    out.into()
}

/// A masked value percent-encoded for its place in a request target, so that masking
/// never changes the structure of the URL: everything but unreserved characters and the
/// harmless `* @ : ! $ ' ( ) ,` is encoded (`&`, `=`, `+`, `;`, `#`, `?`, `/`, `%`, controls,
/// non-ASCII). A space is `+` in a query, `%20` in a path.
fn encode(v: &str, query: bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(v.len() + 8);
    for b in v.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'*'
            | b'@'
            | b':'
            | b'!'
            | b'$'
            | b'\''
            | b'('
            | b')'
            | b',' => out.push(b as char),
            b' ' if query => out.push('+'),
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// A request target (`/path?query`) for the log: query values masked by their name and
/// look, path segments by their look (and a token after a credential segment such as
/// `/reset/`). A masked value is percent-encoded again, so the logged URL has the same
/// parameters and segments as the one received; everything else is logged as received.
pub fn mask_url(pq: &str) -> Cow<'_, str> {
    let (path, query) = match pq.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (pq, None),
    };
    let mut changed = false;
    let mut out = String::with_capacity(pq.len());
    let mut prev = "";
    // Past `/webhooks/` or `/hooks/` a secret may sit any number of segments further on
    // (`/webhooks/<provider>/<secret>`): the address is the credential, wherever it is.
    let mut hook = false;
    for (i, seg) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        // a `;jsessionid=<id>` path parameter (servlet URL rewriting)
        const JSESSIONID: &str = ";jsessionid=";
        if let Some(at) = seg.to_ascii_lowercase().find(JSESSIONID) {
            let start = at + JSESSIONID.len();
            let end = seg[start..].find(';').map_or(seg.len(), |e| start + e);
            if end > start {
                out.push_str(&seg[..start]);
                out.push_str(&mask_secret(&seg[start..end]));
                out.push_str(&seg[end..]);
                changed = true;
                prev = seg;
                continue;
            }
        }
        let decoded = if seg.contains('%') {
            Cow::Owned(form_decode(&seg.replace('+', "%2B")))
        } else {
            Cow::Borrowed(seg)
        };
        let masked = mask_value(&form_decode(prev), &decoded, Ctx::Segment)
            .or_else(|| mask_value("webhooks", &decoded, Ctx::Segment).filter(|_| hook));
        match masked {
            Some(m) => {
                out.push_str(&encode(&m, false));
                changed = true;
            }
            None => out.push_str(seg),
        }
        hook |= ["hooks", "webhooks"]
            .iter()
            .any(|h| decoded.eq_ignore_ascii_case(h));
        prev = seg;
    }
    if let Some(q) = query {
        out.push('?');
        for (i, pair) in q.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (Some(k), v),
                None => (None, pair),
            };
            if let Some(k) = k {
                out.push_str(k);
                out.push('=');
            }
            let name = k.map(form_decode).unwrap_or_default();
            match mask_value(&name, &form_decode(v), Ctx::Field) {
                Some(m) => {
                    out.push_str(&encode(&m, true));
                    changed = true;
                }
                None => out.push_str(v),
            }
        }
    }
    if changed { out.into() } else { pq.into() }
}

/// `t` with a run of 7 digits or more at its end (single spaces or hyphens between them)
/// masked but for its first 4 digits: where a value was cut, what is left of a card number
/// fails Luhn, so it is masked whatever it is.
fn mask_cut_digits(t: &str) -> Cow<'_, str> {
    let b = t.as_bytes();
    // the cut may land just after a separator
    let mut end = b.len();
    while end > 0 && matches!(b[end - 1], b' ' | b'-') {
        end -= 1;
    }
    let mut start = end;
    let mut digits = 0;
    while start > 0 {
        let c = b[start - 1];
        if c.is_ascii_digit() {
            digits += 1;
        } else if !(matches!(c, b' ' | b'-')
            && start >= 2
            && b[start - 2].is_ascii_digit()
            && start < end
            && b[start].is_ascii_digit())
        {
            break;
        }
        start -= 1;
    }
    if digits < 7 {
        return t.into();
    }
    let mut out = String::with_capacity(t.len());
    out.push_str(&t[..start]);
    let mut kept = 0;
    for c in t[start..].chars() {
        if c.is_ascii_digit() {
            kept += 1;
            out.push(if kept <= 4 { c } else { '*' });
        } else {
            out.push(c);
        }
    }
    out.into()
}

/// The sample of a WAF finding at the parameter `name`, masked. A sample of nearly
/// [`SAMPLE_BYTES`](pattern_guard::waf::SAMPLE_BYTES) may have been cut by the WAF: a long
/// digit run at its end is masked too, whatever it is.
pub fn mask_evidence<'a>(name: &str, sample: &'a str) -> Cow<'a, str> {
    let masked: Cow<'a, str> = match mask_value(name, sample, Ctx::Evidence) {
        Some(m) => m.into(),
        None => sample.into(),
    };
    if sample.len() + 3 < pattern_guard::waf::SAMPLE_BYTES {
        return masked;
    }
    match mask_cut_digits(&masked) {
        Cow::Owned(m) => m.into(),
        Cow::Borrowed(_) => masked,
    }
}

// ------------------------------------------------------------------ response sampling

/// Responses buffered or being classified at once, at most (each holds at most
/// `response_inspection.max_bytes`); beyond it, responses aren't sampled.
const MAX_BUSY: usize = 64;

/// Picks the responses to classify (`[api] classify_one_in`).
pub struct Classifier {
    one_in: u64,
    seen: AtomicU64,
    busy: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl Classifier {
    /// `None` when `[api] classify_one_in` is 0.
    pub fn new(cfg: &GatewayConfig) -> Option<Self> {
        (cfg.api.classify_one_in > 0).then(|| Self {
            one_in: cfg.api.classify_one_in,
            seen: AtomicU64::new(0),
            busy: Arc::new(AtomicUsize::new(0)),
            max_bytes: cfg.response_inspection.max_bytes.max(1024),
        })
    }

    /// Whether to classify the response to this request (1 in `one_in`, while fewer than
    /// `MAX_BUSY` are in progress). An unsampled request costs one atomic increment.
    pub(crate) fn sample(
        &self,
        state: &State,
        spec: Option<&ApiSpec>,
        method: &str,
        path_q: &str,
    ) -> Option<Sample> {
        if self.seen.fetch_add(1, Relaxed) % self.one_in != 0 {
            return None;
        }
        if self.busy.fetch_add(1, Relaxed) >= MAX_BUSY {
            self.busy.fetch_sub(1, Relaxed);
            return None;
        }
        Some(Sample {
            inventory: state.learned.inventory.clone(),
            metrics: state.runtime.metrics.clone(),
            route: state.learned.inventory.route_of(method, path_q, spec),
            max_bytes: self.max_bytes,
            busy: self.busy.clone(),
        })
    }
}

/// A response picked for classification.
pub(crate) struct Sample {
    inventory: Arc<Inventory>,
    metrics: Arc<Metrics>,
    route: String,
    max_bytes: usize,
    busy: Arc<AtomicUsize>,
}

impl Drop for Sample {
    fn drop(&mut self) {
        self.busy.fetch_sub(1, Relaxed);
    }
}

impl Sample {
    /// A JSON response the gateway can read (not compressed).
    pub(crate) fn wants(h: &HeaderMap) -> bool {
        let json = h
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
        let encoded = h
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|e| !e.eq_ignore_ascii_case("identity"));
        json && !encoded
    }

    /// Classifies `body` (cut to `max_bytes`) on a blocking thread and labels the route.
    pub(crate) fn finish(self, body: Bytes) {
        let body = body.slice(..body.len().min(self.max_bytes));
        // detached: nothing waits for it; the `Sample` it owns frees its slot when done
        // (outside a runtime, at shutdown, it is dropped unclassified)
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            drop(rt.spawn_blocking(move || {
                let bits = classify_json(&body);
                self.inventory.label(&self.route, bits);
                self.metrics.inc_classified(bits);
            }));
        }
    }

    /// The upstream body, passed on frame by frame as it arrives while its first
    /// `max_bytes` are copied; classified once they are in or the body ends.
    pub(crate) fn tee(self, body: Incoming) -> Tee {
        Tee {
            inner: body,
            buf: Vec::new(),
            sample: Some(self),
        }
    }
}

/// See [`Sample::tee`].
pub(crate) struct Tee {
    inner: Incoming,
    buf: Vec<u8>,
    sample: Option<Sample>,
}

impl Tee {
    fn finish(&mut self) {
        if let Some(s) = self.sample.take() {
            s.finish(Bytes::from(std::mem::take(&mut self.buf)));
        }
    }
}

/// A response cut short (the client went away) is classified as far as it got.
impl Drop for Tee {
    fn drop(&mut self) {
        self.finish();
    }
}

impl Body for Tee {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(data), Some(s)) = (frame.data_ref(), &this.sample) {
                    let room = s.max_bytes.saturating_sub(this.buf.len());
                    this.buf.extend_from_slice(&data[..data.len().min(room)]);
                    // hyper stops polling a body that says it has ended
                    if this.buf.len() >= s.max_bytes || this.inner.is_end_stream() {
                        this.finish();
                    }
                }
            }
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => this.sample = None, // a broken body isn't classified
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Class::*;

    #[test]
    fn names_give_hints() {
        assert_eq!(
            words("creditCardNumber"),
            ["credit", "card", "number"].map(String::from)
        );
        assert_eq!(words("X-API-Key"), ["x", "api", "key"].map(String::from));
        assert_eq!(words("SSN_last4"), ["ssn", "last4"].map(String::from));
        assert!(hint("card_number").card);
        assert!(hint("payment.card.number").card, "the parent names it");
        assert!(hint("cards[]").card, "plurals");
        assert!(hint("order_number").ident);
        assert!(hint("orders").ident);
        assert!(!hint("scorecard").card && !hint("cardinality").card);
        assert!(hint("x-api-key").secret && hint("clientSecret").secret);
        assert!(hint("api.key").secret, "with its parent");
        assert!(hint("password_policy").not_secret && hint("password_policy").password);
        assert!(hint("national_id").national_id && hint("SSN").national_id);
        assert!(
            !hint("classname").national_id,
            "`ssn` inside a word is not one"
        );
        assert!(hint("mobilePhone").phone && !hint("telemetry").phone);
        assert_eq!(hint(""), Hint::default());
        // `pass` alone or after an owner is a password; a boarding pass is not
        for n in ["pass", "user_pass", "newPw", "pw"] {
            assert!(hint(n).password, "{n}");
        }
        assert!(!hint("boarding_pass").password && !hint("passport").password);
        assert!(hint("key").key && hint("license_key").key && !hint("monkey").key);
        // an account is no identifier any more
        assert!(!hint("account_number").ident && !hint("bank_account").ident);
        assert!(hint("primaryAccountNumber").card);
    }

    #[test]
    fn card_numbers_need_luhn_a_scheme_and_context() {
        for v in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "5555555555554444",
            "2223003122003222",
            "378282246310005",
            "6011111111111117",
            "3530111333300000",
            "36227206271667",
            "6200000000000005",
        ] {
            assert!(card(v).is_some(), "{v}");
        }
        for v in [
            "4111111111111112",     // fails Luhn
            "1234567812345670",     // passes Luhn, no scheme starts with 1
            "9111111111111111",     // no scheme
            "411111111111111",      // a Visa is 13, 16 or 19 digits
            "4111  1111 1111 1111", // double space
            "4111 1111-1111 1111",  // mixed separators
            "4111111111111111 ",
            "41111111111111111111", // 20 digits
            "4111x111111111111",
        ] {
            assert!(card(v).is_none(), "{v}");
        }
        // context: a bare number needs a card-like name; an id-like name rules it out
        assert_eq!(classify("card_number", "4111111111111111"), Some(Card));
        assert_eq!(
            classify("payment.card.number", "4111111111111111"),
            Some(Card)
        );
        assert_eq!(
            classify("value", "4111 1111 1111 1111"),
            Some(Card),
            "grouped"
        );
        assert_eq!(classify("value", "4111111111111111"), None);
        // order numbers that pass Luhn by chance
        assert_eq!(classify("order_number", "4000000000000002"), None);
        assert_eq!(classify("orderId", "4000 0000 0000 0002"), None);
        assert_eq!(classify("card.id", "4111111111111111"), None);
        assert_eq!(classify("tracking", "4111111111111111"), None);
        // a card's name in full, and accounts that hold cards
        assert_eq!(
            classify("primaryAccountNumber", "4111111111111111"),
            Some(Card)
        );
        assert_eq!(
            classify("account.card_number", "4111111111111111"),
            Some(Card)
        );
        assert_eq!(
            classify("account_number", "4111 1111 1111 1111"),
            Some(Card)
        );
    }

    #[test]
    fn ibans_need_the_country_length_and_mod_97() {
        for v in [
            "DE89370400440532013000",
            "DE89 3704 0044 0532 0130 00",
            "GB82WEST12345698765432",
            "fr1420041010050500013m02606",
            "NO9386011117947",
        ] {
            assert!(iban(v), "{v}");
            assert_eq!(classify("iban", v), Some(Iban), "{v}");
        }
        for v in [
            "DE89370400440532013001", // check digits
            "DE8937040044053201300",  // length
            "ZZ89370400440532013000", // no such country
            "DE89  3704 0044 0532 0130 00",
            "DE89-3704-0044-0532-0130-00",
        ] {
            assert!(!iban(v), "{v}");
        }
        // the check digits are enough: no name rules an IBAN out
        for name in ["reference", "bank_account", "account_iban", "account"] {
            assert_eq!(
                classify(name, "DE89370400440532013000"),
                Some(Iban),
                "{name}"
            );
        }
        assert_eq!(classify("reference", "DE89370400440532013001"), None);
    }

    #[test]
    fn secrets_by_format_and_by_name() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(classify("data", jwt), Some(Secret), "a JWT anywhere");
        assert_eq!(classify("note", &format!("Bearer {jwt}")), Some(Secret));
        assert_eq!(classify("k", "AKIAIOSFODNN7EXAMPLE"), Some(Secret));
        assert_eq!(
            classify("k", "ghp_0123456789abcdefghijABCDEFGHIJ012345"),
            Some(Secret)
        );
        assert_eq!(
            classify("pem", "-----BEGIN PRIVATE KEY-----\nMIIEv..."),
            Some(Secret)
        );
        // by name: tokens with entropy, any real password, card codes
        assert_eq!(classify("api_key", "f3Kq8vZ1xR7mNw2pLs9T"), Some(Secret));
        assert_eq!(
            classify("access_token", "123e4567-e89b-12d3-a456-426614174000"),
            Some(Secret)
        );
        assert_eq!(classify("password", "hunter2"), Some(Secret));
        assert_eq!(
            classify("password_hash", "$2y$10$Jq7vK0bZ1rT9mWcXeYpQ8u"),
            Some(Secret)
        );
        assert_eq!(classify("cvv", "123"), Some(Secret));
        assert_eq!(classify("pass", "hunter2"), Some(Secret));
        assert_eq!(
            classify("data", "110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"),
            Some(Secret),
            "a Telegram bot token"
        );
        // near misses: UUIDs and base64 ids without a credential name, cursors, CSRF
        // tokens, words that describe a credential, placeholders, low entropy
        for (name, v) in [
            ("request_id", "123e4567-e89b-12d3-a456-426614174000"),
            ("id", "dGhpcyBpcyBhIGxvbmcgYmFzZTY0IGlk"),
            ("next_page_token", "CAEQAhoQZXlKcGJuUmxjbTVoYkNJNmRISjFaWDA"),
            ("cursor", "eyJvZmZzZXQiOjIwLCJsaW1pdCI6MTB9"),
            ("csrf_token", "f3Kq8vZ1xR7mNw2pLs9T"),
            ("token_type", "Bearer"),
            ("expires_at", "2026-11-27T10:00:00Z"),
            ("password", "********"),
            ("password", "[REDACTED]"),
            ("password_policy", "at least 12 characters"),
            ("password_changed_at", "2026-01-01"),
            ("api_key", "aaaaaaaaaaaaaaaaaaaa"),
            ("token", "<script>alert(1)</script>"),
            ("session", "' OR 1=1 -- comment here"),
            ("pin", "12345"),
        ] {
            assert_eq!(classify(name, v), None, "{name}={v}");
        }
    }

    #[test]
    fn national_ids_phones_and_emails() {
        assert_eq!(classify("ssn", "123-45-6789"), Some(NationalId));
        assert_eq!(classify("passport_number", "X1234567"), Some(NationalId));
        assert_eq!(classify("ssn_last4", "6789"), None);
        assert_eq!(classify("zip", "123-45-6789"), None, "needs the name");
        assert_eq!(classify("phone", "+44 20 7946 0958"), Some(Phone));
        assert_eq!(classify("mobileNumber", "(555) 010-9999"), Some(Phone));
        assert_eq!(classify("phone_verified", "true"), None);
        assert_eq!(classify("quantity", "4420794609"), None);
        assert_eq!(classify("phone", "+44 20 +7946"), None);
        assert_eq!(classify("owner", "jane.doe@example.com"), Some(Email));
        assert_eq!(classify("avatar", "logo@2x.png"), None);
        assert_eq!(classify("handle", "@jane"), None);
    }

    #[test]
    fn json_responses_are_labelled_by_their_most_sensitive_values() {
        let body = br#"{"users": [
            {"id": 4111111111111111, "email": "jane@example.com", "card": {"number": "4111111111111111", "cvv": "123"}},
            {"id": 2, "email": "bob@example.org", "phone": "+1 202 555 0143"}]}"#;
        let bits = classify_json(body);
        assert_eq!(Class::in_bits(bits), [Email, Phone, Secret, Card]);
        assert_eq!(Class::most_sensitive(bits), Some(Card));
        // a realistic order API: Luhn-valid order numbers, UUIDs, base64 cursors, prices
        let orders = br#"{"orders": [{"order_number": "4000000000000002", "id": "123e4567-e89b-12d3-a456-426614174000",
            "total": 12.5, "sku": "4111111111111111", "created_at": "2026-11-27T10:00:00Z"}],
            "next": "eyJvZmZzZXQiOjIwfQ==", "request_id": "dGhpcyBpcyBhIGxvbmcgYmFzZTY0IGlk"}"#;
        assert_eq!(classify_json(orders), 0);
        // cut at the inspection cap: what came before the cut still counts
        let cut = &br#"{"items": [{"iban": "DE89370400440532013000"}, {"iban": "DE89 3704"#[..];
        assert_eq!(Class::in_bits(classify_json(cut)), [Iban]);
        assert_eq!(classify_json(b"not json"), 0);
    }

    /// Time to classify a 256 KiB JSON response (the default cap) of user records.
    /// `cargo test --release -p pattern-guard-gateway --lib -- --ignored classify_speed --nocapture`
    #[test]
    #[ignore]
    fn measure_classify_speed() {
        let mut body = String::from("{\"users\": [");
        let mut i = 0u64;
        while body.len() < 256 * 1024 {
            body.push_str(&format!(
                r#"{{"id": {i}, "uuid": "123e4567-e89b-12d3-a456-{i:012}", "name": "User {i}", "email": "user{i}@example.com", "phone": "+44 20 7946 {:04}", "card": {{"number": "4111111111111111", "cvv": "123"}}, "created_at": "2026-11-27T10:00:00Z", "bio": "Likes coffee and long walks."}},"#,
                i % 10_000
            ));
            i += 1;
        }
        body.push_str("{}]}");
        let t = std::time::Instant::now();
        let mut bits = 0;
        for _ in 0..20 {
            bits = classify_json(body.as_bytes());
        }
        println!(
            "classify_json: {} KiB, {} records: {:.2?} each, classes {:?}",
            body.len() / 1024,
            i,
            t.elapsed() / 20,
            Class::in_bits(bits)
        );
    }

    #[test]
    fn masks_keep_enough_to_debug() {
        assert_eq!(mask_keep("4111111111111111", 4, 4), "4111********1111");
        assert_eq!(
            mask_keep("4111 1111 1111 1111", 4, 4),
            "4111 **** **** 1111"
        );
        assert_eq!(
            mask_keep("DE89 3704 0044 0532 0130 00", 4, 4),
            "DE89 **** **** **** **30 00"
        );
        assert_eq!(mask_keep("123-45-6789", 0, 2), "***-**-**89");
        assert_eq!(mask_email("jane.doe@example.com"), "j***@example.com");
        assert_eq!(mask_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA********");
        assert_eq!(mask_secret("short"), "********");
    }

    #[test]
    fn urls_are_masked_by_name_and_look() {
        let cases = [
            (
                "/pay?card=4111111111111111&email=jane%40example.com&q=coffee",
                "/pay?card=4111********1111&email=j***@example.com&q=coffee",
            ),
            ("/pay?cc=4111+1111+1111+1111", "/pay?cc=4111+****+****+1111"),
            ("/login?pass=hunter2", "/login?pass=********"),
            ("/x?key=f3Kq8vZ1xR7mNw2pLs9T", "/x?key=f3Kq********"),
            ("/reset/aB3dE5fG7hI9/confirm", "/reset/********/confirm"),
            ("/invite/V1StGXR8_Z5jdHi6B-myT", "/invite/V1St********"),
            (
                "/bot110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/sendMessage",
                "/bot1102********/sendMessage",
            ),
            // whatever the name says: an IBAN in an account path, a card under an id name
            (
                "/api/accounts/DE89370400440532013000/balance",
                "/api/accounts/DE89**************3000/balance",
            ),
            (
                "/x?account_number=4111111111111111",
                "/x?account_number=4111********1111",
            ),
            (
                "/orders/4000000000000002?page=2",
                "/orders/4000********0002?page=2",
            ),
            (
                "/x?order_id=4111111111111111&ts=1764237600000",
                "/x?order_id=4111********1111&ts=1764237600000",
            ),
            (
                "/login?user=jane&password=hunter2",
                "/login?user=jane&password=********",
            ),
            ("/cards/4111111111111111", "/cards/4111********1111"),
            (
                "/users/jane%40example.com/orders",
                "/users/j***@example.com/orders",
            ),
            ("/x?4111111111111111", "/x?4111********1111"),
            (
                "/x?ssn=123-45-6789&phone=%2B442079460958",
                "/x?ssn=***-**-**89&phone=%2B**********58",
            ),
            ("/x?api_key=f3Kq8vZ1xR7mNw2pLs9T", "/x?api_key=f3Kq********"),
            (
                "/x?iban=DE89370400440532013000",
                "/x?iban=DE89**************3000",
            ),
        ];
        for (url, want) in cases {
            assert_eq!(mask_url(url), want, "{url}");
        }
        // unchanged: ids, timestamps, words after `password`, plain URLs, names that look
        // like credentials but hold words
        for url in [
            "/orders/40000000?page=2",
            "/x?order_id=17&ts=1764237600000",
            "/account/password/reset",
            "/reset/password",
            "/x?boarding_pass=hunter2&key=enter&sort_key=name",
            "/search?q=O%27Brien&page=3",
            "/img/logo@2x.png",
            "/",
        ] {
            assert!(matches!(mask_url(url), Cow::Borrowed(_)), "{url}");
        }
    }

    #[test]
    fn free_text_and_evidence() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc";
        assert_eq!(
            mask_text(&format!(
                "card 4111-1111-1111-1111, mail jane@example.com, {jwt}"
            )),
            "card 4111-****-****-1111, mail j***@example.com, eyJh********"
        );
        assert_eq!(
            mask_text("pay to DE89 3704 0044 0532 0130 00 now"),
            "pay to DE89 **** **** **** **30 00 now"
        );
        assert_eq!(
            mask_text("iban NO9386011117947"),
            "iban NO93*******7947",
            "at the end"
        );
        assert_eq!(mask_text("NO9386011117947"), "NO93*******7947");
        for t in [
            "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
            "' OR 1=1 --",
            "id 41111111111111110000", // too many digits for a card
            "a4111111111111111",
        ] {
            assert!(matches!(mask_text(t), Cow::Borrowed(_)), "{t}");
        }
        // evidence: an attack in a password field stays readable; a card inside it doesn't
        assert_eq!(mask_evidence("password", "' OR 1=1 --"), "' OR 1=1 --");
        assert_eq!(
            mask_evidence("card", "4111111111111111' OR '1'='1"),
            "4111********1111' OR '1'='1"
        );
        assert_eq!(mask_evidence("cvv", "123"), "***");
        assert_eq!(mask_evidence("sid", "f3Kq8vZ1xR7mNw2pLs9T"), "f3Kq********");
        // a serialised object keeps its stream header and first class name (the evidence of
        // a deserialisation attack), not the rest
        let java = "rO0ABXNyABdqYXZhLnV0aWwuUHJpb3JpdHlRdWV1ZZTaMLT7P4KxAwACSQAEc2l6ZUwACmNvbXBhcmF0b3J0ABZMamF2YS91dGlsL0NvbXBhcmF0b3I7eHAAAAACc3IAK29yZy5hcGFjaGU";
        let m = mask_evidence("JSESSIONID", java);
        // AC ED 00 05 73 72 00 17 "java.util.PriorityQueue": 31 bytes, 42 characters
        assert_eq!(m, format!("{}********", &java[..42]));
        assert_eq!(
            base64_head(&java[..42], 64)[8..],
            *b"java.util.PriorityQueue"
        );
        let hex =
            "aced0005737200176a6176612e7574696c2e5072696f72697479517565756594da30b4fb3f82b103";
        assert_eq!(
            mask_evidence("JSESSIONID", hex),
            format!("{}********", &hex[..62])
        );
        let ruby = "BAhvOhVHZW06OlJlcXVpcmVtZW50BjoQQHJlcXVpcmVtZW50c1sGWwdJIgc+PQY6BkVUVToRR2VtOjpWZXJzaW9u";
        assert_eq!(
            mask_evidence("session", ruby),
            format!("{}********", &ruby[..28]),
            "Ruby Marshal: the object's class, Gem::Requirement"
        );
        assert_eq!(base64_head(&ruby[..28], 64)[5..], *b"Gem::Requirement");
        assert_eq!(
            mask_evidence(
                "session",
                "AAEAAAD/////AQAAAAAAAAAMAgAAAElTeXN0ZW0sIFZlcnNpb249NC4wLjAuMA"
            ),
            "AAEAAAD/////********",
            ".NET: the stream header only"
        );
        // what isn't a class descriptor is masked like a token: a serialised string, a
        // token in the class-name slot, an address where a class name should be
        for v in [
            "rO0ABXQAQGFCM2RFNWZHN2hJOWtMMW1OMm9QM3FSNHNUNXVWNndYN3laOGFCM2RFNWZHN2hJOWtMMW1OMm9QM3FSNHNUNXU=",
            "rO0ABXNyAAxhQjNkRTVmRzdoSTkAAAAAAAAAAAIAAHhw",
            "rO0ABXNyABxqYW5lLmRvZUBleGFtcGxlLmNvbS5Qcm9maWxlESIRIhEiESIRIhEiESIRIg==",
        ] {
            assert_eq!(mask_evidence("token", v), "rO0A********", "{v}");
        }
        assert_eq!(
            mask_evidence("session", r#"O:8:"stdClass":1:{s:4:"user";s:5:"admin";}"#),
            r#"O:8:"stdClass"********"#,
            "a PHP object keeps its class name only"
        );
        assert_eq!(
            mask_evidence("session", r#"O:24:"aB3dE5fG7hI9aB3dE5fG7hI9":0:{}"#),
            "O:24********",
            "a token as a PHP class name is masked"
        );
        assert_eq!(
            mask_evidence("session", r#"O:99:"x":1:{}"#),
            "********",
            "a length that doesn't fit: masked as a serialised value"
        );
        assert!(!serialised("Overview: 3 items") && serialised(r#"a:1:{i:0;s:1:"x";}"#));
        // a Python pickle can hold data from its first bytes: masked like any token
        assert_eq!(
            mask_evidence("session", "gASVJQAAAAAAAAB9lIwEdXNlcpSMBWFsaWNllHMu"),
            "gASV********"
        );
        assert_eq!(
            mask_url(&format!("/x?session={java}")),
            "/x?session=rO0A********",
            "only evidence keeps it"
        );
        // a sample the WAF cut: what is left of a card fails Luhn, and is masked anyway
        let cut = format!("{}' OR 1=1 -- 4111 1111 1111 11", "x".repeat(SAMPLE - 29));
        assert_eq!(cut.len(), SAMPLE);
        assert!(mask_evidence("q", &cut).ends_with("-- 4111 **** **** **"));
        let cut = format!("{}41111111111111 ", "y".repeat(SAMPLE - 15));
        assert!(mask_evidence("q", &cut).ends_with("y4111********** "));
        // a short sample is whole: a number that isn't a card stays
        assert_eq!(mask_evidence("q", "id 41111111111111"), "id 41111111111111");
        let short = format!("{} 12345", "x".repeat(SAMPLE - 6));
        assert_eq!(mask_evidence("q", &short), short, "too few digits");
    }

    const SAMPLE: usize = pattern_guard::waf::SAMPLE_BYTES;

    #[test]
    fn masked_urls_keep_their_structure() {
        for (url, want) in [
            // an encoded `&` and `=` stay encoded: no parameter the client didn't send
            (
                "/s?q=x%26role%3Dadmin%20a@b.co",
                "/s?q=x%26role%3Dadmin+a***@b.co",
            ),
            // `#`, `/`, `?`, `+` and `%` in a masked value
            (
                "/s?q=a%23b%2Fc%3Fd%2Be%25f%20jane@example.com",
                "/s?q=a%23b%2Fc%3Fd%2Be%25f+j***@example.com",
            ),
            // a path segment: an encoded `/` doesn't become a new segment
            (
                "/u/a%2F..%2Fb%204111111111111111/orders",
                "/u/a%2F..%2Fb%204111********1111/orders",
            ),
            (
                "/u/x%2F..%2Fjane%40example.com/orders",
                "/u/x%2F..%2Fj***@example.com/orders",
            ),
            (
                "/u/%E2%82%AC%20jane@example.com",
                "/u/%E2%82%AC%20j***@example.com",
            ),
        ] {
            let got = mask_url(url);
            assert_eq!(got, want, "{url}");
            let count = |s: &str, c: char| s.matches(c).count();
            for c in ['&', '=', '/', '?', '#'] {
                assert_eq!(count(&got, c), count(url, c), "{c} in {url}");
            }
        }
    }

    #[test]
    fn more_credentials_in_urls() {
        for (url, want) in [
            ("/x?otp=482913", "/x?otp=******"),
            ("/x?mfa_code=123456", "/x?mfa_code=******"),
            ("/x?verificationCode=90210", "/x?verificationCode=******"),
            ("/verify/123456", "/verify/******"),
            ("/login/otp/482913", "/login/otp/******"),
            ("/x?db_root_pass=hunter2", "/x?db_root_pass=********"),
            ("/x?wifi_pass=hunter2", "/x?wifi_pass=********"),
            ("/hooks/T1aB2cD3eF4gH5iJ6kL7mN8o", "/hooks/T1aB********"),
            // a provider's name first, the secret after it (a live deployment's supplier
            // webhook was logged in clear: LIVE-FINDINGS A-6); under a version prefix too
            (
                "/webhooks/supplier/9f86d081884c7d659a2feaa0c55ad015",
                "/webhooks/supplier/9f86********",
            ),
            (
                "/v2/webhooks/supplier/9f86d081884c7d659a2feaa0c55ad015?x=1",
                "/v2/webhooks/supplier/9f86********?x=1",
            ),
            (
                "/hooks/a/b/T1aB2cD3eF4gH5iJ6kL7mN8o/events",
                "/hooks/a/b/T1aB********/events",
            ),
            // words after it are not secrets
            ("/webhooks/wallet/fib", "/webhooks/wallet/fib"),
            ("/webhooks/esim-go/usage", "/webhooks/esim-go/usage"),
            ("/webhooks/triposim/events", "/webhooks/triposim/events"),
            (
                "/index.jsp;jsessionid=A1B2C3D4E5F6A7B8C9D0E1F2?x=1",
                "/index.jsp;jsessionid=A1B2********?x=1",
            ),
        ] {
            assert_eq!(mask_url(url), want, "{url}");
        }
        // left alone: an order number after `verify`-less segments, a boarding pass, page
        // numbers
        for url in [
            "/orders/123456",
            "/x?boarding_pass=AB12",
            "/x?page=1234",
            "/download/42",
        ] {
            assert_eq!(mask_url(url), url);
        }
    }

    #[test]
    fn an_appended_address_hides_nothing() {
        // the target of an SSRF, a redirect or an XSS source stays in the log: only the
        // address itself is masked
        let url = mask_url("/fetch?url=http://169.254.169.254/latest/meta-data/iam/?a@b.co");
        assert!(
            url.contains("169.254.169.254") && url.contains("meta-data"),
            "{url}"
        );
        assert!(url.ends_with("a***@b.co"), "{url}");
        let url = mask_url("/login?next=https://evil.example/phish@x.io");
        assert!(url.contains("evil.example"), "{url}");
        let xss = "<img src=//attacker.example/x.png?c@d.co onerror=alert(1)>";
        let m = mask_evidence("q", xss);
        assert!(
            m.contains("attacker.example") && m.contains("onerror"),
            "{m}"
        );
        assert_eq!(
            mask_evidence("q", "http://169.254.169.254/latest/?a@b.co"),
            "http://169.254.169.254/latest/?a***@b.co"
        );
        // plain addresses are still masked, in values and in text
        assert_eq!(
            mask_url("/u?email=jane.doe%2Btag@example.com"),
            "/u?email=j***@example.com"
        );
        assert_eq!(
            mask_text("contact jane_doe-1@mail.example.org now"),
            "contact j***@mail.example.org now"
        );
        // a local part RFC 5322 allows but a URL would use is left to the URL
        assert!(!plain_email("a/b@example.com") && !plain_email(".a@example.com"));
        assert!(plain_email("a.b+c@example.com"));
    }
}
