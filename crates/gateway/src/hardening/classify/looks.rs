//! What a value looks like: a secret of a known format, a token, a password, a PIN, a
//! one-time code, a national id, a phone number.

use std::sync::OnceLock;

use regex::Regex;

use crate::hardening::leaks::{AWS_ACCESS_KEY, PRIVATE_KEY};
use crate::observability::template::entropy;

const JWT: &str = r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*";
const VENDOR_KEYS: &str = r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|(sk|rk)_live_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35})";
/// A Telegram bot token, also inside a `/bot<token>/` path segment (no word boundary).
const TELEGRAM_BOT: &str = r"[0-9]{8,10}:AA[A-Za-z0-9_-]{32,33}";

/// Secrets recognised by their format alone: JWTs, AWS access keys (shared with
/// `leaks`), GitHub, GitLab, Slack, Stripe, Google keys and Telegram bot tokens.
pub(super) fn strong_secrets() -> &'static Regex {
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
pub(super) fn strong_secret(v: &str) -> bool {
    v.len() >= 20
        && (strong_secrets().is_match(v)
            || (v.contains("PRIVATE KEY-----") && private_key().is_match(v)))
}

/// A token: 16–4096 characters of a token alphabet (base64, base64url, hex, JWT, hash
/// formats), two of lower case, upper case and digits, and ≥ 3 bits of entropy per
/// character. Code, SQL and prose are not (quotes, spaces, brackets).
pub(super) fn token_like(v: &str) -> bool {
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
pub(super) fn password_like(v: &str) -> bool {
    let t = v.trim();
    !t.is_empty()
        && t.len() <= 1024
        && !t.bytes().all(|b| b == t.as_bytes()[0])
        && !PLACEHOLDERS.iter().any(|p| t.eq_ignore_ascii_case(p))
}

pub(super) fn pin_like(v: &str) -> bool {
    (3..=4).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}

/// A one-time code: 4–8 digits.
pub(super) fn otp_like(v: &str) -> bool {
    (4..=8).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn national_id_like(v: &str) -> bool {
    (5..=24).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b' ' | b'.' | b'/'))
        && v.bytes().filter(u8::is_ascii_digit).count() >= 5
}

pub(super) fn phone_like(v: &str) -> bool {
    let digits = v.bytes().filter(u8::is_ascii_digit).count();
    (7..=15).contains(&digits)
        && v.len() <= 24
        && v.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'+' | b' ' | b'-' | b'.' | b'(' | b')'))
        && v.bytes().skip(1).all(|b| b != b'+')
}
