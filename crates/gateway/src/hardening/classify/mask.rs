//! Masking for the decision log: a value by its name and look, free text, WAF evidence.

use std::borrow::Cow;

use super::card::card;
use super::hint::{has, hint, words};
use super::iban::{IBAN_LENGTHS, iban};
use super::looks::{
    national_id_like, otp_like, password_like, phone_like, pin_like, strong_secrets, token_like,
};
use super::serialised::{serialised, serialised_head};
use super::words::{CREDENTIAL_SEGMENTS, OTP_SEGMENTS};
use crate::observability::discovery::is_email;
use crate::observability::template::generated;

/// `v` with its letters and digits replaced by `*`, except the first `head` and the last
/// `tail` of them; separators stay.
pub(super) fn mask_keep(v: &str, head: usize, tail: usize) -> String {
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
pub(super) fn plain_email(s: &str) -> bool {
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
pub(super) fn mask_email(v: &str) -> String {
    match v.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => "***".into(),
    }
}

/// A token keeps its first 4 characters (`eyJh`, `AKIA`, `ghp_` tell the kind).
pub(super) fn mask_secret(v: &str) -> String {
    if v.len() < 16 {
        return "********".into();
    }
    let head: String = v.chars().take(4).collect();
    format!("{head}********")
}

/// Where a value comes from, which decides the rules that apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ctx {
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

/// The masked form of `v` (the value of `name`) when it is sensitive.
pub(super) fn mask_value(name: &str, v: &str, ctx: Ctx) -> Option<String> {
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
