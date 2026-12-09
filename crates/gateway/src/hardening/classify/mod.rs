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
//!
//! [`Inventory::sensitivity`]: crate::observability::inventory::Inventory::sensitivity

mod card;
mod hint;
mod iban;
mod labels;
mod looks;
mod mask;
mod sample;
mod serialised;
#[cfg(test)]
mod tests;
mod url;
mod words;

pub use card::card;
pub use iban::iban;
pub use labels::{classify, classify_json};
pub use mask::{mask_evidence, mask_text};
pub use sample::Classifier;
pub(crate) use sample::Sample;
pub use url::mask_url;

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
