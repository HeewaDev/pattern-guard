//! What `[[operations]]` and `[[logins]]` read from a request: the route they apply to,
//! and identifiers from a header, cookie, query parameter, form field or JSON field.
//!
//! Body identifiers (`form:` / `json:`) are read the way applications read them, not
//! by the declared content type alone (see `Body`), so switching the Content-Type
//! does not hide an account from the counters.
//!
//! Identifiers are hashed ([`hash`]: SHA-256, 64 bits kept); tokens and user names are
//! never stored or logged.

use sha2::{Digest, Sha256};

mod body;
mod field;
mod json;
mod params;
mod route;
#[cfg(test)]
mod tests;

pub(super) use body::Body;
pub(super) use field::Field;
pub(super) use params::{any_value, each_value, pollution_key_is};
pub(super) use route::Route;

/// `Authorization` schemes whose credentials a browser keeps and sends by itself.
pub(super) const AMBIENT_AUTH: &[&str] = &["basic", "digest", "negotiate", "ntlm"];

/// SHA-256 of `scope` and `value`, 64 bits kept: how identifiers are stored.
pub(crate) fn hash(scope: &str, value: &str) -> u64 {
    let d = Sha256::new()
        .chain_update(scope.as_bytes())
        .chain_update([0u8])
        .chain_update(value.as_bytes())
        .finalize();
    u64::from_be_bytes(d[..8].try_into().expect("8 bytes"))
}
