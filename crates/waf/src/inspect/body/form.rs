//! Form bodies (`name=value&…`), and the name–value pairs they share with query strings.

use crate::decode::percent_decode;
use crate::inspect::scan::Scan;
use crate::inspect::text::truncate;
use crate::inspect::{Finding, Inspector};

impl Inspector {
    /// `name=value&…` pairs: names (also collected for session-fixation detection) and
    /// values, with `+` as a space.
    pub(super) fn inspect_form(
        &self,
        scan: &Scan,
        text: &str,
        names: &mut Vec<String>,
        out: &mut Vec<Finding>,
    ) {
        for (k, v) in form_pairs(text) {
            names.push(decode_name(k).to_ascii_lowercase());
            out.extend(self.scan_value(scan, "body-name", k, true));
            out.extend(self.scan_value(scan, &format!("body:{}", decode_name(k)), v, true));
        }
    }
}

/// Text that reads as `application/x-www-form-urlencoded`: it starts with a parameter
/// name and `=` (`a=1&b=2`, `user[name]=x`), as PHP's `parse_str` would read it.
pub(super) fn form_like(t: &str) -> bool {
    let b = t.as_bytes();
    match b.iter().take(257).position(|&c| c == b'=') {
        Some(n) if n > 0 => b[..n]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || b"_-.[]%+*~:".contains(&c)),
        _ => false,
    }
}

pub(in crate::inspect) fn form_pairs(s: &str) -> impl Iterator<Item = (&str, &str)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
}

pub(in crate::inspect) fn decode_name(k: &str) -> String {
    let d = percent_decode(k, true);
    truncate(&d, 64).to_string()
}
