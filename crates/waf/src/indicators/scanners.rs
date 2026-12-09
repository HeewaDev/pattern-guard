//! Security scanners: their out-of-band callback hosts.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn scanners() -> Vec<Indicator> {
    vec![
        // ---- security scanners ----
        // an out-of-band callback host of interactsh or Burp Collaborator (what Nuclei,
        // ZAP and Burp put into a payload to see whether it is fetched): a correlation id
        // of 20 or more letters and digits under the service's domain
        i(
            Scanner,
            "oast_callback_host",
            7.0,
            r"\b[a-z0-9]{20,}\.(oast\.(pro|live|site|online|fun|me)|interact\.sh|interactsh\.com|oastify\.com|burpcollaborator\.net)\b",
        ),
    ]
}
