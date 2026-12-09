//! Server-side request forgery.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn ssrf() -> Vec<Indicator> {
    vec![
        // ---- server-side request forgery ----
        i(
            Ssrf,
            "cloud_metadata",
            8.0,
            r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|\b100\.100\.100\.200\b|\bfd00:ec2::254\b|/latest/meta-data",
        ),
        i(
            Ssrf,
            "dangerous_scheme",
            7.0,
            r"\b(gopher|dict|ldap|tftp|jar|netdoc|expect|phar|local_file)://",
        ),
        i(Ssrf, "file_scheme", 6.0, r"\bfile://"),
        // a whole value that Java's `URL` opens as an archive entry (`jar:http://x/a.zip!/b`,
        // `jar:file:/app.jar!/x`) or as a file behind the `url:` prefix it strips
        // (`url:file:///etc/passwd`, past a check for `file:` at the start). A stack trace
        // that mentions `jar:file:…!/` has words around it.
        i(
            Ssrf,
            "java_url_wrapper",
            7.0,
            r"^\s*(url:)?jar:[a-z][a-z0-9+.\-]*:[^\s!]*!|^\s*url:(file|jar|netdoc):",
        ),
        i(
            Ssrf,
            "internal_url",
            5.0,
            r"\bhttps?://(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|0x7f\w*|2130706433|\[::1?\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)",
        ),
    ]
}
