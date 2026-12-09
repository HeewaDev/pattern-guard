//! Windows arguments with the backslashes gone: drive and environment-variable paths,
//! and `reg` and `type`, commands only with a registry key or a Windows path.

use super::chars::file_chars;
use super::words::REG_VERBS;

/// A Windows path from a drive, as it is left once the backslashes are gone: `c:` for
/// `c:\`, `c:windows` for `c:\windows`.
pub(super) fn drive_path(a: &str) -> bool {
    let b = a.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && file_chars(a)
}

/// The Windows command `base` runs where its name is too common a word to be one alone:
/// `reg` with a verb and a registry key (`reg add hklm\…`, `reg save hklm\sam x`), `type`
/// with a Windows path (`type c:\boot.ini`, `type %systemroot%\repair\sam`).
pub(super) fn windows_builtin(base: &str, args: &[&str]) -> Option<&'static str> {
    match (base, args) {
        ("reg", [verb, key, ..]) if REG_VERBS.contains(verb) && key.starts_with("hk") => {
            Some("reg")
        }
        ("type", [path, ..]) if drive_path(path) || env_path(path) => Some("type"),
        _ => None,
    }
}

/// A Windows path from an environment variable: `%systemroot%repairsam` for
/// `%systemroot%\repair\sam` (the backslashes are gone).
fn env_path(a: &str) -> bool {
    a.strip_prefix('%')
        .and_then(|r| r.split_once('%'))
        .is_some_and(|(var, _)| {
            !var.is_empty() && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        && file_chars(a)
}
