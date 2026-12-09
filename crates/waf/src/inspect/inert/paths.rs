//! A value that is one file path, and what a NUL byte in a value cuts short.

use crate::decode::from_root_dir;

/// A value that is one file path and nothing else: no whitespace, starting like an
/// absolute, home, relative or drive path, a `file:` URL, or a top directory of the file
/// system's root without the `/` before it (`etc/shadow`, `proc\self\environ`).
pub(in crate::inspect) fn path_value(v: &str) -> bool {
    let v = v.trim();
    let b = v.as_bytes();
    v.len() >= 4
        && !v.chars().any(char::is_whitespace)
        && (v.starts_with('/')
            || v.starts_with('\\')
            || v.starts_with("~/")
            || v.starts_with("./")
            || v.starts_with("../")
            || v.starts_with('.')
            || v.starts_with("file:")
            || (b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\'))
            || from_root_dir(v))
}

/// Whether the first NUL in `v` (decoded) ends what reads as a file name or path: the part
/// a C-level file API keeps when it stops at the NUL (`shell.php` of `shell.php\0.jpg`,
/// `../x` of `../x\0`), the only thing a NUL does in a JSON string that other indicators
/// don't see. That part is at most 4 096 bytes (`PATH_MAX`), has a `.`, `/` or `\` in it (a
/// name with an extension, or a path), and holds no control characters, `<` `>` `"` `|`
/// (which a Windows file name can't hold), `;` or backtick. Binary data sent as a JSON
/// string and bot-manager sensor strings (`2;0;…`, random punctuation with a `%00` by
/// chance) have a NUL after other text.
pub(in crate::inspect) fn nul_ends_a_path(v: &str) -> bool {
    let Some(end) = v.find('\0') else {
        return false;
    };
    let before = &v[..end];
    !before.is_empty()
        && before.len() <= 4096
        && before.contains(['.', '/', '\\'])
        && !before
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | ';' | '`'))
}

/// Whether control characters (other than white space, which `v`, decoded, holds as
/// spaces) come before the first NUL in `v`: binary data (a gzip header read as a form
/// field's name, a cookie of raw bytes), not a path that the NUL cuts short, since no file
/// an attacker wants to reach has a control character in its name.
pub(in crate::inspect) fn nul_in_binary(v: &str) -> bool {
    v.find('\0')
        .is_some_and(|end| v[..end].chars().any(char::is_control))
}
