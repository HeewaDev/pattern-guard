//! Byte classes: what a shell removes or expands inside a word, wildcards, the bytes of
//! a command name, and what file names are made of.

/// Bytes a shell removes or expands inside a word (quotes, escapes, expansions, classes).
pub(super) const SPECIAL: [bool; 256] = byte_set(b"'\"\\^$`<>[");

/// Bytes of a wildcard.
pub(super) const WILDCARD: [bool; 256] = byte_set(b"?*[");

/// Bytes of a (lower-cased) command name, and those `strip` may remove around it.
pub(super) const NAME_OR_REMOVED: [bool; 256] =
    byte_set(b"abcdefghijklmnopqrstuvwxyz0123456789_./+-'\"\\^$`<>(){}[]@*");

const fn byte_set(bytes: &[u8]) -> [bool; 256] {
    let mut set = [false; 256];
    let mut i = 0;
    while i < bytes.len() {
        set[bytes[i] as usize] = true;
        i += 1;
    }
    set
}

/// Whether `s` is made of what file names, paths, flags and URLs are made of (and
/// wildcards): letters (also non-ASCII ones), digits and `._/~+:@%=,-*?[]!`.
pub(super) fn file_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || !b.is_ascii() || b"._/~+:@%=,-*?[]!".contains(&b))
}
