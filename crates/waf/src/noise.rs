//! Random text: a bot manager's sensor string, a random token, a binary body read as
//! text. Its punctuation reads as code by chance (a quote before a comment, `$(…)`,
//! `<?=`, `@{[`, `;w>j|`, `<x/onabc=`) but it never spells a language's words: in random
//! text an indicator made of punctuation counts only beside a word only that language
//! says (`sql/noise.rs`, `shell/`, `inspect/score/noise.rs`).

/// Characters per window in which random text is told from text with a structure.
const WINDOW: usize = 64;
/// Different symbols a window of random text holds at least: printable noise has about
/// 16 in 64 characters (13 with a quote every few, 11 or 12 in tokens drawn mostly from
/// letters), a binary body many more. JSON (`{":,[]}`), a URL (`:/?=&%.#`), prose and
/// SQL injections use fewer than 9.
const SYMBOLS: usize = 9;
/// Shortest value read as random text: two windows.
const MIN_LEN: usize = 2 * WINDOW;

/// Whether `v` is random text: at least [`MIN_LEN`] bytes, two in three of its windows
/// of [`WINDOW`] characters holding [`SYMBOLS`] different symbols or more (characters
/// that are no letter, digit, white space or `_`).
pub(crate) fn random_text(v: &str) -> bool {
    if v.len() < MIN_LEN {
        return false;
    }
    let (mut windows, mut noisy) = (0usize, 0usize);
    let mut seen: Vec<char> = Vec::with_capacity(SYMBOLS);
    let mut n = 0;
    for c in v.chars() {
        if symbol(c) && seen.len() < SYMBOLS && !seen.contains(&c) {
            seen.push(c);
        }
        n += 1;
        if n == WINDOW {
            windows += 1;
            noisy += usize::from(seen.len() >= SYMBOLS);
            seen.clear();
            n = 0;
        }
    }
    windows >= 2 && noisy * 3 >= windows * 2
}

/// A character that is no letter, digit, white space or `_`.
pub(crate) fn symbol(c: char) -> bool {
    !(c.is_alphanumeric() || c.is_whitespace() || c == '_')
}
