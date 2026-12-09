//! Look-alike characters folded to the HTML or path syntax they stand for.

/// Characters that browsers, IIS "best fit" mapping or 7-bit stripping turn into HTML
/// syntax: full-width and angle-quote brackets, `¼`/`¾` (0xBC/0xBE with the high bit
/// removed are `<`/`>`), `¢` (`"`). Returns `None` when the value has none of them.
pub(crate) fn fold_html_lookalikes(s: &str) -> Option<String> {
    let map = |c: char| -> Option<char> {
        Some(match c {
            '\u{ff1c}' | '\u{2039}' | '\u{ab}' | '\u{bc}' | '\u{fe64}' | '\u{2329}'
            | '\u{3008}' => '<',
            '\u{ff1e}' | '\u{203a}' | '\u{bb}' | '\u{be}' | '\u{fe65}' | '\u{232a}'
            | '\u{3009}' => '>',
            '\u{a2}' | '\u{ff02}' => '"',
            '\u{ff07}' | '\u{2019}' | '\u{2018}' | '\u{201b}' | '\u{2032}' | '\u{02bc}' => '\'',
            '\u{ff0f}' => '/',
            '\u{ff08}' => '(',
            '\u{ff09}' => ')',
            '\u{ff1d}' => '=',
            _ => return None,
        })
    };
    if s.is_ascii() || !s.chars().any(|c| map(c).is_some()) {
        return None;
    }
    Some(s.chars().map(|c| map(c).unwrap_or(c)).collect())
}

/// Look-alike dots and slashes folded to ASCII: full-width `．` `／` `＼`, division slash
/// `∕` (`%u2215`), one-dot leader `․`, small full stop `﹒`, and the hex notation `0x2e`
/// `0x2f` `0x5c`. Windows best-fit mapping and some path canonicalisers turn these into
/// `../`. Returns `None` when the value has none of them.
pub(crate) fn fold_path_lookalikes(s: &str) -> Option<String> {
    let map = |c: char| -> Option<char> {
        Some(match c {
            '\u{ff0e}' | '\u{2024}' | '\u{fe52}' => '.',
            '\u{2215}' | '\u{2044}' | '\u{ff0f}' | '\u{29f8}' => '/',
            '\u{ff3c}' | '\u{2216}' | '\u{fe68}' | '\u{29f9}' => '\\',
            _ => return None,
        })
    };
    let has_hex = s.contains("0x2e") || s.contains("0x2f") || s.contains("0x5c");
    if !has_hex && (s.is_ascii() || !s.chars().any(|c| map(c).is_some())) {
        return None;
    }
    let folded: String = s.chars().map(|c| map(c).unwrap_or(c)).collect();
    let folded = folded
        .replace("0x2e", ".")
        .replace("0x2f", "/")
        .replace("0x5c", "\\");
    (folded != s).then_some(folded)
}
