//! Random text: a bot manager's sensor string, a random token, a binary body read as
//! text. Its punctuation reads as SQL by chance after a quote (`"#`, `"/*`, `"@>"`,
//! `'%o]yd#`, `'*y[q#`) but it never spells SQL's words. In random text a quote counts
//! only where what follows it says something only SQL says.

use regex::Regex;

use super::Sql;
use super::tokenize::Tok;
use super::words::LOGIC;

/// Characters per window in which random text is told from text with a structure.
const WINDOW: usize = 64;
/// Different symbols a window of random text holds at least: printable noise has about
/// 16 in 64 characters (13 with a quote every few, 11 or 12 in tokens drawn mostly from
/// letters), a binary body many more. JSON (`{":,[]}`), a URL (`:/?=&%.#`), prose and
/// SQL injections use fewer than 9.
const SYMBOLS: usize = 9;
/// Shortest value read as random text: two windows.
const MIN_LEN: usize = 2 * WINDOW;
/// A string a quote closes that is shorter than this (an email address has at most 254
/// characters) and holds fewer than [`VALUE_SYMBOLS`] different symbols (`.` `-` `+` `@`
/// and one more) is a value an injection can follow (`admin'#`,
/// `first.last-name+tag@example.com'--`), whatever comes after it.
const SHORT_STRING: usize = 256;
const VALUE_SYMBOLS: usize = 5;

/// The SQL indicators that read only punctuation after a quote or around a comment:
/// what random text spells by chance. `quote_tautology` is one only in its `||` and `&&`
/// forms (`"||x=`).
pub(crate) const PUNCTUATION_ONLY: &[&str] = &[
    "quote_comment",
    "quote_block_comment",
    "quote_line_comment_end",
    "paren_comment_end",
    "sql_json_operator",
    "inline_comment",
    "versioned_comment",
    "quote_tautology",
];

/// Whether `v` is random text: at least [`MIN_LEN`] bytes, two in three of its windows
/// of [`WINDOW`] characters holding [`SYMBOLS`] different symbols or more (characters
/// that are no letter, digit, white space or `_`).
pub(super) fn random_text(v: &str) -> bool {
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
fn symbol(c: char) -> bool {
    !(c.is_alphanumeric() || c.is_whitespace() || c == '_')
}

/// Whether the string a quote closes, `s`, is a value an injection can follow: short,
/// with few different symbols (`admin`, `user@example.com`, `42`).
fn plain_value(s: &str) -> bool {
    let mut seen: Vec<char> = Vec::with_capacity(VALUE_SYMBOLS);
    s.len() < SHORT_STRING
        && !s.chars().any(|c| {
            if symbol(c) && !seen.contains(&c) {
                seen.push(c);
            }
            seen.len() >= VALUE_SYMBOLS
        })
}

impl Sql {
    /// Whether a quote at `i` in `value` that breaks out into the tokens `t` (the text
    /// `after` it) is spliced SQL rather than random text's punctuation: it is, unless
    /// the value is random text (`random`), the string the quote closes is no value an
    /// injection follows (a name or a number: `admin'#`; [`plain_value`]) and what
    /// follows the quote carries no SQL.
    pub(super) fn breakout_in_text(
        &self,
        i: usize,
        after: &str,
        t: &[Tok],
        random: &mut Option<bool>,
        value: &str,
    ) -> bool {
        plain_value(&value[..i])
            || self.carries_sql(after, t)
            || !*random.get_or_insert_with(|| random_text(value))
    }

    /// Whether what follows a quote, up to the end of its statement, says something
    /// only SQL says: a word of SQL (`or`, `union`, `like`, `sleep(`), a comparison of
    /// two literals (`1=1`, `'a'='a'`), or a column compared with the closed string up to
    /// the end of the statement (`'|email--`). Random punctuation after a quote reads as an
    /// operator, a parenthesis or a comment by chance, but not as these.
    fn carries_sql(&self, after: &str, t: &[Tok]) -> bool {
        let end = t
            .iter()
            .position(|x| matches!(x, Tok::Comment | Tok::Semi))
            .unwrap_or(t.len());
        let body = &t[..end.min(12)];
        let literal = |x: &Tok| matches!(x, Tok::Num | Tok::Str);
        if body
            .windows(3)
            .any(|w| literal(&w[0]) && w[1] == Tok::Cmp && literal(&w[2]))
        {
            return true;
        }
        // `'|email--` · `'=email;`: the closed string, an operator between two operands
        // (not `~`, `!`, `?` or `:`) and a column
        let op = after.trim_start();
        let binary = op.starts_with(['|', '-', '+', '*', '/', '%', '^', '&', '=', '<', '>'])
            || op.starts_with("!=");
        if binary && matches!(body, [Tok::Op | Tok::Cmp, Tok::Word]) && end < t.len() {
            return true;
        }
        self.sql_word(after)
    }

    /// Whether `s`, up to the first comment or `;` (at most 64 bytes), holds a word of SQL
    /// as a token of its own: a logic word, statement or keyword, or a known function
    /// called. Of two letters only `or` counts: random text spells `in`, `is`, `on`, `as`
    /// and `by` between punctuation all the time, and no injection rests on them alone.
    fn sql_word(&self, s: &str) -> bool {
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() && i < 64 {
            let c = b[i];
            if c == b'#' || c == b';' || (c == b'-' && b.get(i + 1) == Some(&b'-')) {
                return false;
            }
            if c == b'/' && b.get(i + 1) == Some(&b'*') {
                // a comment is a space (`'/**/or/**/1=1`); `/*!` runs its content
                match s[i + 2..].find("*/") {
                    Some(e) if b.get(i + 2) != Some(&b'!') => i += e + 4,
                    _ => i += 2,
                }
                continue;
            }
            if !(c.is_ascii_alphabetic() || c == b'_') {
                i += 1;
                continue;
            }
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            // a word of its own, not the tail of `x5or` or a variable (`@in`)
            if start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'@') {
                continue;
            }
            let w = &s[start..i];
            if w.len() < 3 && w != "or" {
                continue;
            }
            let called = s[i..].trim_start().starts_with('(');
            if LOGIC.contains(&w)
                || self.statements.contains(w)
                || self.keywords.contains(w)
                || (called && (self.functions.contains(w) || self.dangerous.contains(w)))
            {
                return true;
            }
        }
        false
    }

    /// Whether the value is random text whose quotes break out into nothing that
    /// carries SQL: then the [`PUNCTUATION_ONLY`] indicators found in it are its
    /// punctuation.
    pub(crate) fn random_quotes(&self, value: &str) -> bool {
        random_text(value) && !self.string_breakout(value)
    }

    /// Whether `value` holds `quote_tautology` in its forms with a word (`' or x=`,
    /// `x' and 1*1`), which are more than punctuation.
    pub(crate) fn quote_logic_word(&self, value: &str) -> bool {
        (value.contains("or") || value.contains("and")) && self.logic_tautology.is_match(value)
    }
}

/// `quote_tautology` (`indicators/sql.rs`) with `or` or `and` as a word, without its `||`
/// and `&&` forms.
pub(super) fn logic_tautology() -> Regex {
    Regex::new(concat!(
        r#"['"]\s*\)*\s*(?:or|and)\b\s*\(*\s*"#,
        r#"(?:['"]?\w*['"]?\s*\)*\s*(?:=|<>|!=|<|>|\blike\b|\bis\s+(?:not\s+)?(?:null|true|false)\b)"#,
        r#"|(?:'[\w\s]*'|"[\w\s]*"|\d+)\s*\)*\s*(?:\|\||[-*^&|+/%])\s*[-+~!]*\s*[\w'"(@]"#,
        r#"|['"]?\w*['"]?\s*\)*\s*(?:\|\||[-*^&|+/%])\s*$)"#,
    ))
    .expect("logic tautology pattern compiles")
}
