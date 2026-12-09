//! SQL: case, versioned comments, tautologies and word swaps outside string literals.

use super::case::random_case;
use crate::rng::Rng;

/// Applies `f` to the parts of `s` outside SQL string literals.
pub(super) fn outside_quotes(s: &str, mut f: impl FnMut(&str) -> String) -> String {
    let mut out = String::new();
    let mut chunk = String::new();
    let mut quote: Option<char> = None;
    for c in s.chars() {
        match quote {
            Some(q) => {
                out.push(c);
                if c == q {
                    quote = None;
                }
            }
            None if c == '\'' || c == '"' => {
                out.push_str(&f(&chunk));
                chunk.clear();
                out.push(c);
                quote = Some(c);
            }
            None => chunk.push(c),
        }
    }
    out.push_str(&f(&chunk));
    out
}

const SQL_KEYWORDS: &[&str] = &[
    "select", "union", "all", "from", "where", "or", "and", "not", "null", "like", "order", "by",
    "limit", "true", "concat", "hidden",
];

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Replaces whole words (case-insensitively), outside string literals.
pub(super) fn replace_words(s: &str, pairs: &[(&str, &str)]) -> String {
    outside_quotes(s, |chunk| {
        let mut out = String::new();
        let mut word = String::new();
        let flush = |word: &mut String, out: &mut String| {
            let lower = word.to_ascii_lowercase();
            match pairs.iter().find(|(w, _)| *w == lower) {
                Some((_, r)) => out.push_str(r),
                None => out.push_str(word),
            }
            word.clear();
        };
        for c in chunk.chars() {
            if is_word_char(c) {
                word.push(c);
            } else {
                flush(&mut word, &mut out);
                out.push(c);
            }
        }
        flush(&mut word, &mut out);
        out
    })
}

pub(super) fn sql_case(s: &str, rng: &mut Rng) -> String {
    // keywords only: table names are case-sensitive on Linux
    outside_quotes(s, |chunk| {
        let mut out = String::new();
        let mut word = String::new();
        let flush = |word: &mut String, out: &mut String, rng: &mut Rng| {
            if SQL_KEYWORDS.contains(&word.to_ascii_lowercase().as_str()) {
                out.push_str(&random_case(word, rng));
            } else {
                out.push_str(word);
            }
            word.clear();
        };
        let mut r = rng.fork();
        for c in chunk.chars() {
            if is_word_char(c) {
                word.push(c);
            } else {
                flush(&mut word, &mut out, &mut r);
                out.push(c);
            }
        }
        flush(&mut word, &mut out, &mut r);
        out
    })
}

pub(super) fn sql_versioned(s: &str) -> String {
    outside_quotes(s, |chunk| {
        let mut out = String::new();
        let mut word = String::new();
        let flush = |word: &mut String, out: &mut String| {
            if ["union", "select", "or", "from"].contains(&word.to_ascii_lowercase().as_str()) {
                out.push_str(&format!("/*!50000{word}*/"));
            } else {
                out.push_str(word);
            }
            word.clear();
        };
        for c in chunk.chars() {
            if is_word_char(c) {
                word.push(c);
            } else {
                flush(&mut word, &mut out);
                out.push(c);
            }
        }
        flush(&mut word, &mut out);
        out
    })
}

pub(super) fn sql_tautology(s: &str, rng: &mut Rng) -> String {
    const SAME: &[&str] = &[
        "2>1",
        "'a'='a'",
        "1 LIKE 1",
        "NOT 0",
        "1<=>1",
        "true",
        "0x41=0x41",
        "3 BETWEEN 1 AND 5",
        "1 IN (1)",
        "ascii('a')=97",
    ];
    for t in ["1=1", "2>1", "true"] {
        if let Some(i) = s.find(t) {
            let r = *rng.pick(SAME);
            return format!("{}{r}{}", &s[..i], &s[i + t.len()..]);
        }
    }
    s.to_string()
}

/// Applies `f` to the payload without its trailing comment terminator (`-- -` needs its
/// space), then puts the terminator back.
pub(super) fn keep_terminator(s: &str, f: impl Fn(&str) -> String) -> String {
    let base = strip_sql_terminator(s);
    format!("{}{}", f(base), &s[base.len()..])
}

pub(super) fn strip_sql_terminator(s: &str) -> &str {
    for t in ["-- -", "-- ", "#", ";", "/*!*/"] {
        if let Some(x) = s.strip_suffix(t) {
            return x;
        }
    }
    s
}
