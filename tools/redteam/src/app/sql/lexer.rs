//! The lexer: MySQL's comments, whitespace, strings, numbers, words and operators.

use super::{SqlError, syntax};

// ---------------------------------------------------------------- lexer

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Tok {
    Num(f64),
    Str(String),
    /// identifier or keyword, lower-cased; `raw` keeps the case (table names)
    Word {
        lower: String,
        raw: String,
    },
    Var(String),
    Op(&'static str),
}

const OPS: &[&str] = &[
    "<=>", "<=", ">=", "<>", "!=", "||", "&&", "=", "<", ">", "!", "+", "-", "*", "/", "%", "(",
    ")", ",", ";", ".",
];

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

/// Tokens, each with the rest of the input from where it starts (for error messages).
pub(super) fn lex(src: &str) -> Result<Vec<(Tok, usize)>, SqlError> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    let mut versioned = 0usize; // open `/*! … */` comments whose content is code
    while i < b.len() {
        let c = b[i];
        if is_space(c) {
            i += 1;
            continue;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            if b.get(i + 2) == Some(&b'!') {
                i += 3;
                let mut d = 0;
                while d < 6 && i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                    d += 1;
                }
                versioned += 1;
                continue;
            }
            match src[i + 2..].find("*/") {
                Some(end) => {
                    i += 2 + end + 2;
                    continue;
                }
                None => return Err(syntax(&src[i..])),
            }
        }
        if c == b'*' && b.get(i + 1) == Some(&b'/') && versioned > 0 {
            versioned -= 1;
            i += 2;
            continue;
        }
        if c == b'#'
            || (c == b'-'
                && b.get(i + 1) == Some(&b'-')
                && b.get(i + 2).is_none_or(|&x| is_space(x) || x < 0x20))
        {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        if c == b'\'' || c == b'"' {
            let q = c;
            let mut s = Vec::new();
            i += 1;
            loop {
                match b.get(i) {
                    None => return Err(syntax(&src[start..])),
                    Some(&x) if x == q => {
                        if b.get(i + 1) == Some(&q) {
                            s.push(q);
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    }
                    Some(b'\\') => {
                        let e = *b.get(i + 1).ok_or_else(|| syntax(&src[start..]))?;
                        s.push(match e {
                            b'n' => b'\n',
                            b't' => b'\t',
                            b'0' => 0,
                            other => other,
                        });
                        i += 2;
                    }
                    Some(&x) => {
                        s.push(x);
                        i += 1;
                    }
                }
            }
            out.push((Tok::Str(String::from_utf8_lossy(&s).into_owned()), start));
            continue;
        }
        if c == b'0'
            && matches!(b.get(i + 1), Some(b'x' | b'X'))
            && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            i += 2;
            let hs = i;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            let hex = &src[hs..i];
            let hex = if hex.len() % 2 == 1 {
                format!("0{hex}")
            } else {
                hex.to_string()
            };
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .filter_map(|k| u8::from_str_radix(&hex[k..k + 2], 16).ok())
                .collect();
            out.push((
                Tok::Str(String::from_utf8_lossy(&bytes).into_owned()),
                start,
            ));
            continue;
        }
        if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if i < b.len() && b[i] == b'.' {
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
                let save = i;
                i += 1;
                if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
                    i += 1;
                }
                if i < b.len() && b[i].is_ascii_digit() {
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                } else {
                    i = save;
                }
            }
            let n: f64 = src[start..i].parse().map_err(|_| syntax(&src[start..]))?;
            // `1union` is not a number followed by a word in MySQL either: reject it
            if i < b.len() && (b[i].is_ascii_alphabetic() || b[i] == b'_') {
                return Err(syntax(&src[start..]));
            }
            out.push((Tok::Num(n), start));
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            let raw = &src[start..i];
            out.push((
                Tok::Word {
                    lower: raw.to_ascii_lowercase(),
                    raw: raw.to_string(),
                },
                start,
            ));
            continue;
        }
        if c == b'`' {
            let end = src[i + 1..]
                .find('`')
                .ok_or_else(|| syntax(&src[start..]))?;
            let raw = &src[i + 1..i + 1 + end];
            i += end + 2;
            out.push((
                Tok::Word {
                    lower: raw.to_ascii_lowercase(),
                    raw: raw.to_string(),
                },
                start,
            ));
            continue;
        }
        if c == b'@' && b.get(i + 1) == Some(&b'@') {
            i += 2;
            let vs = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
            out.push((Tok::Var(src[vs..i].to_ascii_lowercase()), start));
            continue;
        }
        match OPS.iter().find(|op| src[i..].starts_with(**op)) {
            Some(op) => {
                i += op.len();
                out.push((Tok::Op(op), start));
            }
            None => return Err(syntax(&src[start..])),
        }
    }
    if versioned > 0 {
        return Err(syntax(""));
    }
    Ok(out)
}
