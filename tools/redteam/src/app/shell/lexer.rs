//! The lexer: words (quotes, escapes, `$VAR`, `$(…)`, backticks), operators and
//! redirections.

use super::expand::variable;
use super::{SyntaxError, run_nested};

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Piece {
    /// quoted or escaped text: never split or globbed
    Quoted(String),
    /// unquoted literal text: globbed, not split
    Plain(String),
    /// result of an unquoted expansion: split on IFS and globbed
    Expanded(String),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Token {
    Word(Vec<Piece>),
    /// `;` `&` `&&` `||` `|` or newline
    Op(&'static str),
    /// `[fd]>` `[fd]>>` `<` `[fd]>&fd`
    Redirect {
        fd: u32,
        kind: &'static str,
    },
}

pub(super) struct Lexer<'a> {
    pub(super) s: &'a [u8],
    pub(super) i: usize,
    pub(super) depth: usize,
}

const MAX_DEPTH: usize = 4;

impl Lexer<'_> {
    pub(super) fn tokens(&mut self, until: Option<u8>) -> Result<Vec<Token>, SyntaxError> {
        let mut out = Vec::new();
        loop {
            // skip blanks
            while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t') {
                self.i += 1;
            }
            let Some(&c) = self.s.get(self.i) else {
                if until.is_some() {
                    return Err(SyntaxError(
                        "end of file unexpected (expecting \")\")".into(),
                    ));
                }
                return Ok(out);
            };
            if Some(c) == until {
                self.i += 1;
                return Ok(out);
            }
            match c {
                b'#' => {
                    while self.i < self.s.len() && self.s[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                b'\n' => {
                    self.i += 1;
                    out.push(Token::Op("\n"));
                }
                b';' => {
                    self.i += 1;
                    if self.s.get(self.i) == Some(&b';') {
                        return Err(SyntaxError("\";;\" unexpected".into()));
                    }
                    out.push(Token::Op(";"));
                }
                b'&' | b'|' => {
                    let double = self.s.get(self.i + 1) == Some(&c);
                    self.i += if double { 2 } else { 1 };
                    out.push(Token::Op(match (c, double) {
                        (b'&', true) => "&&",
                        (b'&', false) => "&",
                        (_, true) => "||",
                        _ => "|",
                    }));
                }
                b'<' | b'>' => out.push(self.redirect(1)?),
                b'(' | b')' => {
                    return Err(SyntaxError(format!(
                        "Syntax error: \"{}\" unexpected",
                        c as char
                    )));
                }
                b'0'..=b'9'
                    if matches!(self.s.get(self.i + 1), Some(b'>' | b'<')) && self.word_start() =>
                {
                    let fd = (c - b'0') as u32;
                    self.i += 1;
                    out.push(self.redirect(fd)?);
                }
                _ => out.push(Token::Word(self.word()?)),
            }
        }
    }

    fn word_start(&self) -> bool {
        self.i == 0
            || matches!(
                self.s[self.i - 1],
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|'
            )
    }

    fn redirect(&mut self, default_fd: u32) -> Result<Token, SyntaxError> {
        let c = self.s[self.i];
        self.i += 1;
        if c == b'<' {
            return Ok(Token::Redirect { fd: 0, kind: "<" });
        }
        let kind = if self.s.get(self.i) == Some(&b'>') {
            self.i += 1;
            ">>"
        } else if self.s.get(self.i) == Some(&b'&') {
            self.i += 1;
            ">&"
        } else {
            ">"
        };
        Ok(Token::Redirect {
            fd: default_fd,
            kind,
        })
    }

    fn word(&mut self) -> Result<Vec<Piece>, SyntaxError> {
        let mut pieces = Vec::new();
        let mut plain = String::new();
        let flush = |plain: &mut String, pieces: &mut Vec<Piece>| {
            if !plain.is_empty() {
                pieces.push(Piece::Plain(std::mem::take(plain)));
            }
        };
        while let Some(&c) = self.s.get(self.i) {
            match c {
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => break,
                b'#' if plain.is_empty() && pieces.is_empty() => break,
                b'\\' => {
                    self.i += 1;
                    match self.s.get(self.i) {
                        Some(b'\n') => self.i += 1, // line continuation
                        Some(&e) => {
                            flush(&mut plain, &mut pieces);
                            pieces.push(Piece::Quoted((e as char).to_string()));
                            self.i += 1;
                        }
                        None => {}
                    }
                }
                b'\'' => {
                    flush(&mut plain, &mut pieces);
                    self.i += 1;
                    let start = self.i;
                    while self.s.get(self.i).is_some_and(|&x| x != b'\'') {
                        self.i += 1;
                    }
                    if self.i >= self.s.len() {
                        return Err(SyntaxError(
                            "Syntax error: Unterminated quoted string".into(),
                        ));
                    }
                    pieces.push(Piece::Quoted(
                        String::from_utf8_lossy(&self.s[start..self.i]).into_owned(),
                    ));
                    self.i += 1;
                }
                b'"' => {
                    flush(&mut plain, &mut pieces);
                    self.i += 1;
                    let mut q = String::new();
                    loop {
                        match self.s.get(self.i) {
                            None => {
                                return Err(SyntaxError(
                                    "Syntax error: Unterminated quoted string".into(),
                                ));
                            }
                            Some(b'"') => {
                                self.i += 1;
                                break;
                            }
                            Some(b'\\')
                                if matches!(
                                    self.s.get(self.i + 1),
                                    Some(b'$' | b'`' | b'"' | b'\\' | b'\n')
                                ) =>
                            {
                                q.push(self.s[self.i + 1] as char);
                                self.i += 2;
                            }
                            Some(b'$') | Some(b'`') => q.push_str(&self.expansion()?),
                            Some(&x) => {
                                q.push(x as char);
                                self.i += 1;
                            }
                        }
                    }
                    pieces.push(Piece::Quoted(q));
                }
                b'$' | b'`' => {
                    flush(&mut plain, &mut pieces);
                    let e = self.expansion()?;
                    pieces.push(Piece::Expanded(e));
                }
                _ => {
                    // keep multi-byte characters intact
                    let len = utf8_len(c);
                    let end = (self.i + len).min(self.s.len());
                    plain.push_str(&String::from_utf8_lossy(&self.s[self.i..end]));
                    self.i = end;
                }
            }
        }
        flush(&mut plain, &mut pieces);
        Ok(pieces)
    }

    /// `$NAME`, `${NAME}`, `$(…)`, `` `…` ``: the expanded text.
    fn expansion(&mut self) -> Result<String, SyntaxError> {
        let c = self.s[self.i];
        if c == b'`' {
            self.i += 1;
            let start = self.i;
            while self.s.get(self.i).is_some_and(|&x| x != b'`') {
                self.i += 1;
            }
            if self.i >= self.s.len() {
                return Err(SyntaxError(
                    "Syntax error: EOF in backquote substitution".into(),
                ));
            }
            let inner = String::from_utf8_lossy(&self.s[start..self.i]).into_owned();
            self.i += 1;
            return self.substitute(&inner);
        }
        self.i += 1; // `$`
        match self.s.get(self.i) {
            Some(b'(') => {
                if self.s.get(self.i + 1) == Some(&b'(') {
                    return Err(SyntaxError("arithmetic expansion is not simulated".into()));
                }
                self.i += 1;
                // find the matching `)` while respecting quotes
                let start = self.i;
                let mut depth = 1;
                let mut quote = None;
                while let Some(&x) = self.s.get(self.i) {
                    match (quote, x) {
                        (None, b'\'' | b'"') => quote = Some(x),
                        (Some(q), _) if x == q => quote = None,
                        (None, b'(') => depth += 1,
                        (None, b')') => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    self.i += 1;
                }
                if self.i >= self.s.len() {
                    return Err(SyntaxError("Syntax error: end of file unexpected".into()));
                }
                let inner = String::from_utf8_lossy(&self.s[start..self.i]).into_owned();
                self.i += 1;
                self.substitute(&inner)
            }
            Some(b'{') => {
                let start = self.i + 1;
                let end = self.s[start..]
                    .iter()
                    .position(|&x| x == b'}')
                    .ok_or_else(|| SyntaxError("Syntax error: Missing '}'".into()))?;
                let name = String::from_utf8_lossy(&self.s[start..start + end]).into_owned();
                self.i = start + end + 1;
                if !name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || "@*#?".contains(ch))
                {
                    return Err(SyntaxError(format!("${{{name}}}: Bad substitution")));
                }
                Ok(variable(&name))
            }
            Some(&x) if x.is_ascii_alphabetic() || x == b'_' => {
                let start = self.i;
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|&y| y.is_ascii_alphanumeric() || y == b'_')
                {
                    self.i += 1;
                }
                Ok(variable(&String::from_utf8_lossy(&self.s[start..self.i])))
            }
            Some(&x) if x.is_ascii_digit() || b"@*#?$!-".contains(&x) => {
                self.i += 1;
                Ok(variable(&(x as char).to_string()))
            }
            _ => Ok("$".into()),
        }
    }

    fn substitute(&mut self, inner: &str) -> Result<String, SyntaxError> {
        if self.depth >= MAX_DEPTH {
            return Ok(String::new());
        }
        let out = run_nested(inner, self.depth + 1)?;
        // trailing newlines are removed by command substitution
        Ok(out.stdout.trim_end_matches('\n').to_string())
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0xf0..=0xff => 4,
        0xe0..=0xef => 3,
        0xc0..=0xdf => 2,
        _ => 1,
    }
}
