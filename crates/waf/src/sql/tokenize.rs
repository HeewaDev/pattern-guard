//! Reading a value into SQL tokens ([`Tok`]), as a SQL lexer would.

use super::Sql;
use super::words::LOGIC;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tok {
    Str,
    Num,
    Word,
    Keyword,
    Statement,
    Logic,
    /// known SQL function followed by `(`
    Func,
    /// dangerous SQL function followed by `(`
    DangerousFunc,
    /// unknown word followed by `(`
    Call,
    Var,
    /// an arithmetic, bitwise or other operator (`-`, `|`, `::`)
    Op,
    /// a comparison: `=` `<` `>` `<=` `>=` `<>` `!=` `<=>`
    Cmp,
    /// a PostgreSQL / MySQL JSON operator: `?|` `?&` `@>` `<@` `@?` `@@` `#>` `#>>` `#-`,
    /// and `->` `->>` before a string or a number
    JsonOp,
    LParen,
    RParen,
    Comma,
    Semi,
    Comment,
    Other,
}

impl Sql {
    pub(super) fn tokenize(&self, s: &str) -> Vec<Tok> {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() && out.len() < 64 {
            let c = b[i];
            match c {
                b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => i += 1,
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    if b.get(i + 2) == Some(&b'!') {
                        // MySQL versioned comment: its content is code
                        i += 3;
                        while i < b.len() && b[i].is_ascii_digit() {
                            i += 1;
                        }
                    } else {
                        match s[i + 2..].find("*/") {
                            Some(e) => i += e + 4,
                            None => {
                                out.push(Tok::Comment);
                                break;
                            }
                        }
                    }
                }
                b'*' if b.get(i + 1) == Some(&b'/') => i += 2,
                b'-' if b.get(i + 1) == Some(&b'-')
                    && matches!(b.get(i + 2), None | Some(b' ' | b'-' | b'\t' | b'\n')) =>
                {
                    out.push(Tok::Comment);
                    break;
                }
                // PostgreSQL's `#>` `#>>` (JSON path) and `#- '{…}'` (delete a path)
                b'#' if b.get(i + 1) == Some(&b'>')
                    || (b.get(i + 1) == Some(&b'-')
                        && s[i + 2..].trim_start().starts_with(['\'', '"'])) =>
                {
                    out.push(Tok::JsonOp);
                    i += if b.get(i + 2) == Some(&b'>') { 3 } else { 2 };
                }
                b'#' => {
                    out.push(Tok::Comment);
                    break;
                }
                b'\'' | b'"' | b'`' => {
                    let mut j = i + 1;
                    while j < b.len() {
                        if b[j] == c {
                            if b.get(j + 1) == Some(&c) {
                                j += 2; // doubled quote inside the string
                                continue;
                            }
                            break;
                        }
                        if b[j] == b'\\' {
                            j += 1;
                        }
                        j += 1;
                    }
                    out.push(if c == b'`' { Tok::Word } else { Tok::Str });
                    i = (j + 1).min(b.len());
                }
                b'0'..=b'9' => {
                    let mut j = i + 1;
                    if c == b'0' && matches!(b.get(j), Some(b'x' | b'b')) {
                        j += 1;
                        while j < b.len() && b[j].is_ascii_hexdigit() {
                            j += 1;
                        }
                    } else {
                        while j < b.len()
                            && (b[j].is_ascii_digit()
                                || b[j] == b'.'
                                || (b[j] == b'e'
                                    && matches!(b.get(j + 1), Some(b'0'..=b'9' | b'-' | b'+'))))
                        {
                            j += if b[j] == b'e' { 2 } else { 1 };
                        }
                    }
                    // `1abc` is a word, not a number
                    if j < b.len() && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                        while j < b.len() && is_word_byte(b[j]) {
                            j += 1;
                        }
                        out.push(Tok::Word);
                    } else {
                        out.push(Tok::Num);
                    }
                    i = j;
                }
                // `@>` `@?`, and `@@` before a string (`@@version` is a variable)
                b'@' if matches!(b.get(i + 1), Some(b'>' | b'?'))
                    || (b.get(i + 1) == Some(&b'@')
                        && !b.get(i + 2).copied().is_some_and(is_word_byte)) =>
                {
                    out.push(Tok::JsonOp);
                    i += 2;
                }
                b'@' => {
                    let mut j = i + 1;
                    while j < b.len() && (b[j] == b'@' || is_word_byte(b[j])) {
                        j += 1;
                    }
                    out.push(Tok::Var);
                    i = j;
                }
                // `[…]`: an array subscript or constructor (PostgreSQL), a quoted name
                // (SQL Server)
                b'(' | b'[' => {
                    out.push(Tok::LParen);
                    i += 1;
                }
                b')' | b']' => {
                    out.push(Tok::RParen);
                    i += 1;
                }
                b',' => {
                    out.push(Tok::Comma);
                    i += 1;
                }
                b';' => {
                    out.push(Tok::Semi);
                    i += 1;
                }
                b'=' | b'<' | b'>' | b'!' | b'|' | b'&' | b'+' | b'-' | b'*' | b'/' | b'%'
                | b'^' | b'~' | b':' | b'?' => {
                    let mut j = i + 1;
                    while j < b.len()
                        && matches!(b[j], b'=' | b'<' | b'>' | b'|' | b'&' | b':' | b'@')
                        && j - i < 3
                    {
                        j += 1;
                    }
                    let op = &s[i..j];
                    if op == "::" {
                        // `'1'::int`, `x::double precision`: a cast leaves the operand
                        // before it an operand
                        if let Some(end) = self.cast_end(s, j) {
                            i = end;
                            continue;
                        }
                    }
                    // `->` and `->>` only before a key or an index: arrows in prose
                    // (`settings -> privacy`) are not JSON
                    let json_arrow = matches!(op, "->" | "->>")
                        && s[j..]
                            .trim_start()
                            .starts_with(|c: char| c == '\'' || c == '"' || c.is_ascii_digit());
                    out.push(if op == "||" || op == "&&" {
                        Tok::Logic
                    } else if op == ":" {
                        // a lone colon is punctuation ("Update: …"); only `::` is SQL
                        Tok::Other
                    } else if json_arrow || matches!(op, "?|" | "?&" | "<@") {
                        Tok::JsonOp
                    } else if matches!(
                        op,
                        "=" | "==" | "<" | ">" | "<=" | ">=" | "<>" | "!=" | "<=>" | "!<" | "!>"
                    ) {
                        Tok::Cmp
                    } else {
                        Tok::Op
                    });
                    i = j;
                }
                c if c.is_ascii_alphabetic() || c == b'_' || c == b'$' => {
                    let mut j = i + 1;
                    while j < b.len() && (is_word_byte(b[j]) || b[j] == b'.') {
                        j += 1;
                    }
                    let word = s[i..j].trim_end_matches('.');
                    // is it called? (whitespace or comments before `(`)
                    let mut k = j;
                    loop {
                        while k < b.len() && b[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if b.get(k) == Some(&b'/') && b.get(k + 1) == Some(&b'*') {
                            match s[k + 2..].find("*/") {
                                Some(e) => k += e + 4,
                                None => break,
                            }
                        } else {
                            break;
                        }
                    }
                    let called = b.get(k) == Some(&b'(');
                    // `array['a','b']`: a PostgreSQL array, an operand (a variable for the
                    // rules here: not a function call, which `array (` in prose would be)
                    let array = word == "array" && b.get(k) == Some(&b'[');
                    // dotted names match only in full (`dbms_lock.sleep`), so method
                    // calls such as `guess.trim()` are not SQL functions
                    out.push(if array {
                        Tok::Var
                    } else if called && self.dangerous.contains(word) {
                        Tok::DangerousFunc
                    } else if called && self.functions.contains(word) {
                        Tok::Func
                    } else if LOGIC.contains(&word) {
                        Tok::Logic
                    } else if self.statements.contains(word) {
                        Tok::Statement
                    } else if self.keywords.contains(word) {
                        Tok::Keyword
                    } else if called {
                        Tok::Call
                    } else {
                        Tok::Word
                    });
                    i = j;
                }
                _ => {
                    out.push(Tok::Other);
                    // skip the whole UTF-8 character
                    i += 1;
                    while i < b.len() && (b[i] & 0xc0) == 0x80 {
                        i += 1;
                    }
                }
            }
        }
        out
    }

    /// Where a `::type` cast ends when its `::` ends at `j`: after the type name and a
    /// `precision`, `varying` or `[]` after it. `None` when no SQL type follows (`a::b`
    /// in Rust or C++ is a path).
    fn cast_end(&self, s: &str, j: usize) -> Option<usize> {
        let b = s.as_bytes();
        let mut k = j;
        while k < b.len() && b[k] == b' ' {
            k += 1;
        }
        let start = k;
        while k < b.len() && (b[k].is_ascii_alphanumeric() || b[k] == b'_') {
            k += 1;
        }
        if !self.cast_types.contains(&s[start..k]) {
            return None;
        }
        for extra in [" precision", " varying"] {
            if s[k..].starts_with(extra) {
                k += extra.len();
            }
        }
        if s[k..].starts_with("[]") {
            k += 2;
        }
        Some(k)
    }
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

pub(super) fn is_operand(t: Tok) -> bool {
    matches!(
        t,
        Tok::Num | Tok::Str | Tok::Var | Tok::Func | Tok::DangerousFunc | Tok::LParen
    ) || t == Tok::Keyword // true / false / null
}
