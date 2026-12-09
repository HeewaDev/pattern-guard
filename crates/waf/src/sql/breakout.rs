//! Breaking out of a string or a number into SQL: what follows a quote or a leading
//! number, comments read as spaces, and runs of prose.

use super::tokenize::{Tok, is_operand};

/// `value` with each `/*…*/` comment as one space, as SQL reads it: `1/**/or/**/x=1` is
/// `1 or x=1`. A MySQL versioned comment (`/*!50000or*/`) keeps its content, which runs.
pub(super) fn comments_as_spaces(value: &str) -> std::borrow::Cow<'_, str> {
    if !value.contains("/*") {
        return value.into();
    }
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        out.push(' ');
        let after = &rest[i + 2..];
        let end = after.find("*/");
        if let Some(body) = after.strip_prefix('!') {
            let digits = body.bytes().take_while(u8::is_ascii_digit).count();
            let inner_end = end.map_or(after.len(), |e| e.max(1 + digits));
            out.push_str(&after[1 + digits..inner_end]);
            out.push(' ');
        }
        rest = end.map_or("", |e| &after[e + 2..]);
    }
    out.push_str(rest);
    out.into()
}

/// Where the quote a string breakout is looked for after sits.
#[derive(Clone, Copy)]
pub(super) struct Quote {
    /// SQL follows it with no space (`x'or`, `user'collate`)
    pub(super) glued: bool,
    /// it opens the value (`' notnull --`)
    pub(super) first: bool,
    /// it opens an attribute's value in the value's own tag, and the same quote closes
    /// it (`<use xlink:href="#icon"/>`, `<a href="/faq#returns">`, `<font color="#f00">`):
    /// a `#` or `--` after it is the attribute's text (a fragment, a colour), not a
    /// comment after a string the query opened
    pub(super) opens_value: bool,
}

/// Token sequence after a closing quote that only makes sense as SQL. After a quote
/// that opens an attribute's value ([`Quote::opens_value`]) only SQL that runs counts
/// (a condition, a call, a statement): what merely ends the query (a comment or `;`,
/// or column names up to one) is the attribute's text there.
pub(super) fn breaks_out(t: &[Tok], quote: Quote) -> bool {
    let mut t = t;
    // `')` closes parentheses first
    while let Some(Tok::RParen) = t.first() {
        t = &t[1..];
    }
    // `' and not x` · `' or not (x)`: keep one logic token, drop the rest
    let chained: Vec<Tok>;
    if t.first() == Some(&Tok::Logic) {
        let skip = t[1..]
            .iter()
            .take_while(|x| matches!(x, Tok::Logic))
            .count();
        if skip > 0 {
            chained = std::iter::once(Tok::Logic)
                .chain(t[1 + skip..].iter().copied())
                .collect();
            t = &chained;
        }
    }
    let shaped = match t {
        // ' or 1=1 · ' and sleep(5) · ' or true-- · ' || 'a'='a
        [Tok::Logic, a, rest @ ..] if is_operand(*a) => match rest.first() {
            None => matches!(a, Tok::Num | Tok::Var | Tok::Func | Tok::DangerousFunc),
            Some(
                Tok::Op
                | Tok::Cmp
                | Tok::JsonOp
                | Tok::Comment
                | Tok::Semi
                | Tok::Keyword
                | Tok::RParen,
            ) => true,
            Some(Tok::LParen) => matches!(a, Tok::Func | Tok::DangerousFunc),
            _ => matches!(a, Tok::Func | Tok::DangerousFunc | Tok::LParen),
        },
        // ' = 1 or ' · '+sleep(5)+' · '||(select. A number or variable must go on as SQL:
        // a string or word right after it (`{stamp:'-1',necessary:true}`, a JavaScript
        // object) is a syntax error.
        [Tok::Op | Tok::Cmp, a, rest @ ..] if is_operand(*a) => {
            matches!(
                a,
                Tok::Func | Tok::DangerousFunc | Tok::LParen | Tok::Num | Tok::Var
            ) && !(matches!(a, Tok::Num | Tok::Var)
                && matches!(rest.first(), Some(Tok::Str | Tok::Word)))
        }
        // x' ?| '$.a' · '::jsonb @> '{}': prose has no JSON operators
        [Tok::JsonOp, a, ..] if is_operand(*a) => true,
        // '; drop table · ' union select · ' order by 1
        [Tok::Semi, Tok::Statement, ..] => true,
        [
            Tok::Statement,
            Tok::Statement | Tok::Keyword | Tok::Num | Tok::Op | Tok::Cmp,
            ..,
        ] => true,
        [Tok::Keyword, Tok::Keyword, Tok::Num, ..] => true, // order by 1
        // '-- · '# · '; (end of the query)
        [Tok::Comment] | [Tok::Semi] | [Tok::Semi, Tok::Comment] => !quote.opens_value,
        _ => false,
    };
    shaped || (!quote.opens_value && ends_query(t, quote))
}

/// `' notnull --` · `x'|email--` · `user'collate nocase--` · `z'or email notnull--` ·
/// `' and password glob password;`: after the quote, an operator and column names up to
/// a comment or the end of the statement, the authentication bypasses that compare a
/// column with itself. Prose closes a quote with a word (`it's -- `), puts a space
/// between a possessive and the word after it (`parents' as well -- `), and after
/// `parents' or yours -- ` has no comparison.
fn ends_query(t: &[Tok], quote: Quote) -> bool {
    let body = match t {
        [body @ .., Tok::Semi, Tok::Comment] | [body @ .., Tok::Semi | Tok::Comment] => body,
        _ => return false,
    };
    let Some(&first) = body.first() else {
        return false;
    };
    if body.len() > 16 || body.contains(&Tok::Other) || prose(body) {
        return false;
    }
    match first {
        // the closed string is the left operand: `'|email`, `'is not null`, `'collate x`
        Tok::JsonOp => true,
        Tok::Op | Tok::Cmp | Tok::Keyword | Tok::Statement => quote.glued || quote.first,
        // `'not like id`: `not` in front of an operator, on the closed string
        Tok::Logic if body.get(1) == Some(&Tok::Keyword) && (quote.glued || quote.first) => true,
        // `' or email notnull`: a comparison or test after the logic operator
        Tok::Logic => body[1..].windows(2).any(|w| {
            matches!(
                w[0],
                Tok::Word | Tok::Num | Tok::Str | Tok::Var | Tok::RParen
            ) && matches!(w[1], Tok::Op | Tok::Cmp | Tok::JsonOp | Tok::Keyword)
        }),
        _ => false,
    }
}

/// Three plain words in a row.
pub(super) fn prose(t: &[Tok]) -> bool {
    let mut run = 0;
    for x in t {
        if matches!(x, Tok::Word | Tok::Call) {
            run += 1;
            if run >= 3 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// `1 and 1=1` · `1) or (1=1` · `1 or sleep(5)` · `-1 union select`. Returns the
/// weight: a comparison, function or statement after the breakout is strong.
pub(super) fn numeric_breakout(t: &[Tok]) -> Option<f64> {
    let mut t = t;
    if let Some(Tok::Op) = t.first() {
        t = &t[1..]; // leading minus
    }
    if t.first() != Some(&Tok::Num) {
        return None;
    }
    let mut rest = &t[1..];
    while let Some(Tok::RParen) = rest.first() {
        rest = &rest[1..];
    }
    match rest {
        [Tok::Logic, after @ ..] => {
            let mut x = after;
            while let Some(Tok::LParen) = x.first() {
                x = &x[1..];
            }
            match x {
                [Tok::Func | Tok::DangerousFunc, ..] => Some(7.0),
                // a condition: `1 or 1=1`, `1||x>0`. Arithmetic after `||` is no
                // condition (`-1||2024-10|…`, the fields of a delimited cookie).
                [a, Tok::Cmp | Tok::JsonOp, b, ..] if is_operand(*a) && is_operand(*b) => Some(7.0),
                [a, Tok::Comment] if is_operand(*a) => Some(5.0),
                [Tok::Keyword, ..] => Some(4.0), // 1 or true
                _ => None,
            }
        }
        [
            Tok::Statement,
            Tok::Statement | Tok::Keyword | Tok::Num | Tok::Op | Tok::Cmp,
            ..,
        ] => Some(7.0),
        [Tok::Semi, Tok::Statement, ..] => Some(7.0),
        _ => None,
    }
}
