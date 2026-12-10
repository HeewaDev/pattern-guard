//! SQL analysis: tokenizes a value the way a SQL parser would and scores structure,
//! in the spirit of libinjection (our own implementation, no fingerprint table).
//!
//! Three questions are asked of each value:
//! * Does a quote **break out of a string** into SQL (`' or 1=1`, `" and sleep(5)#`)?
//! * Is the **whole value a SQL expression** (`sleep(5000)`, `select char(`)?
//! * Does it **call a database function**, especially one attackers use to probe or
//!   delay (`current_user()`, `benchmark(`, `pg_sleep(`)?
//!
//! Prose fails these tests: it has runs of plain words, and a quote in "O'Brien" is
//! followed by a word, not by an operator or keyword.
//!
//! `words.rs` holds the function names, statements, keywords and cast types;
//! `tokenize.rs` reads a value into tokens as a SQL lexer would, and `breakout.rs`
//! asks whether a quote or a number breaks out of its context into SQL.

use std::collections::HashSet;

use regex::Regex;

use crate::markup;

mod breakout;
mod noise;
#[cfg(test)]
mod tests;
mod tokenize;
mod words;

pub(crate) use noise::PUNCTUATION_ONLY;

use breakout::{Quote, breaks_out, comments_as_spaces, numeric_breakout, prose};
use tokenize::Tok;
use words::{CAST_TYPES, DANGEROUS_FUNCTIONS, FUNCTIONS, KEYWORDS, STATEMENTS};

pub(crate) struct Sql {
    dangerous: HashSet<&'static str>,
    functions: HashSet<&'static str>,
    statements: HashSet<&'static str>,
    keywords: HashSet<&'static str>,
    cast_types: HashSet<&'static str>,
    column_breakout: Regex,
    logic_breakout: Regex,
    glued_logic: Regex,
    logic_tautology: Regex,
}

impl Sql {
    pub(crate) fn new() -> Self {
        Self {
            dangerous: DANGEROUS_FUNCTIONS.iter().copied().collect(),
            functions: FUNCTIONS.iter().copied().collect(),
            statements: STATEMENTS.iter().copied().collect(),
            keywords: KEYWORDS.iter().copied().collect(),
            cast_types: CAST_TYPES.iter().copied().collect(),
            // `1 or username='admin'` · `1) or (role='x'` · `-1 or is_admin=true`
            // · `5 or email like '%'` · `0 or id in (select` · `1 or name is not null`:
            // a number, a logic operator, then a comparison on a column. The token
            // rules don't take bare words as operands because English is full of
            // them; this shape needs a real comparison right after the word.
            column_breakout: Regex::new(concat!(
                r"^\s*(?:[-+]?\d+(?:\.\d+)?\)*\s*)?(?:(?:or|and|xor)\s|\|\||&&)[\s(]*",
                r"[a-z_][a-z0-9_$.]*",
                r"(?:\s*(?:<=>|<>|!=|<=|>=|=|<|>)\s*\S",
                r"|\s+(?:not\s+)?(?:like|rlike|regexp|in|between)\s*['\x22(\d-]",
                r"|\s+is\s+(?:not\s+)?(?:null|true|false)\b)",
            ))
            .expect("column breakout pattern compiles"),
            // `and 7639=(` · `or 1='` · `or '{"a":1}' ?| array['a']`: a value that starts by
            // continuing a condition, with a comparison of literals (not `and 1/2 cup`)
            logic_breakout: Regex::new(concat!(
                r#"^\s*(?:or|and|xor|\|\||&&)\s*\(*\s*(?:-?\d+(?:\.\d+)?|'[^']*'|"[^"]*")"#,
                r"\s*(?:::\s*[a-z]+\s*)?",
                r"(?:<=>|<>|!=|<=|>=|==?|<|>|\?\||\?&|@>|<@|#>>?|->>?)",
                r#"\s*(?:-?\d|'|"|\(|[a-z_]+\s*[\[(])"#,
            ))
            .expect("logic breakout pattern compiles"),
            // `a'or'a` · `\'or'1`: a string closed, `or`, and a string the query's own
            // closing quote ends (`… = 'a'or'a'`); a quoted word in prose is followed by a
            // space (`the 'or' operator`)
            glued_logic: Regex::new(r#"(?:^|[^\s'"])['"](?:or|and|xor)['"][^\s'"]+$"#)
                .expect("glued logic pattern compiles"),
            logic_tautology: noise::logic_tautology(),
        }
    }

    /// SQL indicators for one decoded, lowercased value.
    pub(crate) fn scan(&self, value: &str) -> Vec<(&'static str, f64)> {
        let mut out: Vec<(&'static str, f64)> = Vec::new();
        let mut push = |name: &'static str, w: f64| {
            if !out.iter().any(|(n, _)| *n == name) {
                out.push((name, w));
            }
        };
        if value.len() < 2 || !value.bytes().any(|b| !b.is_ascii_alphanumeric()) {
            return out;
        }
        let toks = self.tokenize(value);

        // database functions anywhere in the value
        if toks.contains(&Tok::DangerousFunc) {
            push("sql_dangerous_function", 5.0);
        } else if toks.contains(&Tok::Func) {
            push("sql_known_function", 3.0);
        }

        // the whole value is a SQL expression
        if self.is_expression(&toks) {
            let statement_with_call = toks.contains(&Tok::Statement)
                && toks
                    .iter()
                    .any(|t| matches!(t, Tok::Func | Tok::DangerousFunc));
            // `select char(` · `select group_concat(`
            push(
                "sql_expression",
                if statement_with_call { 4.0 } else { 3.0 },
            );
        }

        // a quote breaks out of a string context into SQL
        if self.string_breakout(value) {
            push("sql_string_breakout", 7.0);
        }
        // a value starting with an operator or `)` continues a numeric context:
        // `1) or (1=1`, `1 and sleep(5)`
        if let Some(w) = numeric_breakout(&toks) {
            push("sql_numeric_breakout", w);
        } else if self.column_breakout.is_match(&comments_as_spaces(value)) {
            // `1/**/or/**/hidden=1` reads like `1 or hidden=1`
            push("sql_column_breakout", 7.0);
        } else if value.trim_start().starts_with(['o', 'a', 'x', '|', '&'])
            && self.logic_breakout.is_match(value)
        {
            // the number left out: `and 7639=(`, `or 1='`
            push("sql_numeric_breakout", 7.0);
        }
        out
    }

    /// Whether the first quote of a kind breaks out of the string it closes into SQL
    /// (backticks are Markdown inline code far more often than MySQL identifiers), or a
    /// string is closed, `or` follows and the query's own closing quote ends the string
    /// after it (`a'or'a`). In random text the breakout must carry SQL
    /// ([`Sql::breakout_in_text`]).
    fn string_breakout(&self, value: &str) -> bool {
        let mut quoted = false;
        let mut random = None;
        for q in ['\'', '"'] {
            let Some(i) = value.find(q) else {
                continue;
            };
            quoted = true;
            let after = &value[i + q.len_utf8()..];
            let t = self.tokenize(after);
            let mut quote = Quote {
                glued: after.starts_with(|c: char| !c.is_whitespace()),
                first: value[..i].trim().is_empty(),
                opens_value: false,
            };
            let mut broke = breaks_out(&t, quote);
            if broke && value.contains('<') {
                quote.opens_value = markup::read(value).value_quotes.contains(&i);
                broke = breaks_out(&t, quote);
            }
            if broke && self.breakout_in_text(i, after, &t, &mut random, value) {
                return true;
            }
        }
        quoted
            && (value.contains("or") || value.contains("and"))
            && self.glued_logic.is_match(value)
    }

    /// A value is a SQL expression when every token is SQL, it contains a function
    /// call, statement keyword or JSON operator, it has SQL syntax (parenthesis,
    /// operator, quote, variable, semicolon or comment) and no run of three plain words
    /// (prose).
    fn is_expression(&self, toks: &[Tok]) -> bool {
        if toks.len() < 2 || toks.contains(&Tok::Other) {
            return false;
        }
        let anchor = toks.iter().any(|t| {
            matches!(
                t,
                Tok::Func | Tok::DangerousFunc | Tok::Statement | Tok::JsonOp
            )
        });
        let syntax = toks.iter().any(|t| {
            matches!(
                t,
                Tok::LParen | Tok::Op | Tok::Cmp | Tok::Str | Tok::Var | Tok::Semi | Tok::Comment
            )
        });
        anchor && syntax && !prose(toks)
    }
}
