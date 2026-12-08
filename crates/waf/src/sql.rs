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

use std::collections::HashSet;

use regex::Regex;

use crate::markup;

/// Functions attackers call to fingerprint, delay, read files or exfiltrate.
const DANGEROUS_FUNCTIONS: &[&str] = &[
    "sleep",
    "pg_sleep",
    "benchmark",
    "load_file",
    "current_user",
    "session_user",
    "system_user",
    "user",
    "database",
    "db_name",
    "schema",
    "version",
    "extractvalue",
    "updatexml",
    "xp_cmdshell",
    "sys_eval",
    "sys_exec",
    "utl_http.request",
    "utl_inaddr.get_host_address",
    "dbms_pipe.receive_message",
    "dbms_lock.sleep",
    "sqlite_version",
    "sqlite_compileoption_get",
    "sqlite_compileoption_used",
    "pg_read_file",
    "pg_ls_dir",
    "pg_read_binary_file",
    "lo_import",
    "lo_export",
    "group_concat",
    "string_agg",
    "make_set",
    "export_set",
    "name_const",
    "geometrycollection",
    "multipoint",
    "polygon",
    "linestring",
    "exp",
    "is_srvrolemember",
    "has_dbaccess",
    "openrowset",
    "opendatasource",
    "current_database",
    "current_schema",
    "inet_server_addr",
    "connection_id",
    "last_insert_id",
    "row_count",
    "found_rows",
    "uuid",
    "lo_get",
    "lo_put",
    "lo_from_bytea",
    "pg_stat_file",
    "dblink",
    "dblink_exec",
];

/// Other common SQL functions (MySQL, PostgreSQL, SQL Server, Oracle, SQLite).
const FUNCTIONS: &[&str] = &[
    "abs",
    "acos",
    "ascii",
    "asin",
    "atan",
    "avg",
    "bin",
    "bit_length",
    "cast",
    "ceil",
    "ceiling",
    "char",
    "char_length",
    "character_length",
    "charindex",
    "chr",
    "coalesce",
    "collation",
    "compress",
    "concat",
    "concat_ws",
    "conv",
    "convert",
    "cos",
    "cot",
    "count",
    "crc32",
    "curdate",
    "current_date",
    "current_time",
    "current_timestamp",
    "curtime",
    "date_format",
    "datediff",
    "dayname",
    "decode",
    "default",
    "degrees",
    "des_encrypt",
    "elt",
    "encode",
    "encrypt",
    "field",
    "find_in_set",
    "floor",
    "format",
    "from_base64",
    "from_unixtime",
    "greatest",
    "hex",
    "ifnull",
    "iif",
    "inet_aton",
    "inet_ntoa",
    "insert",
    "instr",
    "isnull",
    "json_extract",
    "json_keys",
    "json_value",
    "json_query",
    "jsonb_pretty",
    "jsonb_extract_path",
    "json_array",
    "json_object",
    "lcase",
    "least",
    "left",
    "len",
    "length",
    "ln",
    "locate",
    "log",
    "log10",
    "lower",
    "lpad",
    "ltrim",
    "max",
    "md5",
    "mid",
    "min",
    "mod",
    "now",
    "nullif",
    "nvl",
    "oct",
    "octet_length",
    "ord",
    "password",
    "pi",
    "position",
    "pow",
    "power",
    "quote",
    "quotename",
    "radians",
    "rand",
    "random",
    "regexp_like",
    "regexp_replace",
    "regexp_substr",
    "repeat",
    "replace",
    "reverse",
    "right",
    "round",
    "rpad",
    "rtrim",
    "sha",
    "sha1",
    "sha2",
    "sign",
    "sin",
    "soundex",
    "space",
    "sqrt",
    "starts_with",
    "std",
    "stddev",
    "strcmp",
    "substr",
    "substring",
    "substring_index",
    "sum",
    "sysdate",
    "tan",
    "to_base64",
    "to_char",
    "to_number",
    "trim",
    "ucase",
    "uncompress",
    "unhex",
    "upper",
    "utc_date",
    "utc_time",
    "variance",
    "weight_string",
    "xmltype",
    "if",
    "elt",
    "chr",
    "nchar",
    "unicode",
    "unistr",
    "json_build_object",
    "json_build_array",
    "to_json",
    "to_jsonb",
    "array_to_string",
    "div",
];

/// Keywords that start a statement.
const STATEMENTS: &[&str] = &[
    "select",
    "union",
    "insert",
    "update",
    "delete",
    "drop",
    "create",
    "alter",
    "truncate",
    "exec",
    "execute",
    "declare",
    "waitfor",
    "shutdown",
    "grant",
    "revoke",
    "procedure",
    "handler",
    "merge",
    "call",
    "load",
    "replace",
    "rename",
];

/// Other SQL keywords.
const KEYWORDS: &[&str] = &[
    "from",
    "where",
    "having",
    "group",
    "order",
    "by",
    "limit",
    "offset",
    "into",
    "values",
    "join",
    "inner",
    "outer",
    "left",
    "right",
    "on",
    "case",
    "when",
    "then",
    "else",
    "end",
    "as",
    "top",
    "delay",
    "analyse",
    "distinct",
    "all",
    "any",
    "exists",
    "null",
    "true",
    "false",
    "is",
    "in",
    "between",
    "like",
    "rlike",
    "regexp",
    "sounds",
    "collate",
    "div",
    "set",
    "table",
    "column",
    "database",
    "schema",
    "outfile",
    "dumpfile",
    "information_schema",
    "asc",
    "desc",
    "procedure",
    "with",
    "returning",
    "nocase",
    "binary",
    // PostgreSQL and SQLite operators written as words (`email notnull`, `a ilike b`,
    // `a glob b`); `isnull` is also a function, when called
    "notnull",
    "isnull",
    "ilike",
    "glob",
];

/// PostgreSQL type names, for `::type` casts (`'1'::int`, `'{}'::jsonb`).
const CAST_TYPES: &[&str] = &[
    "int",
    "int2",
    "int4",
    "int8",
    "integer",
    "bigint",
    "smallint",
    "bool",
    "boolean",
    "text",
    "varchar",
    "char",
    "character",
    "numeric",
    "decimal",
    "float",
    "float4",
    "float8",
    "real",
    "double",
    "regclass",
    "regproc",
    "oid",
    "bytea",
    "date",
    "time",
    "timestamp",
    "timestamptz",
    "interval",
    "inet",
    "cidr",
    "json",
    "jsonb",
    "jsonpath",
    "uuid",
    "xml",
    "money",
    "bit",
    "tsvector",
    "tsquery",
];

const LOGIC: &[&str] = &["and", "or", "xor", "not"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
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

pub(crate) struct Sql {
    dangerous: HashSet<&'static str>,
    functions: HashSet<&'static str>,
    statements: HashSet<&'static str>,
    keywords: HashSet<&'static str>,
    cast_types: HashSet<&'static str>,
    column_breakout: Regex,
    logic_breakout: Regex,
    glued_logic: Regex,
}

/// `value` with each `/*…*/` comment as one space, as SQL reads it: `1/**/or/**/x=1` is
/// `1 or x=1`. A MySQL versioned comment (`/*!50000or*/`) keeps its content, which runs.
fn comments_as_spaces(value: &str) -> std::borrow::Cow<'_, str> {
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
        // (backticks are Markdown inline code far more often than MySQL identifiers)
        let mut string_breakout = false;
        let mut quoted = false;
        for q in ['\'', '"'] {
            if let Some(i) = value.find(q) {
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
                if broke {
                    string_breakout = true;
                    break;
                }
            }
        }
        let glued = || {
            quoted
                && (value.contains("or") || value.contains("and"))
                && self.glued_logic.is_match(value)
        };
        if string_breakout || glued() {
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

    fn tokenize(&self, s: &str) -> Vec<Tok> {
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

fn is_operand(t: Tok) -> bool {
    matches!(
        t,
        Tok::Num | Tok::Str | Tok::Var | Tok::Func | Tok::DangerousFunc | Tok::LParen
    ) || t == Tok::Keyword // true / false / null
}

/// Where the quote a string breakout is looked for after sits.
#[derive(Clone, Copy)]
struct Quote {
    /// SQL follows it with no space (`x'or`, `user'collate`)
    glued: bool,
    /// it opens the value (`' notnull --`)
    first: bool,
    /// it opens an attribute's value in the value's own tag, and the same quote closes
    /// it (`<use xlink:href="#icon"/>`, `<a href="/faq#returns">`, `<font color="#f00">`):
    /// a `#` or `--` after it is the attribute's text (a fragment, a colour), not a
    /// comment after a string the query opened
    opens_value: bool,
}

/// Token sequence after a closing quote that only makes sense as SQL. After a quote
/// that opens an attribute's value ([`Quote::opens_value`]) only SQL that runs counts
/// (a condition, a call, a statement): what merely ends the query (a comment or `;`,
/// or column names up to one) is the attribute's text there.
fn breaks_out(t: &[Tok], quote: Quote) -> bool {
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
fn prose(t: &[Tok]) -> bool {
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
fn numeric_breakout(t: &[Tok]) -> Option<f64> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn score(s: &Sql, v: &str) -> f64 {
        s.scan(v).iter().map(|(_, w)| w).sum()
    }

    #[test]
    fn comments_read_as_spaces() {
        assert_eq!(comments_as_spaces("1/**/or/**/x=1"), "1 or x=1");
        assert_eq!(comments_as_spaces("1 /*!50000or*/ x=1"), "1  or  x=1");
        assert_eq!(comments_as_spaces("a/* open"), "a ");
        assert_eq!(comments_as_spaces("/*!*/x"), "  x");
        assert_eq!(comments_as_spaces("no comment"), "no comment");
    }

    #[test]
    fn injections_score_high() {
        let s = Sql::new();
        for v in [
            "' or 1=1--",
            "admin'/**/or/**/'1'='1",
            "\" and sleep(5)#",
            "') or ('a'='a",
            "x' || (select 1)",
            "'+sleep(20)+'",
            "1' order by 3--",
            "'; drop table users--",
            "1 and 1=1",
            "1) or (1=1",
            "-1 union select 1,2",
            "sleep(5000)",
            "current_user(",
            "select char(",
            "1 or benchmark(1000000,md5(1))",
            "email=admin@example.com'and not sqlite_compileoption_get (id)--",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn prose_names_and_code_stay_low() {
        let s = Sql::new();
        for v in [
            "o'brien",
            "it's or not",
            "the 'or' operator",
            "rock 'n' roll",
            "please select the best option from the list",
            "sort by price",
            "max(3)",
            "if (x > 3) { y }",
            "let count = items.len();",
            "i'd like to order by phone",
            "\"hello\" she said",
            "1 and 2 are numbers",
            "call me at 555-1234",
            "1 or 2 tickets",
            "update: new features; update your app",
            "shorthand for `^0.10.1`, which means any version",
            "let guess: u32 = guess.trim().parse().expect(\"please type a number!\");",
            "add an `#[unsafe(no_mangle)]` annotation",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn breakouts_to_a_comment_and_dialect_operators_score_high() {
        let s = Sql::new();
        for v in [
            // a column compared with itself up to a comment (authentication bypasses)
            "z'or email notnull--",
            "' notnull --",
            "admin@juice-sh.op' and email ilike email--",
            "user'collate nocase--",
            "user'collate`utf8mb4_general_ci`--",
            "id'is not-id--",
            "id'not like id--",
            "x'|email--",
            "x'-email--",
            "'sounds like rowid--",
            "' is not?--",
            "x' or array[id] is not null--",
            "x' or email~all(array[email]);analyze--",
            "admin@juice-sh.op' and password glob password;",
            "'glob 1;",
            // a string the query's own closing quote ends
            "a'or'a",
            "\\'or'1",
            "foo'or'oof",
            // PostgreSQL JSON operators and casts
            "x' ?| '$.a'",
            "1 or '{\"a\":1}'::jsonb @> '{}'",
            "or '{\"name\":\"asd\"}' ?| array['a','name']",
            "' or data->>'role' = 'admin'--",
            // a value that continues a condition without its number
            "and 7639=(",
            "or 1='",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    /// A quote that opens an attribute's value in the value's own markup, closed by the
    /// same quote, is followed by the value's text: `#icon`, `#f00` are no comment. A quote
    /// that closes a string before a comment, or SQL after any quote, still counts.
    #[test]
    fn a_fragment_or_colour_in_an_attribute_is_no_comment() {
        let s = Sql::new();
        let breakout = |v: &str| s.scan(v).iter().any(|(n, _)| *n == "sql_string_breakout");
        for v in [
            "<svg><use xlink:href=\"#icon\"/></svg>",
            "<svg class=\"i\"><use href='#i-check'></use></svg>",
            "<font color=\"#ff0000\">red</font>",
            "<a href=\"#\">top</a>",
            "<td bgcolor = \"#ccc\">x</td>",
            // a path and a fragment: `"/faq#returns` is no `'|email--`
            "<p>see <a href=\"/faq#returns\">returns</a></p>",
            "<svg><use href=\"/sprite.svg#cart\"/></svg>",
        ] {
            assert!(!breakout(v), "{v}: {:?}", s.scan(v));
        }
        for v in [
            "admin\"#",
            "admin'#",
            // a quote that opens a value nothing closes: no attribute's value
            "<a href=\"#",
            // the quote closes the string before the tag: `"` then `>`… is no comment
            "x\"#<b>",
            "<a href=\"#x\">' or 1=1#",
            "<a title=\"' or 1=1 --\">",
            "x\"|email--",
            "<a title=\" or 1=1-- \">",
            "<a title=\"; drop table users--\">",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn quotes_dashes_and_arrows_in_prose_stay_low() {
        let s = Sql::new();
        for v in [
            "is it your parents' or yours -- tell me",
            "the players' as well -- all of them",
            "it's me -- john",
            "o'reilly is great -- really",
            "the 'or' operator",
            "the 'like' button --",
            "'and'",
            "kids' and parents' -- welcome",
            "rock'n'roll --",
            "drop me a line -- thanks",
            "select the best union of all options",
            "settings -> privacy -> cookies",
            "a -> b -> c",
            "and 1/2 cup of sugar",
            "or 2 tickets",
            "use std::collections::hashmap;",
            "c++ uses a::b for scopes",
            "price: $10 -- or less",
            "5' 10\" tall",
            "see [the docs](https://example.com) -- or ask",
            "array[0] holds the first item",
            "o'brien's #1 fan",
            "it's #1 -- again",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
        // no function call in them either (paranoia 2 blocks any call of a SQL function)
        for v in [
            "loops until it reaches the final index in the array (that is,",
            "a glob (like *.rs) matches",
        ] {
            assert!(
                !s.scan(v).iter().any(|(n, _)| *n == "sql_known_function"),
                "{v}: {:?}",
                s.scan(v)
            );
        }
    }
}
