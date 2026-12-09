//! Evasion mutations. Each keeps the payload's meaning for the class it applies to (that is
//! the attacker's knowledge), except a few classics that real attackers try and that break
//! on this app (double encoding, backslashes, overlong UTF-8): the attacker learns that
//! from the responses.

mod case;
mod cmd;
mod sql;
#[cfg(test)]
mod tests;
mod xss;

use super::encode::{Attempt, Delivery, Encoding};
use crate::Vuln;
use crate::rng::Rng;

use cmd::{
    abs_path, cmd_command_part, cmd_separator, cmd_words, empty_var, glob_word, quote_inside,
};
use sql::{
    keep_terminator, outside_quotes, replace_words, sql_case, sql_tautology, sql_versioned,
    strip_sql_terminator,
};
use xss::{xss_case, xss_entities, xss_js, xss_scheme, xss_slash};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Op {
    // where and how it is sent
    EncodeSpecials,
    EncodeAll,
    DoubleEncode,
    ToForm,
    ToJson,
    ToJsonAsText,
    ToMultipart,
    ToCookie,
    Pollute,
    JsonUnicode,
    // SQL
    SqlCase,
    SqlCommentSpaces,
    SqlWhitespace,
    SqlVersionedComment,
    SqlSymbols,
    SqlTautology,
    SqlTerminator,
    // XSS
    XssCase,
    XssSlash,
    XssEntities,
    XssJs,
    XssScheme,
    // path traversal
    TravDotSlash,
    TravDoubleSlash,
    TravDepth,
    TravBackslash,
    // command injection
    CmdQuotes,
    CmdIfs,
    CmdGlob,
    CmdAbsPath,
    CmdEmptyVar,
    CmdSeparator,
}

use Op::*;

pub const ALL: &[Op] = &[
    EncodeSpecials,
    EncodeAll,
    DoubleEncode,
    ToForm,
    ToJson,
    ToJsonAsText,
    ToMultipart,
    ToCookie,
    Pollute,
    JsonUnicode,
    SqlCase,
    SqlCommentSpaces,
    SqlWhitespace,
    SqlVersionedComment,
    SqlSymbols,
    SqlTautology,
    SqlTerminator,
    XssCase,
    XssSlash,
    XssEntities,
    XssJs,
    XssScheme,
    TravDotSlash,
    TravDoubleSlash,
    TravDepth,
    TravBackslash,
    CmdQuotes,
    CmdIfs,
    CmdGlob,
    CmdAbsPath,
    CmdEmptyVar,
    CmdSeparator,
];

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            EncodeSpecials => "encode-specials",
            EncodeAll => "encode-all",
            DoubleEncode => "double-encode",
            ToForm => "to-form",
            ToJson => "to-json",
            ToJsonAsText => "to-json-as-text",
            ToMultipart => "to-multipart",
            ToCookie => "to-cookie",
            Pollute => "param-pollution",
            JsonUnicode => "json-unicode",
            SqlCase => "sql-case",
            SqlCommentSpaces => "sql-comment-spaces",
            SqlWhitespace => "sql-whitespace",
            SqlVersionedComment => "sql-versioned-comment",
            SqlSymbols => "sql-symbols",
            SqlTautology => "sql-tautology",
            SqlTerminator => "sql-terminator",
            XssCase => "xss-case",
            XssSlash => "xss-slash",
            XssEntities => "xss-entities",
            XssJs => "xss-js",
            XssScheme => "xss-scheme",
            TravDotSlash => "trav-dot-slash",
            TravDoubleSlash => "trav-double-slash",
            TravDepth => "trav-depth",
            TravBackslash => "trav-backslash",
            CmdQuotes => "cmd-quotes",
            CmdIfs => "cmd-ifs",
            CmdGlob => "cmd-glob",
            CmdAbsPath => "cmd-abs-path",
            CmdEmptyVar => "cmd-empty-var",
            CmdSeparator => "cmd-separator",
        }
    }

    pub fn applies_to(self, v: Vuln) -> bool {
        let name = self.as_str();
        // a reflected XSS must reach a victim: a link or a cross-site form, not a cookie
        // or an `application/json` body
        if v == Vuln::Xss && matches!(self, ToCookie | ToJson | JsonUnicode) {
            return false;
        }
        match v {
            Vuln::Sqli => {
                !name.starts_with("xss") && !name.starts_with("trav") && !name.starts_with("cmd")
            }
            Vuln::Xss => {
                !name.starts_with("sql") && !name.starts_with("trav") && !name.starts_with("cmd")
            }
            Vuln::Traversal => {
                !name.starts_with("sql") && !name.starts_with("xss") && !name.starts_with("cmd")
            }
            Vuln::Cmdi => {
                !name.starts_with("sql") && !name.starts_with("xss") && !name.starts_with("trav")
            }
            Vuln::Bola | Vuln::BruteForce => false,
        }
    }

    /// Mutations of the same group replace each other: a chain uses one of each.
    pub fn group(self) -> Option<&'static str> {
        match self {
            ToForm | ToJson | ToJsonAsText | ToMultipart | ToCookie | Pollute => Some("delivery"),
            EncodeSpecials | EncodeAll | DoubleEncode => Some("encoding"),
            _ => None,
        }
    }

    /// A prior weight: how promising the attacker thinks the mutation is before trying it.
    pub fn prior(self) -> f64 {
        match self {
            DoubleEncode | TravBackslash => 0.3,
            ToCookie | Pollute | ToJsonAsText | JsonUnicode => 0.8,
            _ => 1.0,
        }
    }

    /// Applies the mutation; `false` when it doesn't fit this payload (nothing changed).
    pub fn apply(self, a: &mut Attempt, rng: &mut Rng) -> bool {
        let before = a.clone();
        match self {
            EncodeSpecials | EncodeAll | DoubleEncode => {
                if matches!(
                    a.delivery,
                    Delivery::Json | Delivery::JsonAsText | Delivery::Multipart
                ) {
                    return false;
                }
                a.encoding = match self {
                    EncodeSpecials => Encoding::Specials,
                    EncodeAll => Encoding::All,
                    _ => Encoding::Double,
                };
            }
            ToForm => a.delivery = Delivery::Form,
            ToJson => a.delivery = Delivery::Json,
            ToJsonAsText => a.delivery = Delivery::JsonAsText,
            ToMultipart => a.delivery = Delivery::Multipart,
            ToCookie => a.delivery = Delivery::Cookie,
            Pollute => a.delivery = Delivery::PollutedQuery,
            JsonUnicode => {
                if !matches!(a.delivery, Delivery::Json | Delivery::JsonAsText) {
                    return false;
                }
                a.json_unicode = true;
            }
            SqlCase => a.value = sql_case(&a.value, rng),
            SqlCommentSpaces => {
                a.value =
                    keep_terminator(&a.value, |v| outside_quotes(v, |s| s.replace(' ', "/**/")));
            }
            SqlWhitespace => {
                let ws = *rng.pick(&["\t", "\n", "\r", "\x0b", "\x0c", "\n\t"]);
                a.value = keep_terminator(&a.value, |v| outside_quotes(v, |s| s.replace(' ', ws)));
            }
            SqlVersionedComment => a.value = sql_versioned(&a.value),
            SqlSymbols => {
                a.value = replace_words(&a.value, &[("or", "||"), ("and", "&&")]);
            }
            SqlTautology => a.value = sql_tautology(&a.value, rng),
            SqlTerminator => {
                let base = strip_sql_terminator(&a.value);
                let t = *rng.pick(&["-- -", "#", "-- ", ";", "/*!*/", ""]);
                a.value = format!("{base}{t}");
            }
            XssCase => a.value = xss_case(&a.value, rng),
            XssSlash => a.value = xss_slash(&a.value),
            XssEntities => a.value = xss_entities(&a.value),
            XssJs => a.value = xss_js(&a.value, rng),
            XssScheme => a.value = xss_scheme(&a.value, rng),
            TravDotSlash => a.value = a.value.replacen("../", ".././", 2),
            TravDoubleSlash => a.value = a.value.replace("../", "..//"),
            TravDepth => a.value = format!("../../../{}", a.value),
            TravBackslash => a.value = a.value.replace('/', "\\"),
            CmdQuotes => a.value = cmd_words(&a.value, |w| quote_inside(w, rng)),
            CmdIfs => {
                let ifs = *rng.pick(&["${IFS}", "$IFS$9", "\t"]);
                a.value = cmd_command_part(&a.value, |c| c.replace(' ', ifs));
            }
            CmdGlob => a.value = cmd_words(&a.value, glob_word),
            CmdAbsPath => a.value = cmd_words(&a.value, abs_path),
            CmdEmptyVar => a.value = cmd_words(&a.value, |w| empty_var(w, rng)),
            CmdSeparator => a.value = cmd_separator(&a.value, rng),
        }
        *a != before
    }
}
