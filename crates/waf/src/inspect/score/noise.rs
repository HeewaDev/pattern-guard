//! Random text (`crate::noise`: a bot manager's sensor string, a binary body read as
//! text) spells `$(ar)`, `` `rm ?l2…` ``, `<?=` and a backtick, `$a(`, `@{[` and
//! `<x/onabc=` by chance, never the words of the language they open. There the
//! indicators that read only that punctuation count beside such a word: a command an
//! injection runs, PHP's keywords, functions and superglobals, a Perl function, an event
//! handler a browser runs.

use crate::inspect::Inspector;
use crate::markup::sets_event_handler;

/// The indicators random text spells by chance.
pub(super) const SPELLED_BY_NOISE: &[&str] = &[
    "shell_chain",
    "command_substitution",
    "backtick_command_args",
    "backtick_command",
    "backtick_command_glued",
    "php_open_tag",
    "php_tag_with_code",
    "php_short_echo",
    "php_tag_with_execution",
    "php_variable_function",
    "perl_interpolation",
    "tag_event_handler",
    "generic_event_handler",
    "attribute_breakout_handler",
];

/// PHP indicators of PHP's own words: a superglobal, a dangerous function called.
pub(super) const PHP_WORDS: &[&str] = &[
    "php_superglobal",
    "php_high_risk_call",
    "php_dangerous_call",
    "php_obfuscated_call",
];

/// What PHP code starts with after an open tag: its keywords and the functions an
/// injection calls.
const PHP_START: &[&str] = &[
    "echo",
    "print",
    "eval",
    "assert",
    "include",
    "include_once",
    "require",
    "require_once",
    "system",
    "exec",
    "passthru",
    "shell_exec",
    "popen",
    "proc_open",
    "pcntl_exec",
    "phpinfo",
    "file_put_contents",
    "file_get_contents",
    "fwrite",
    "fputs",
    "fopen",
    "readfile",
    "base64_decode",
    "die",
    "exit",
    "if",
    "foreach",
    "while",
    "for",
    "function",
    "return",
    "new",
    "var_dump",
    "print_r",
    "unlink",
    "header",
];

/// Perl functions an interpolation (`@{[ … ]}`) calls to run or read something.
const PERL_FUNCTIONS: &[&str] = &[
    "system",
    "exec",
    "qx",
    "readpipe",
    "eval",
    "open",
    "sysopen",
    "require",
    "do",
    "print",
    "printf",
    "sprintf",
    "unlink",
    "kill",
    "fork",
    "glob",
    "readline",
    "chdir",
    "mkdir",
    "rmdir",
    "rename",
    "chmod",
    "chown",
    "sleep",
    "die",
    "warn",
    "join",
    "map",
    "grep",
    "sort",
    "reverse",
    "scalar",
    "lc",
    "uc",
    "chr",
    "ord",
    "pack",
    "unpack",
    "length",
    "substr",
    "localtime",
    "getpwuid",
    "getlogin",
    "gethostbyname",
    "socket",
    "connect",
    "local",
    "my",
    "sub",
];

/// Longest Perl interpolation read in random text.
const PERL_LEN: usize = 256;

impl Inspector {
    /// Whether `name`, one of [`SPELLED_BY_NOISE`] matched in the random text `v`, stands
    /// beside a word of its language (`php_word`: one of [`PHP_WORDS`] matched `v` too).
    pub(super) fn said_in_noise(&self, name: &str, v: &str, php_word: bool) -> bool {
        match name {
            "perl_interpolation" => self.perl_call(v),
            "tag_event_handler" | "generic_event_handler" => sets_event_handler(v),
            "attribute_breakout_handler" => {
                sets_event_handler(v)
                    || ["formaction", "srcdoc", "xlink:href"]
                        .iter()
                        .any(|a| v.contains(a))
            }
            n if n.starts_with("php_") => php_word || self.php_after_tag(v),
            _ => self.shell.command_line_in_noise(v),
        }
    }

    /// Whether a PHP open tag in `v` (`<?php`, `<?=`, `<? `) is followed by code: a
    /// keyword or a function of [`PHP_START`], a variable (`<?=$x`), or a backtick that
    /// runs a command line (`` <?=`id` ``), after blanks, `@` (errors silenced) and `(`.
    fn php_after_tag(&self, v: &str) -> bool {
        v.match_indices("<?").any(|(i, _)| {
            let rest = &v[i + 2..];
            let code = match rest.strip_prefix("php").or_else(|| rest.strip_prefix('=')) {
                Some(code) => code,
                None if rest.starts_with(char::is_whitespace) => rest,
                None => return false,
            }
            .trim_start_matches(|c: char| c.is_whitespace() || c == '@' || c == '(');
            if let Some(cmd) = code.strip_prefix('`') {
                let end = cmd.find('`').map_or(code.len(), |e| e + 2);
                return self.shell.command_line_in_noise(&code[..end]);
            }
            if let Some(var) = code.strip_prefix('$') {
                return var.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '{');
            }
            let end = code
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(code.len());
            PHP_START.contains(&&code[..end])
        })
    }

    /// Whether a Perl interpolation in `v`, `@{[` up to its `]}`, calls a function of
    /// [`PERL_FUNCTIONS`] or a code reference (`&{…}`, `&$f`, `$f->(`), or runs a command
    /// line in backticks.
    fn perl_call(&self, v: &str) -> bool {
        v.match_indices("@{").any(|(i, _)| {
            let Some(inside) = v[i + 2..].trim_start().strip_prefix('[') else {
                return false;
            };
            let mut end = inside.len().min(PERL_LEN);
            while !inside.is_char_boundary(end) {
                end -= 1;
            }
            let Some(close) = inside[..end].rfind("]}") else {
                return false;
            };
            let inside = &inside[..close];
            calls(inside, PERL_FUNCTIONS)
                || ["&{", "&$", "->("].iter().any(|r| inside.contains(r))
                || (inside.contains('`') && self.shell.command_line_in_noise(inside))
        })
    }
}

/// Whether `s` holds a word of `list` on its own (not a variable's name), followed by what
/// follows a function's name in a call: `(`, white space, a quote, a backtick, `{` or
/// `/` (`system "id"`, `qx{id}`).
fn calls(s: &str, list: &[&str]) -> bool {
    let b = s.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0;
    while i < b.len() {
        if !word(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && word(b[i]) {
            i += 1;
        }
        let variable = start > 0 && matches!(b[start - 1], b'$' | b'@' | b'%');
        let called = b
            .get(i)
            .is_some_and(|c| c.is_ascii_whitespace() || b"({\"'`/".contains(c));
        if !variable && called && list.contains(&&s[start..i]) {
            return true;
        }
    }
    false
}
