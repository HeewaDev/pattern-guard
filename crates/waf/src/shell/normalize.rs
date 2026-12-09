//! Undoing what a shell removes or expands before it runs a word (quotes, escapes,
//! `${IFS}`, brace expansion, classes, variables and aliases set in the value), and
//! finding the command names written so on purpose.

use std::collections::HashSet;

use super::Shell;
use super::chars::{NAME_OR_REMOVED, SPECIAL, WILDCARD};
use super::glob::glob_path;
use super::words::SENSITIVE_FILES;

impl Shell {
    /// Undoes quote, backslash, `${IFS}`, brace-expansion, character-class, variable
    /// and empty-expansion tricks. Input is decoded and lowercased. Also returns the
    /// command names that were written obfuscated (split by quotes, carets, classes or
    /// expansions that a shell removes: `'wh'oami`, `/bi[n]/bash`, `curl$u`, `pi``ng`;
    /// or built by brace expansion, a variable or an alias set in the value), and
    /// whether a word names a sensitive file through wildcards or classes
    /// (`/etc/pa[s]swd`, `/e*c/pa*wd`).
    pub(super) fn normalize(&self, v: &str) -> (String, HashSet<String>, bool) {
        // what the value holds decides which passes run (most values hold none of it)
        let (mut special, mut wildcard) = (false, false);
        for &b in v.as_bytes() {
            special |= SPECIAL[usize::from(b)];
            wildcard |= WILDCARD[usize::from(b)];
        }
        let dollar = special && v.contains('$');
        let v = if dollar {
            self.ansi_string.replace_all(v, "$1")
        } else {
            v.into()
        };
        let v = self.substitute(&v);
        // what a variable or alias put in is marked with quotes
        special |= matches!(v, std::borrow::Cow::Owned(_));
        let v = if dollar {
            self.ifs.replace_all(&v, " ")
        } else {
            v
        };
        // words as typed (parentheses kept: `pi<()ng`, `c$()at`)
        let mut obfuscated = HashSet::new();
        let mut glob_file = false;
        if special || wildcard {
            // padding repeats words: each distinct one is looked at once
            let mut seen: [&str; 8] = [""; 8];
            let mut n = 0;
            let mut seen_many: HashSet<&str> = HashSet::new();
            // only the words around a special or wildcard byte, found from that byte
            let bytes = v.as_bytes();
            let sep = |c: &u8| c.is_ascii_whitespace() || matches!(c, b';' | b'|' | b'&');
            let mut i = 0;
            while i < bytes.len() {
                let c = usize::from(bytes[i]);
                if !(SPECIAL[c] || WILDCARD[c]) {
                    i += 1;
                    continue;
                }
                let start = bytes[..i].iter().rposition(sep).map_or(0, |p| p + 1);
                let end = bytes[i..]
                    .iter()
                    .position(sep)
                    .map_or(bytes.len(), |p| i + p);
                i = end + 1;
                // separators are ASCII, so both ends are character boundaries
                let w = &v[start..end];
                let b = w.as_bytes();
                let has_special = b.iter().any(|&c| SPECIAL[usize::from(c)]);
                let path = wildcard && b.first() == Some(&b'/');
                if !(has_special || path) {
                    continue;
                }
                // the first few words in an array, more in a set (no allocation or hashing
                // for the usual one or two)
                let new = !seen[..n].contains(&w)
                    && if n < seen.len() {
                        seen[n] = w;
                        n += 1;
                        true
                    } else {
                        seen_many.insert(w)
                    };
                if !new {
                    continue;
                }
                if has_special {
                    obfuscated.extend(self.obfuscated_command(w));
                }
                glob_file |= path
                    && glob_path(w).is_some_and(|p| {
                        p.question
                            .is_none_or(|stem| !SENSITIVE_FILES.contains(&stem))
                            && SENSITIVE_FILES.iter().any(|f| p.matches(f))
                    });
            }
        }
        let s = self.strip(&v);
        // a brace expansion needs `{`, `,` and `}`
        if !(s.contains('{') && s.contains(',')) {
            return (s, obfuscated, glob_file);
        }
        let s = self.brace.replace_all(&s, |c: &regex::Captures| {
            let (prefix, suffix) = (&c[1], &c[3]);
            let words: Vec<String> = c[2]
                .split(',')
                .map(|alt| format!("{prefix}{alt}{suffix}"))
                .filter(|w| !w.is_empty())
                .collect();
            // `{,ifconfig}`, `{l,-lh}s`, `c{a,oun}t`: a word nobody spells so but to get
            // past a filter; a list (`{id,name}`, `*.{js,ts}`) has neither
            let evasive =
                !prefix.is_empty() || !suffix.is_empty() || c[2].split(',').any(str::is_empty);
            if evasive {
                if let Some(name) = words.first().and_then(|w| self.command_name(w)) {
                    obfuscated.insert(name);
                }
            }
            words.join(" ")
        });
        (s.into_owned(), obfuscated, glob_file)
    }

    /// `v` with what a shell removes before it runs a word: quotes, backslashes, `^`,
    /// empty expansions, unset variables glued to a word, and `[x]` classes.
    fn strip(&self, v: &str) -> String {
        let mut s: String = v
            .chars()
            .filter(|c| !matches!(c, '\\' | '\'' | '"' | '^'))
            .collect();
        // (one-character searches: `contains` with one `char` is a fast byte search)
        if s.contains('$') || s.contains('`') || s.contains("<(") || s.contains(">(") {
            s = self.empty_expansion.replace_all(&s, "").into_owned();
        }
        if s.contains('$') {
            s = self.unset_variable.replace_all(&s, "$1").into_owned();
        }
        if s.contains('[') {
            s = self.class.replace_all(&s, "$1").into_owned();
        }
        s
    }

    /// Variables and aliases set in the value, put where the value uses them:
    /// `a=/etc&&c=cat&&$c $a/passwd` → `… ''cat'' ''/etc''/passwd`,
    /// `alias a=curl&a x` → `… &''curl'' x`. The empty quotes around what was put in
    /// mark the words built so, as obfuscated ([`Self::obfuscated_command`]).
    fn substitute<'a>(&self, v: &'a str) -> std::borrow::Cow<'a, str> {
        // nothing to put in without an assignment and a use (`$x` or an alias)
        if !v.contains('=') || !(v.contains('$') || v.contains("alias")) {
            return v.into();
        }
        let mut vars: Vec<(String, String)> = Vec::new();
        let mut aliases: Vec<(String, String)> = Vec::new();
        for c in self.assignment.captures_iter(v).take(16) {
            let name = c[2].trim_matches(['\'', '"']).to_string();
            let value = c[3].trim_matches(['\'', '"']);
            if value.len() > 64 || name.is_empty() {
                continue;
            }
            if c.get(1).is_some() {
                aliases.push((name, value.to_string()));
            } else if name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                vars.push((name, value.to_string()));
            }
        }
        if vars.is_empty() && aliases.is_empty() {
            return v.into();
        }
        let mut s = self
            .variable
            .replace_all(v, |c: &regex::Captures| {
                match vars.iter().rev().find(|(n, _)| *n == c[1]) {
                    Some((_, value)) => format!("''{value}''"),
                    None => c[0].to_string(),
                }
            })
            .into_owned();
        // an alias runs where a command starts: the value's start or after a separator
        for (name, value) in aliases.iter().take(4) {
            s = replace_command_word(&s, name, &format!("''{value}''"));
        }
        s.into()
    }

    /// The command `word` (raw, lowercased) runs when the shell removes what splits its
    /// name, if the word is split so on purpose: an empty quote pair (`py''thon`), a
    /// quoted part glued to more letters (`'wh'oami`, `c'at`; not a contraction like
    /// `i'd`), a `^` between letters (`w^hoami`), a one-letter class (`/bi[n]/bash`), an
    /// empty or unset expansion inside (`curl$u`, `c${x}at`, `pi$()ng`, `pi``ng`,
    /// `pi<()ng`).
    fn obfuscated_command(&self, word: &str) -> Option<String> {
        // the backticks of a substitution around the word are not part of it, nor the
        // argument the substitution is glued to (`127.0.0.1`h''ostname``)
        let w = if word.contains("``") {
            word
        } else {
            let w = word.trim_matches('`');
            match word.trim_end_matches('`').rsplit_once('`') {
                Some((_, inner)) if word.ends_with('`') => inner,
                _ => w,
            }
        };
        let b = w.as_bytes();
        // a command name is letters, digits and `._/+-`; anything else must be something
        // the shell removes, or the word can't become one (most random text stops here)
        if b.len() > 128 || !b.iter().all(|&c| NAME_OR_REMOVED[usize::from(c)]) {
            return None;
        }
        if !b.iter().any(|&c| SPECIAL[usize::from(c)]) {
            return None;
        }
        let alnum = |i: usize| b.get(i).is_some_and(u8::is_ascii_alphanumeric);
        let between = |c: u8| (1..b.len()).any(|i| b[i] == c && alnum(i - 1) && alnum(i + 1));
        let quoted_part = || {
            let is_quote = |i: &usize| matches!(b[*i], b'\'' | b'"');
            let (Some(q), Some(last)) = ((0..b.len()).find(is_quote), (0..b.len()).rfind(is_quote))
            else {
                return false;
            };
            if q == last {
                // `c'at`, not a contraction (`i'd`, `don't`, `we're`) nor a quote that
                // opens a string (`"echo hi"` is split into `"echo` and `hi"`)
                q > 0
                    && alnum(q - 1)
                    && alnum(q + 1)
                    && !matches!(&w[q + 1..], "s" | "t" | "d" | "ll" | "re" | "ve" | "m")
            } else {
                // `'wh'oami`, `"w"get`: a quoted part with more of the name glued after it
                alnum(last + 1)
            }
        };
        let evasive = w.contains("''")
            || w.contains("\"\"")
            || w.contains("``")
            || w.contains("<()")
            || w.contains(">()")
            || between(b'^')
            || quoted_part()
            || self.class.is_match(w)
            || w.contains("$(")
            || w.contains("${")
            // an unset variable glued to the name (`curl$u`)
            || (1..b.len()).any(|i| {
                b[i] == b'$'
                    && alnum(i - 1)
                    && b.get(i + 1)
                        .is_some_and(|c| c.is_ascii_lowercase() || *c == b'_')
            });
        if !evasive {
            return None;
        }
        self.command_name(&self.strip(w))
    }
}

/// `s` with `name` replaced by `with` where it is a command word: at the start or after a
/// separator (and spaces), and followed by whitespace or the end.
fn replace_command_word(s: &str, name: &str, with: &str) -> String {
    let mut out = String::with_capacity(s.len() + with.len());
    let mut last = 0;
    for (i, _) in s.match_indices(name) {
        let before = s[..i].trim_end_matches([' ', '\t']);
        let at_command = before.is_empty() || before.ends_with([';', '&', '|', '\n', '(', '`']);
        let after = s[i + name.len()..].chars().next();
        if at_command && after.is_none_or(char::is_whitespace) {
            out.push_str(&s[last..i]);
            out.push_str(with);
            last = i + name.len();
        }
    }
    out.push_str(&s[last..]);
    out
}
