//! Large phrase lists from the OWASP Core Rule Set (Apache-2.0, see `data/crs/README.md`),
//! matched case-insensitively with Aho-Corasick and scored as WAF indicators.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, Input, MatchKind};

use crate::indicators::AttackClass;

/// Where a list applies and what a hit must look like.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Any inspected value, the URL path too.
    Any,
    /// Any inspected value except the URL path.
    Values,
    /// Only the URL path.
    Path,
    /// Any value; the phrase must start at a word boundary and be followed by `(`
    /// (a function call), so English words that are also function names don't count.
    Call,
}

struct Lexicon {
    name: &'static str,
    class: AttackClass,
    weight: f64,
    scope: Scope,
    ac: AhoCorasick,
}

pub(crate) struct Lexicons {
    lists: Vec<Lexicon>,
}

fn phrases(data: &str) -> Vec<String> {
    data.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_ascii_lowercase())
        .collect()
}

impl Lexicons {
    pub(crate) fn new() -> Self {
        let lists = [
            // in the URL path too, as a climb's target there
            // (`/static/..%2f..%2fetc/nginx/nginx.conf`); alone a hit stays below the
            // block score, so a page path that names such a file is not blocked for it
            (
                "lfi_os_file",
                AttackClass::PathTraversal,
                3.0,
                Scope::Any,
                include_str!("../../data/crs/lfi-os-files.data"),
            ),
            (
                "restricted_file",
                AttackClass::PathTraversal,
                7.0,
                Scope::Path,
                include_str!("../../data/crs/restricted-files.data"),
            ),
            (
                "ai_assistant_file",
                AttackClass::PathTraversal,
                7.0,
                Scope::Path,
                include_str!("../../data/ai-assistant-files.data"),
            ),
            (
                "unix_shell",
                AttackClass::CommandInjection,
                4.0,
                Scope::Values,
                include_str!("../../data/crs/unix-shell.data"),
            ),
            (
                "php_function_call",
                AttackClass::PhpInjection,
                5.0,
                Scope::Call,
                include_str!("../../data/crs/php-function-names-933150.data"),
            ),
            (
                "java_class",
                AttackClass::JavaInjection,
                7.0,
                Scope::Values,
                include_str!("../../data/crs/java-classes.data"),
            ),
        ]
        .into_iter()
        .map(|(name, class, weight, scope, data)| Lexicon {
            name,
            class,
            weight,
            scope,
            ac: AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::LeftmostLongest)
                .build(phrases(data))
                .expect("CRS phrase lists build"),
        })
        .collect();
        Self { lists }
    }

    /// Whether `path` (`/<file name>`, lowercased) names a restricted file: a phrase of
    /// the restricted-files list that ends where the name ends or at a `.` or `/` (so
    /// `.boto` matches `/.boto` and `/x.boto.bak`, not `/abc.botox.jpg`).
    pub(crate) fn restricted_name(&self, path: &str) -> bool {
        let Some(l) = self.lists.iter().find(|l| l.name == "restricted_file") else {
            return false;
        };
        let b = path.as_bytes();
        l.ac.find_iter(path).any(|m| {
            let phrase_end = b[m.end() - 1];
            phrase_end == b'/' || m.end() == b.len() || matches!(b[m.end()], b'.' | b'/')
        })
    }

    /// Indicators hit by `value` (already decoded and lowercased) at `location`.
    pub(crate) fn scan(
        &self,
        location: &str,
        value: &str,
    ) -> Vec<(AttackClass, &'static str, f64)> {
        self.scan_lists(location, value, None)
    }

    /// [`Lexicons::scan`] with the lists of `class` only.
    pub(crate) fn scan_class(
        &self,
        location: &str,
        value: &str,
        class: AttackClass,
    ) -> Vec<(AttackClass, &'static str, f64)> {
        self.scan_lists(location, value, Some(class))
    }

    fn scan_lists(
        &self,
        location: &str,
        value: &str,
        only: Option<AttackClass>,
    ) -> Vec<(AttackClass, &'static str, f64)> {
        let is_path = location == "path";
        let bytes = value.as_bytes();
        let mut out = Vec::new();
        for l in &self.lists {
            let applies = match l.scope {
                Scope::Path => is_path,
                Scope::Values => !is_path,
                Scope::Any | Scope::Call => true,
            };
            if !applies || only.is_some_and(|c| c != l.class) {
                continue;
            }
            if l.name == "restricted_file" || l.name == "lfi_os_file" {
                let named = match l.name {
                    "restricted_file" => restricted_in_path(&l.ac, value),
                    _ => os_file_named(&l.ac, value, is_path),
                };
                if named {
                    out.push((l.class, l.name, l.weight));
                }
                continue;
            }
            // a call with PHP's argument syntax: a string, variable or number, or empty
            // parentheses followed by more code (`f()[0]`, `f();`); not prose ("use f() to")
            let mut with_args = false;
            let hit = l.ac.find_iter(value).any(|m| match l.scope {
                Scope::Call => {
                    let before_ok = m.start() == 0
                        || !(bytes[m.start() - 1].is_ascii_alphanumeric()
                            || bytes[m.start() - 1] == b'_');
                    // `exec/*x*/()`: PHP reads a comment as a space
                    let after = skip_space_and_comments(&value[m.end()..]);
                    let call = before_ok && after.starts_with('(');
                    if call {
                        let inside = after[1..].trim_start();
                        let empty_then_code = inside
                            .strip_prefix(')')
                            .is_some_and(|r| r.trim_start().starts_with(['[', ';', ')', '-']));
                        with_args |= inside.starts_with(['\'', '"', '$'])
                            || inside.bytes().next().is_some_and(|b| b.is_ascii_digit())
                            || empty_then_code;
                    }
                    call
                }
                _ => true,
            });
            if hit {
                out.push((l.class, l.name, l.weight));
                if with_args {
                    out.push((l.class, "php_function_call_args", 2.0));
                }
            }
        }
        out
    }
}

/// Whether `path` (decoded, lower-cased) names a file of the restricted-files list, not
/// a longer name that ends like one. A phrase that starts with a letter or digit
/// (`config.json`, `wp-config.`) must start a name: after `/`, `\`, `.` or another
/// separator, not glued to the letters, digits, `-` or `_` of a longer name
/// (`/runtime-config.json`, `/playerconfig.json`, `/embeddedserviceconfig.jsonp` are
/// other files). The end is left as the list has it: `.sql.z` is meant to cover
/// `.sql.zip`. Phrases that start with `/` or `.` (`/.git/`, `.htaccess` also in
/// `old.htaccess`) match anywhere, as before. Every occurrence is tried, also ones that
/// overlap a rejected one. The names of data files that pages fetch themselves
/// ([`served_data_name`]) count only at the web root or behind a climb; the bare `/sys/`
/// only behind a climb (the sysfs directories under it are phrases of their own:
/// `sys/class`, `sys/kernel` …), as a site's own `/sys/` directory is not sysfs; a
/// dot-name inside a longer name ([`dot_name_in_longer_name`]) is that longer name.
fn restricted_in_path(ac: &AhoCorasick, path: &str) -> bool {
    let b = path.as_bytes();
    let mut from = 0;
    while let Some(m) = ac.find(Input::new(path).range(from..)) {
        let (start, phrase) = (m.start(), &path[m.start()..m.end()]);
        let whole = starts_a_name(b, start);
        let counts = if served_data_name(phrase) {
            at_root_or_climbed(path, start)
        } else if phrase == "/sys/" {
            placed(path, start).1
        } else {
            !dot_name_in_longer_name(b, start, m.end())
        };
        if whole && counts {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Whether a phrase at `start` starts a name: it starts with a `/`, `.` or other
/// separator, or it follows one, not the letters, digits, `-` or `_` of a longer name.
fn starts_a_name(b: &[u8], start: usize) -> bool {
    let glued = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    !b[start].is_ascii_alphanumeric() || start == 0 || !glued(b[start - 1])
}

/// Whether `value` (decoded, lower-cased) names a file of the OS-files list. A phrase
/// glued to the end of a longer name that starts a path segment names that longer file
/// (`/images/browserconfig.xml`, `/js/app-config.json`), in a value with no `..`
/// anywhere: where a value climbs, a decoder's quirk may stand for the separator
/// (`..%c1%afboot.ini`), and a glued name counts, as it does when the longer name does
/// not start a segment (`.?oboot.ini`). Outside the URL path, a phrase in the path of an
/// `http://` or `https://` URL ([`in_web_url`]) is a resource of that web server, not a
/// file the application opens. Every occurrence is tried, also ones that overlap a
/// rejected one.
fn os_file_named(ac: &AhoCorasick, value: &str, is_path: bool) -> bool {
    let b = value.as_bytes();
    let climbs = value.contains("..");
    let mut from = 0;
    while let Some(m) = ac.find(Input::new(value).range(from..)) {
        let start = m.start();
        let longer = !climbs && in_longer_segment_name(b, start);
        if !longer && (is_path || !in_web_url(value, start)) {
            return true;
        }
        from = start + 1;
    }
    false
}

/// Whether the phrase at `start` (starting with a letter or digit) is glued to letters,
/// digits, `-` or `_` before it, and that run starts right after a `/` or `\`.
fn in_longer_segment_name(b: &[u8], start: usize) -> bool {
    let glued = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    if starts_a_name(b, start) {
        return false;
    }
    let run = b[..start].iter().rposition(|&c| !glued(c));
    run.is_some_and(|i| matches!(b[i], b'/' | b'\\'))
}

/// Whether the phrase at `start` lies in the path of an `http://` or `https://` URL: the
/// word it is in (from the last space, quote, bracket, `|`, `,`, `;`, `=` or `&`) starts
/// with the scheme, slashes and a host, and before the phrase there is no query,
/// fragment, `\`, `%` or `..`. A file API given such a URL opens no local file (PHP's
/// wrappers fetch it over HTTP, which the URL checks read); joined to a directory it
/// names `<dir>/https:/<host>/…` (the path reading, with `//` read as `/`), unless a climb
/// leads out of it, which is why a URL with one does not qualify
/// (`https://x/../../../etc/passwd`).
fn in_web_url(value: &str, start: usize) -> bool {
    let before = &value[..start];
    let word = before
        .rfind(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '|' | '"'
                        | '\''
                        | '`'
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | ','
                        | ';'
                        | '='
                        | '&'
                        | '^'
                )
        })
        .map_or(0, |i| i + 1);
    let url = &before[word..];
    let Some(rest) = (url.strip_prefix("https:/")).or_else(|| url.strip_prefix("http:/")) else {
        return false;
    };
    let rest = rest.trim_start_matches('/');
    let host = rest.split('/').next().unwrap_or("");
    let in_path = rest.len() > host.len() || value[start..].starts_with('/');
    !host.is_empty() && in_path && !rest.contains(['?', '#', '\\', '%']) && !rest.contains("..")
}

/// Whether the phrase at `start..end` is a dot-name (`.profile`, `.idea`: a dot, then
/// letters, digits, `-` or `_`, ending in a letter or digit) inside a name and continued
/// by more of it: after other characters of the name (as `.htaccess` is in
/// `old.htaccess`), and followed by a letter, digit, `_` or a closing bracket
/// (`new_grid.profile_default.png`, `microsoft.ideas.runtime.js`, `[[...profile]]`). That
/// names another file: no server drops letters or brackets from a name (it drops spaces,
/// dots, `:` streams and `;` parameters, which still count). A dot-name that starts a
/// name (`/.profile_x`) and the prefixes of the list (`.bash_`, `.oh-my-`, `.sql.z`) count
/// as before.
fn dot_name_in_longer_name(b: &[u8], start: usize, end: usize) -> bool {
    let name = &b[start..end];
    let one_name = name.len() > 1
        && name[0] == b'.'
        && (name[1..].iter()).all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && name[end - start - 1].is_ascii_alphanumeric();
    let inside = start > 0 && !matches!(b[start - 1], b'/' | b'\\');
    let continued = (b.get(end))
        .is_some_and(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b']' | b')' | b'}'));
    one_name && inside && continued
}

/// Whether `phrase` (of the restricted-files list) names a JSON file that pages fetch
/// as data: `config.json` and its permutations (`config.prod.json`), which single-page
/// apps, widgets and SDKs load at run time, and `package.json`, which browser module
/// loaders and package CDNs read to resolve a package. In a site's own directory these
/// are served on purpose; what the list guards against is a project root exposed as the
/// web root, where the server's own `config.json` and `package.json` sit at `/`.
fn served_data_name(phrase: &str) -> bool {
    let name = phrase.strip_prefix('/').unwrap_or(phrase);
    name.ends_with(".json") && (name.starts_with("config") || name == "package.json")
}

/// Whether the name that starts at `start` (at the phrase, or after the phrase's own
/// leading `/`) is a whole name at the web root (`/config.json`, also after `//` or
/// `/./`) or behind a climb (`/static/../config.json`, `\..\`, `/..;/`): where an exposed
/// project root puts the file, or where a climb looks for it. A drive letter (`/c:\`)
/// starts a file system path, not a site's directory, so a name after one counts too. A
/// name glued to more of the same name (`/analytics.config.json`) is another file.
fn at_root_or_climbed(path: &str, start: usize) -> bool {
    let (root, climbed) = placed(path, start);
    root || climbed
}

/// [`at_root_or_climbed`], told apart: whether the name is at the web root, and whether
/// it is behind a climb or a drive letter.
fn placed(path: &str, start: usize) -> (bool, bool) {
    let start = start + usize::from(path[start..].starts_with('/'));
    let Some(dir) = path[..start].strip_suffix(['/', '\\']) else {
        return (start == 0, false);
    };
    let mut root = true;
    for seg in dir.split(['/', '\\']) {
        // Tomcat and Jetty drop a segment's `;` parameters (`..;`)
        let seg = seg.split(';').next().unwrap_or(seg);
        let climb = seg.len() >= 2 && seg.bytes().all(|c| c == b'.');
        let drive = matches!(seg.as_bytes(), [l, b':'] if l.is_ascii_alphabetic());
        if climb || drive {
            return (false, true);
        }
        root &= seg.is_empty() || seg == ".";
    }
    (root, false)
}

/// `s` after leading whitespace and `/*…*/` comments.
fn skip_space_and_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        match s
            .strip_prefix("/*")
            .and_then(|r| r.find("*/").map(|e| &r[e + 2..]))
        {
            Some(rest) => s = rest,
            None => return s,
        }
    }
}

#[cfg(test)]
mod tests;
