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
                include_str!("../data/crs/lfi-os-files.data"),
            ),
            (
                "restricted_file",
                AttackClass::PathTraversal,
                7.0,
                Scope::Path,
                include_str!("../data/crs/restricted-files.data"),
            ),
            (
                "ai_assistant_file",
                AttackClass::PathTraversal,
                7.0,
                Scope::Path,
                include_str!("../data/ai-assistant-files.data"),
            ),
            (
                "unix_shell",
                AttackClass::CommandInjection,
                4.0,
                Scope::Values,
                include_str!("../data/crs/unix-shell.data"),
            ),
            (
                "php_function_call",
                AttackClass::PhpInjection,
                5.0,
                Scope::Call,
                include_str!("../data/crs/php-function-names-933150.data"),
            ),
            (
                "java_class",
                AttackClass::JavaInjection,
                7.0,
                Scope::Values,
                include_str!("../data/crs/java-classes.data"),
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
            if l.name == "restricted_file" {
                if restricted_in_path(&l.ac, value) {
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
/// overlap a rejected one.
fn restricted_in_path(ac: &AhoCorasick, path: &str) -> bool {
    let b = path.as_bytes();
    let glued = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut from = 0;
    while let Some(m) = ac.find(Input::new(path).range(from..)) {
        let start = m.start();
        if !b[start].is_ascii_alphanumeric() || start == 0 || !glued(b[start - 1]) {
            return true;
        }
        from = start + 1;
    }
    false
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
mod tests {
    use super::*;

    fn names(l: &Lexicons, loc: &str, v: &str) -> Vec<&'static str> {
        l.scan(loc, v).into_iter().map(|(_, n, _)| n).collect()
    }

    #[test]
    fn lists_load_and_match() {
        let l = Lexicons::new();
        assert!(
            (l.lists.iter()).all(|x| x.ac.patterns_len()
                > if x.name == "ai_assistant_file" {
                    20
                } else {
                    50
                }),
            "every list loaded"
        );
        assert!(names(&l, "query:f", "../../etc/passwd").contains(&"lfi_os_file"));
        assert!(names(&l, "path", "/.git/config").contains(&"restricted_file"));
        // OS files in the URL path too (a climb's target)
        assert!(names(&l, "path", "/static/../../etc/nginx/nginx.conf").contains(&"lfi_os_file"));
        for p in [
            "/.cursor/mcp.json",
            "/app/.claude/settings.local.json",
            "/.aider.chat.history.md",
        ] {
            assert!(names(&l, "path", p).contains(&"ai_assistant_file"), "{p}");
        }
        for p in [
            "/api/continue/session",
            "/blog/claude-tips",
            "/css/cursor.css",
        ] {
            assert!(!names(&l, "path", p).contains(&"ai_assistant_file"), "{p}");
        }
        assert!(
            !names(&l, "query:f", ".git/config").contains(&"restricted_file"),
            "path-only list"
        );
        assert!(names(&l, "body:cmd", "; /bin/bash -c id").contains(&"unix_shell"));
        assert!(names(&l, "body:x", "java.lang.Runtime").contains(&"java_class"));
    }

    /// A restricted file named in a path, also with a backup suffix or path parameters;
    /// not a longer name that ends like one (served files of the recorded shapes: SDK and
    /// widget configs, a JSONP endpoint).
    #[test]
    fn restricted_files_are_whole_names_in_a_path() {
        let l = Lexicons::new();
        for p in [
            "/.git/config",
            "/config.json",
            "/app/config/config.json",
            "/config.json.bak",
            "/config.json~",
            "/config.json;jsessionid=x",
            "/x/..;/config.json",
            "/c:\\inetpub\\config.json",
            "/wp-config.php",
            "/blog/wp-config.php.save",
            "/wp-config-sample.php",
            "/package.json",
            "/static/package.json",
            "/old.htaccess",
            "/proc/12345/environ",
            "/get/sys/class",
            "/backup.sql.zip",
        ] {
            assert!(names(&l, "path", p).contains(&"restricted_file"), "{p}");
        }
        for p in [
            "/chat/rest/embeddedservice/embeddedserviceconfig.jsonp",
            "/lt-address/shipping/queryformconfig.jsonp",
            "/web-sdk/config/runtime-config.json",
            "/content/dam/login/auth-config.json",
            "/config/playerconfig.json",
            "/scripts/onetagdefaultconfig.json",
            "/static/old_config.php",
        ] {
            assert!(!names(&l, "path", p).contains(&"restricted_file"), "{p}");
        }
    }

    #[test]
    fn php_functions_need_a_call() {
        let l = Lexicons::new();
        assert!(
            names(&l, "query:x", "file_get_contents('/etc/passwd')").contains(&"php_function_call")
        );
        assert!(names(&l, "query:x", "file_get_contents ( $f )").contains(&"php_function_call"));
        assert!(
            !names(&l, "query:x", "please file_get_contents later").contains(&"php_function_call")
        );
        assert!(
            !names(&l, "query:x", "my_file_get_contents(1)").contains(&"php_function_call"),
            "word boundary"
        );
    }
}
