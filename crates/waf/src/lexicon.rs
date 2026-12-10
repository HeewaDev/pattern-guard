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
/// overlap a rejected one. The names of data files that pages fetch themselves
/// ([`served_data_name`]) count only at the web root or behind a climb; the bare `/sys/`
/// only behind a climb (the sysfs directories under it are phrases of their own:
/// `sys/class`, `sys/kernel` …), as a site's own `/sys/` directory is not sysfs; a
/// dot-name inside a longer name ([`dot_name_in_longer_name`]) is that longer name.
fn restricted_in_path(ac: &AhoCorasick, path: &str) -> bool {
    let b = path.as_bytes();
    let glued = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut from = 0;
    while let Some(m) = ac.find(Input::new(path).range(from..)) {
        let (start, phrase) = (m.start(), &path[m.start()..m.end()]);
        let whole = !b[start].is_ascii_alphanumeric() || start == 0 || !glued(b[start - 1]);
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
            "/config.json.bak",
            "/config.json~",
            "/config.json;jsessionid=x",
            "/x/..;/config.json",
            "/c:\\inetpub\\config.json",
            "/wp-config.php",
            "/blog/wp-config.php.save",
            "/wp-config-sample.php",
            "/package.json",
            "/old.htaccess",
            "/proc/12345/environ",
            "/get/sys/class",
            "/backup.sql.zip",
            "/x.bash_history",
            "/home/u/.profile",
            "/old.profile",
            "/old.profile.bak",
            "/x.profile~",
            "/x.profile-2020",
            "/x.htaccess;a=1",
            "/x.htaccess::$data",
            "/x.htaccess ",
            "/.profile_default",
            "/.ideas/x",
            "/app/.idea/workspace.xml",
            "/sys/kernel/debug",
            "/static/../sys/portrait",
            "/x/..;/sys/",
        ] {
            assert!(names(&l, "path", p).contains(&"restricted_file"), "{p}");
        }
        // a dot-name continued inside a longer name, a site's own `/sys/` directory
        for p in [
            "/img/new_grid.profile_default.png",
            "/js/microsoft.ideas.runtime.js",
            "/pages/[[...profile]]-ab12.js",
            "/x.password.js",
            "/sys/portrait/item/a.jpg",
        ] {
            assert!(!names(&l, "path", p).contains(&"restricted_file"), "{p}");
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

    /// `config.json` and `package.json`, data files that pages fetch, count at the web
    /// root, behind a climb and after a drive letter, not in a site's own directories; the other names of the
    /// list count in any directory.
    #[test]
    fn served_data_files_count_at_the_root_or_behind_a_climb() {
        let l = Lexicons::new();
        for p in [
            "/config.json",
            "//config.json",
            "/./config.json.old",
            "/config.prod.json",
            "/package.json;x=1",
            "\\config.json",
            "/static/../config.json",
            "/a/b/../../../package.json",
            "/x\\..\\config.json",
            "/x/..;/package.json",
            "/js/.../config.json",
            "/C:/inetpub/wwwroot/package.json",
            "/files/d:\\app\\config.json",
            // other names of the list stay restricted in any directory
            "/app/config/config.php",
            "/app/.env",
            "/shop/composer.json",
            "/node/package-lock.json",
            "/js/credentials.json",
        ] {
            assert!(names(&l, "path", p).contains(&"restricted_file"), "{p}");
        }
        for p in [
            "/api/config.json",
            "/js/widget/config.json",
            "/cache/app/shop.example/config.json",
            "/assets/config.prod.json",
            "/static/components/button/package.json",
            "/analytics.config.json",
            "/x/..config.json",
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
