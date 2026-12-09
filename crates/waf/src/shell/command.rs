//! The command a shell segment starts with ([`Command`]): its name as a shell resolves
//! it, through wrappers, versions and wildcards, and what its arguments look like; and
//! fork bombs.

use super::Shell;
use super::chars::file_chars;
use super::glob::glob_path;
use super::windows::{drive_path, windows_builtin};
use super::words::{
    DOWNLOADERS, NET_COMMANDS, SENSITIVE_FILES, SYSTEM_DIRS, WINDOWS, WINDOWS_LONG, WRAPPERS,
};

/// A command word as a shell would run it.
pub(super) struct Command {
    pub(super) name: String,
    /// shell-shaped arguments: flags, paths, variables, redirections
    pub(super) has_args: bool,
    /// no arguments at all
    pub(super) bare: bool,
    /// the command was only reached through wildcards (`/u?r/b?n/i?`)
    pub(super) globbed: bool,
    /// an argument names a sensitive file through wildcards (`/e*c/pa*wd`)
    pub(super) glob_file: bool,
    /// reached through a command that runs another (`time sh -c id`, `nohup bash -i`)
    pub(super) wrapped: bool,
    /// an unset variable stands before it (`$u wget x`), expanding to nothing
    pub(super) after_empty: bool,
    /// a variable assignment stands before it (`a=1 cmd`)
    pub(super) after_assignment: bool,
    /// the command that runs it, when it was reached through one (`time`, `env`)
    pub(super) wrapper: Option<String>,
    /// arguments in the command's own syntax rather than a shell's: a number of seconds
    /// (`sleep 5`), a subcommand (`net view`), a Windows tool's words (`netsh firewall
    /// set opmode disable`), a Windows path (`type c:\…`)
    pub(super) own_args: bool,
    /// an argument names a directory of the system it runs on (`/etc/passwd`, `/tmp/x`,
    /// `/dev/tcp/…`): what random text never spells
    pub(super) system_path: bool,
}

impl Shell {
    /// A function that pipes itself into itself or runs itself in the background,
    /// defined in the value: a fork bomb (`:(){ :|:& };:`, `f(){ f & f; }`,
    /// `f(){ f() | f(); }`). Recursive code in other languages calls itself with
    /// arguments, and `||` / `&&` are logic, not a pipe or a background job.
    pub(super) fn fork_bomb(&self, v: &str) -> bool {
        if !v.contains("()") {
            return false;
        }
        self.function_definition.captures_iter(v).take(8).any(|c| {
            let name = &c[1];
            let body: String = c[2].chars().filter(|c| !c.is_whitespace()).collect();
            let body = body.replace("()", "");
            let word = |c: char| c.is_alphanumeric() || c == '_';
            [
                format!("{name}|{name}"),
                format!("{name}&{name}"),
                format!("{name}&"),
            ]
            .iter()
            .any(|shape| {
                body.match_indices(shape.as_str()).any(|(i, _)| {
                    let before = body[..i].chars().next_back();
                    let after = body[i + shape.len()..].chars().next();
                    // whole names, and a background `&` that is not `&&`
                    let part_of_more = before.is_some_and(word)
                        || after.is_some_and(word)
                        || (shape.ends_with('&') && after == Some('&'));
                    !part_of_more
                })
            })
        })
    }

    /// The command name `word` runs, if it runs one of the known commands: its last path
    /// component, without a version (`python3.10`).
    pub(super) fn command_name(&self, word: &str) -> Option<String> {
        let base = executable(word.rsplit('/').next().unwrap_or(word));
        if self.commands.contains(base) {
            return Some(base.to_string());
        }
        self.versioned(base).map(str::to_string)
    }

    /// The command `base` (a file name that is not one itself) runs with a version
    /// after its name (`python3.10`, `php7`, `gcc10.1`). Names of one or two letters
    /// have none: `sh9` and `w.5` are other words that start with them.
    fn versioned<'w>(&self, base: &'w str) -> Option<&'w str> {
        let name = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        (name.len() >= 3 && name.len() < base.len() && self.commands.contains(name)).then_some(name)
    }

    /// The command a shell segment starts with: its name, whether its arguments look
    /// like a shell's (flags, paths, variables, redirections), whether it has no
    /// arguments at all, and whether wildcards hide the command or a sensitive file.
    pub(super) fn command(&self, segment: &str, redirections: bool) -> Option<Command> {
        // SQLite's shell runs the rest of a `.shell` or `.system` line as a command
        // (`1;\n.shell nc -e sh …` through a query that reaches the sqlite3 tool)
        let t = segment.trim_start();
        if let Some(rest) = t
            .strip_prefix(".shell ")
            .or_else(|| t.strip_prefix(".system "))
        {
            if let Some(mut inner) = self.command_word(rest, redirections) {
                inner.wrapped = true;
                return Some(inner);
            }
        }
        let c = self.command_word(segment, redirections)?;
        if !WRAPPERS.contains(&c.name.as_str()) || c.bare {
            return Some(c);
        }
        // the wrapped command: after the wrapper's flags and their values (`watch -n 1`,
        // `timeout 5s`, `sudo -u root`)
        let mut words = segment.split_whitespace().skip_while(|w| {
            !w.rsplit('/')
                .next()
                .unwrap_or(w)
                .starts_with(c.name.as_str())
        });
        words.next(); // the wrapper itself
        let mut rest: Vec<&str> = words.collect();
        while let Some(w) = rest.first() {
            let flag_or_value = w.starts_with('-')
                || w.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                || (w.len() <= 4
                    && w.ends_with(['s', 'm'])
                    && w[..w.len() - 1].bytes().all(|b| b.is_ascii_digit()))
                || (rest.len() > 1 && matches!(*w, "root" | "www-data"));
            if !flag_or_value {
                break;
            }
            rest.remove(0);
        }
        match self.command_word(&rest.join(" "), redirections) {
            Some(mut inner) => {
                inner.wrapped = true;
                inner.wrapper = Some(c.name);
                inner.after_empty |= c.after_empty;
                Some(inner)
            }
            None => Some(c),
        }
    }

    fn command_word(&self, segment: &str, redirections: bool) -> Option<Command> {
        if redirections {
            self.command_in(shell_words(segment))
        } else {
            self.command_in(plain_words(segment))
        }
    }

    /// [`Self::command_word`] over the segment's `words`.
    fn command_in<'a>(&self, words: impl Iterator<Item = &'a str>) -> Option<Command> {
        let mut words = words.peekable();
        let mut after_assignment = false;
        // skip `!`, variable assignments (a=b cmd) and redirections before the command
        while let Some(w) = words.peek() {
            if *w == "!" || assignment(w) || w.starts_with('>') {
                after_assignment |= assignment(w);
                words.next();
            } else {
                break;
            }
        }
        let mut word = words.next()?;
        // `$u wget x`: an unset variable before the command expands to nothing
        let mut after_empty = false;
        let is_variable = |w: &str| {
            w.strip_prefix('$').is_some_and(|n| {
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        };
        if is_variable(word) {
            if let Some(next) = words.peek().filter(|n| self.command_name(n).is_some()) {
                word = next;
                words.next();
                after_empty = true;
            }
        }
        // a bare word inside a sentence ("I like cat videos") has no shell syntax around it
        let rest: Vec<&str> = words.collect();
        // /usr/bin/id → id, python3.10 → python, certutil.exe → certutil
        let base = executable(word.rsplit('/').next().unwrap_or(word));
        let name = if self.commands.contains(base) {
            Some(base)
        } else {
            self.versioned(base)
                .or_else(|| windows_builtin(base, &rest))
        };
        // A command word is a file name or a path to one: what is left of other text
        // (`a,]r:n/as`, `k%b(6,/nl`) only ends in a command's name.
        let plain = word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || !b.is_ascii() || b"._+-:~/%".contains(&b));
        let (name, globbed) = if let Some(name) = name.filter(|_| plain) {
            // `/b?n/cat`: a plain command name behind a wildcard directory
            let globbed = glob_path(word).is_some_and(|p| self.glob_command(&p).is_some());
            (name.to_string(), globbed)
        } else {
            let resolved = glob_path(word).and_then(|p| self.glob_command(&p));
            (resolved?.to_string(), true)
        };
        let glob_file = rest.iter().any(|a| {
            glob_path(a).is_some_and(|p| {
                p.question
                    .is_none_or(|stem| !SENSITIVE_FILES.contains(&stem))
                    && SENSITIVE_FILES.iter().any(|f| p.matches(f))
            })
        });
        // Shell arguments are flags, paths, variables and redirections written as a shell
        // reads them: `-la`, `/etc/passwd`, `$HOME`, `>/tmp/x`. A word with other
        // characters in it (`/x9{z}`, `-q#!`) is not one anyone types.
        let has_args = rest.iter().enumerate().any(|(i, a)| {
            (a.len() > 1
                && (a.starts_with('-') || a.starts_with('+'))
                && !a[1..].starts_with('-')
                && a.as_bytes()
                    .get(1)
                    .is_some_and(|b| b.is_ascii_alphanumeric())
                && file_chars(a))
                || ((a.starts_with('/') || a.starts_with('~') || a.starts_with("./"))
                    && file_chars(a))
                || a.strip_prefix('$').is_some_and(|v| {
                    v.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '{')
                })
                || redirection(a)
                // `< file.txt`, `> /tmp/x`: the operator and its file as two words, a file
                // with a directory or an extension (`a > b > c` is a breadcrumb trail)
                || (!a.is_empty()
                    && a.trim_start_matches(|c: char| c.is_ascii_digit())
                        .bytes()
                        .all(|b| matches!(b, b'<' | b'>' | b'&' | b'|'))
                    && rest.get(i + 1).is_some_and(|t| {
                        t.contains(['/', '.']) && redirection(&format!("{a}{t}"))
                    }))
                || a.contains("/etc/")
                || a.contains("/tmp/")
                || a.contains("/var/")
                // a Windows drive path (its backslashes are gone: `c:windows`, `c:` for
                // `c:\`) after a Windows tool or `dir`
                || (drive_path(a)
                    && (WINDOWS.contains(&name.as_str())
                        || WINDOWS_LONG.contains(&name.as_str())
                        || name == "dir"))
                // what a downloader fetches
                || (DOWNLOADERS.contains(&name.as_str())
                    && ["http://", "https://", "ftp://"].iter().any(|s| a.starts_with(s)))
        });
        // `reg` is one only with a verb and a registry key: a command line in itself
        let has_args = has_args || name == "reg";
        // Arguments in the command's own syntax: what blind injection waits with
        // (`sleep 5`), a subcommand (`net view`), the words a Windows tool takes (`netsh
        // firewall set opmode disable`). `type` is a command only with a Windows path.
        let own_args = match name.as_str() {
            "sleep" => matches!(rest[..], [n] if seconds(n)),
            "net" => rest.first().is_some_and(|a| NET_COMMANDS.contains(a)),
            "type" => true,
            n => {
                (WINDOWS.contains(&n) || WINDOWS_LONG.contains(&n))
                    && !rest.is_empty()
                    && rest.iter().all(|a| file_chars(a))
            }
        };
        let system_path = rest.iter().any(|a| system_path(a));
        Some(Command {
            name,
            has_args,
            bare: rest.is_empty(),
            globbed,
            glob_file,
            wrapped: false,
            after_empty,
            after_assignment,
            wrapper: None,
            own_args,
            system_path,
        })
    }
}

/// A variable assignment a shell carries out before a command (`a=1 cmd`, `lc_all=c`,
/// `a[2]=x`, `a+=y`): a name of letters, digits and `_`, not starting with a digit, then
/// `=`. `ep.site=x links` or `a-b=c` is a command word, the name of a program a shell
/// looks for (the fields of a query string sent as a body), not an assignment.
fn assignment(w: &str) -> bool {
    let Some((name, _)) = w.split_once('=') else {
        return false;
    };
    let name = name.strip_suffix('+').unwrap_or(name);
    let name = match name.split_once('[') {
        Some((n, sub)) if sub.ends_with(']') => n,
        _ => name,
    };
    name.bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A redirection a shell carries out: its operator (`>`, `>>`, `<`, `2>`, `>&`) and the
/// file it names (`>/tmp/x`, `</etc/passwd`, `2>&1`), or a here-string (`<<<id`).
/// `<anonymous>` and `<inline>` in stack traces are placeholders, and a target of other
/// text (`<s{b^t`) is no file name anyone writes.
fn redirection(a: &str) -> bool {
    let a = a.trim_start_matches(|c: char| c.is_ascii_digit());
    if a.starts_with("<<<") {
        return true;
    }
    let target = a.trim_start_matches(['<', '>', '&', '|']);
    target.len() < a.len() && file_chars(target)
}

/// Whether the argument `a` holds a path from the root of a Unix system (`/tmp`,
/// `/etc/passwd`, `>/tmp/x`, `if=/dev/zero`): a `/` that starts it or follows a sign,
/// then one of [`SYSTEM_DIRS`].
fn system_path(a: &str) -> bool {
    a.match_indices('/').any(|(i, _)| {
        (i == 0 || !a.as_bytes()[i - 1].is_ascii_alphanumeric())
            && a[i + 1..]
                .split('/')
                .next()
                .is_some_and(|dir| SYSTEM_DIRS.contains(&dir))
    })
}

/// A number of seconds as `sleep` takes it: `5`, `10`, `0.5`, `5s`.
fn seconds(a: &str) -> bool {
    let n = a.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(a);
    let (int, frac) = n.split_once('.').unwrap_or((n, "0"));
    (1..=4).contains(&int.len())
        && (1..=3).contains(&frac.len())
        && int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
}

/// A Windows program's name without its extension (`certutil.exe` → `certutil`).
fn executable(name: &str) -> &str {
    [".exe", ".com"]
        .iter()
        .find_map(|e| name.strip_suffix(e))
        .filter(|n| !n.is_empty())
        .unwrap_or(name)
}

/// The words of a shell segment, up to a word starting with `#` after the first (a
/// comment: `sh #` runs `sh`).
fn plain_words(segment: &str) -> impl Iterator<Item = &str> {
    let mut first = true;
    segment.split_whitespace().take_while(move |w| {
        let comment = !first && w.starts_with('#');
        first = false;
        !comment
    })
}

/// [`plain_words`] as a shell splits them when the value holds `<` or `>`: a redirection
/// glued to a word starts a word of its own (`cat<<<id` is `cat <<<id`,
/// `cat</etc/passwd` is `cat </etc/passwd`).
fn shell_words(segment: &str) -> impl Iterator<Item = &str> {
    plain_words(segment).flat_map(|w| {
        match w.find(['<', '>']).filter(|&i| i > 0) {
            Some(i) => [Some(&w[..i]), Some(&w[i..])],
            None => [Some(w), None],
        }
        .into_iter()
        .flatten()
    })
}
