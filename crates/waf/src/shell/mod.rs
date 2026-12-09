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
//!
//! `words.rs` holds the command and file tables and `chars.rs` the byte classes a word
//! is read with; `normalize.rs` undoes the evasions, `command.rs` reads the command a
//! segment starts with, `glob.rs` resolves wildcard paths, `windows.rs` reads Windows
//! arguments, and `scan.rs` splits a value into commands and scores them.

use std::collections::HashSet;

use regex::Regex;

mod chars;
mod command;
mod glob;
mod normalize;
mod scan;
#[cfg(test)]
mod tests;
mod windows;
mod words;

use words::{DANGEROUS, DANGEROUS_WINDOWS, EXTRA, WINDOWS, WINDOWS_LONG};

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
        let mut commands: HashSet<String> = include_str!("../../data/crs/unix-shell.data")
            .lines()
            .filter_map(|l| l.trim().strip_prefix("bin/"))
            .map(str::to_ascii_lowercase)
            .collect();
        commands.extend(
            include_str!("../../data/crs/unix-shell-builtins.data")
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
}
