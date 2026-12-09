//! A small POSIX `sh` (dash-like: no brace expansion) for the ping tool's command
//! injection. It runs nothing: a handful of commands are simulated against the fake file
//! system.
//!
//! Covered: `;` `&` `&&` `||` `|` newline, single and double quotes, backslashes,
//! `$VAR` / `${VAR}` (`IFS` is space, tab, newline; unset variables and `$@`, `$*`, `$1`…
//! are empty), `$(…)` and backticks, field splitting of unquoted expansions, pathname
//! globbing (`*`, `?`, `[…]`), redirections (`> file`, `2>&1`, `2>/dev/null`, `< file`) and
//! `#` comments. Anything else (unterminated quotes, `$((…))`, here-documents, `{a,b}`) is a
//! syntax error or a literal, so the simulation errs towards "not exploited".

mod exec;
mod expand;
mod lexer;
#[cfg(test)]
mod tests;

use exec::execute;
use lexer::Lexer;

/// What the PHP page shows: stdout (and stderr where the command line merges it).
#[derive(Debug, Default)]
pub struct Output {
    pub stdout: String,
    pub status: i32,
}

#[derive(Debug)]
pub struct SyntaxError(pub String);

pub const ID_OUTPUT: &str = "uid=33(www-data) gid=33(www-data) groups=33(www-data)";
pub const UNAME_A: &str =
    "Linux demo-shop 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 x86_64 GNU/Linux";

fn run_nested(script: &str, depth: usize) -> Result<Output, SyntaxError> {
    let mut lx = Lexer {
        s: script.as_bytes(),
        i: 0,
        depth,
    };
    let toks = lx.tokens(None)?;
    Ok(execute(&toks, depth))
}

/// Runs a script and returns what `shell_exec` captures: stdout, plus the stderr of
/// commands that redirect it there (`2>&1`). A syntax error runs nothing; `sh` reports it
/// on its own stderr, which is not captured.
pub fn run(script: &str) -> Output {
    run_nested(script, 0).unwrap_or(Output {
        stdout: String::new(),
        status: 2,
    })
}
