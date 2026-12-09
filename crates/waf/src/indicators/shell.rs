//! Command injection, with the patterns built from the shared command list.

use super::AttackClass::*;
use super::{Indicator, built, i};

const CMDS: &str = r"(cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|powershell|pwsh|cmd|ping|nslookup|dig|python[23]?|perl|ruby|php|rm|chmod|chown|echo|printenv|env|ifconfig|ipconfig|systeminfo|tasklist|base64|telnet|ssh|scp)";

pub(super) fn shell() -> Vec<Indicator> {
    // A bare command piped on (`|cat|`) only into another command (`|id|base64`) or the
    // application's own text (`a|id|` at the value's end): the fields of a delimited
    // list (`brand|cat|facet`) are piped into nothing that runs.
    let cmd_chain = format!(
        r#"([;&|\n]|\$\()\s*{CMDS}(\s*$|\s*[;&`)]|\s*\|\||\s*\|\s*({CMDS}\b|['"]?\s*$)|\s+[-/]|\s+(https?|ftp)://|\s+\$)"#
    );
    let backtick_args = format!(r"`\s*{CMDS}\s+[^`]+`");
    let backtick_bare = format!(r"`\s*{CMDS}\s*`");
    // glued to the argument before it, as a shell reads it (`127.0.0.1`id``): Markdown
    // puts a space before inline code, and MySQL a dot before a quoted column
    let backtick_glued = format!(r"[a-z0-9=]`\s*{CMDS}\s*`");
    let abs_cmd = format!(r"(^|[;&|(\s])/(usr/)?s?bin/{CMDS}\b");
    vec![
        // ---- command injection ----
        built(CommandInjection, "shell_chain", 7.0, cmd_chain),
        i(
            CommandInjection,
            "command_substitution",
            4.0,
            r"\$\(\s*[a-z]+[^)]*\)",
        ),
        built(
            CommandInjection,
            "backtick_command_args",
            7.0,
            backtick_args,
        ),
        // `ls` is also how people write code in Markdown: log, don't block, on its own.
        built(CommandInjection, "backtick_command", 4.0, backtick_bare),
        built(
            CommandInjection,
            "backtick_command_glued",
            7.0,
            backtick_glued,
        ),
        built(CommandInjection, "absolute_path_command", 7.0, abs_cmd),
        i(
            CommandInjection,
            "ssi_directive",
            8.0,
            r"<!--\s*#\s*(exec|include|echo|config|printenv)\b",
        ),
        i(
            CommandInjection,
            "shell_path",
            6.0,
            r"(/bin/(ba|z|da)?sh\b|/usr/bin/(env|python|perl)\b|\bcmd(\.exe)?\s+/c\b|powershell(\.exe)?\s+-)",
        ),
        i(
            CommandInjection,
            "reverse_shell",
            6.0,
            r"/dev/(tcp|udp)/|>\s*/dev/null|\bnc\s+-[elvnp]",
        ),
        i(CommandInjection, "ifs_evasion", 5.0, r"\$\{?ifs\}?"),
        // `() { :; }; …`: a variable's value that starts as a Bash function definition, the
        // shape that runs code in Bash before 4.3 (Shellshock). CGI passes every header to
        // the program as a variable, so it counts in every header. A value starts a
        // parameter, a path segment (frameworks bind them to parameters) or an assignment
        // (`X=() {`, `env x='() {…' bash -c …`), quoted or not.
        i(
            CommandInjection,
            "shellshock_function",
            7.0,
            r#"(^|[/=])\s*['"]?\s*\(\s*\)\s*\{"#,
        ),
    ]
}
