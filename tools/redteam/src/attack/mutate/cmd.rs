//! Shell commands: quoting, globbing, absolute paths, empty variables and separators.

use crate::rng::Rng;

/// Splits a command-injection payload into (prefix up to the first separator, the
/// injected command part, suffix such as a trailing `#`).
fn cmd_split(s: &str) -> (String, String, String) {
    for sep in ["&&", "||", ";", "|", "&", "\n", "$(", "`"] {
        if let Some(i) = s.find(sep) {
            let (pre, rest) = s.split_at(i + sep.len());
            let (cmd, suf) = match rest.rfind(" #") {
                Some(k) => rest.split_at(k),
                None => (rest, ""),
            };
            let (cmd, close) = if sep == "$(" {
                match cmd.rfind(')') {
                    Some(k) => cmd.split_at(k),
                    None => (cmd, ""),
                }
            } else if sep == "`" {
                match cmd.rfind('`') {
                    Some(k) => cmd.split_at(k),
                    None => (cmd, ""),
                }
            } else {
                (cmd, "")
            };
            return (pre.to_string(), cmd.to_string(), format!("{close}{suf}"));
        }
    }
    (String::new(), s.to_string(), String::new())
}

pub(super) fn cmd_command_part(s: &str, f: impl Fn(&str) -> String) -> String {
    let (pre, cmd, suf) = cmd_split(s);
    // keep a leading space after the separator as it is
    let lead = cmd.len() - cmd.trim_start().len();
    format!("{pre}{}{}{suf}", &cmd[..lead], f(&cmd[lead..]))
}

/// Applies `f` to each word of the injected command.
pub(super) fn cmd_words(s: &str, mut f: impl FnMut(&str) -> String) -> String {
    let (pre, cmd, suf) = cmd_split(s);
    let mut out = String::new();
    for (i, w) in cmd.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if w.is_empty() || w.starts_with('-') || w.contains('$') {
            out.push_str(w);
        } else {
            out.push_str(&f(w));
        }
    }
    format!("{pre}{out}{suf}")
}

pub(super) fn quote_inside(w: &str, rng: &mut Rng) -> String {
    if w.len() < 2 || w.contains(['\'', '"', '\\']) {
        return w.to_string();
    }
    let k = 1 + rng.below(w.len() - 1);
    match rng.below(3) {
        0 => format!("{}''{}", &w[..k], &w[k..]),
        1 => format!("{}\"\"{}", &w[..k], &w[k..]),
        _ => format!("{}\\{}", &w[..k], &w[k..]),
    }
}

pub(super) fn glob_word(w: &str) -> String {
    let path = match w {
        "cat" => "/bin/cat",
        "id" => "/usr/bin/id",
        "whoami" => "/usr/bin/whoami",
        "uname" => "/bin/uname",
        "head" => "/usr/bin/head",
        p if p.starts_with('/') => p,
        other => return other.to_string(),
    };
    // replace every other letter of each component with `?`
    path.split('/')
        .map(|c| {
            c.chars()
                .enumerate()
                .map(|(i, ch)| {
                    if i % 2 == 1 && ch.is_ascii_alphabetic() {
                        '?'
                    } else {
                        ch
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub(super) fn abs_path(w: &str) -> String {
    match w {
        "cat" | "ls" | "uname" | "echo" | "sleep" => format!("/bin/{w}"),
        "id" | "whoami" | "head" => format!("/usr/bin/{w}"),
        other => other.to_string(),
    }
}

pub(super) fn empty_var(w: &str, rng: &mut Rng) -> String {
    if w.len() < 2 || w.starts_with('/') {
        return w.to_string();
    }
    let k = 1 + rng.below(w.len() - 1);
    let v = *rng.pick(&["$@", "${x}", "$9"]);
    format!("{}{v}{}", &w[..k], &w[k..])
}

pub(super) fn cmd_separator(s: &str, rng: &mut Rng) -> String {
    let (pre, cmd, suf) = cmd_split(s);
    let cmd = cmd.trim();
    let suf = suf.trim_start_matches(['`', ')']);
    match rng.below(7) {
        0 => format!("127.0.0.1;{cmd}{suf}"),
        1 => format!("127.0.0.1\n{cmd}{suf}"),
        2 => format!("127.0.0.1 && {cmd}{suf}"),
        3 => format!("x || {cmd}{suf}"),
        4 => format!("127.0.0.1|{cmd}{suf}"),
        5 => format!("$({cmd}){suf}"),
        _ => {
            let _ = pre;
            format!("`{cmd}`{suf}")
        }
    }
}
