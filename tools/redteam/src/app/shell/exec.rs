//! Execution: and-or lists, pipelines and redirections, and the simulated commands.

use super::expand::fields;
use super::lexer::Token;
use super::{ID_OUTPUT, Output, UNAME_A};
use crate::app::fs;

const BINARIES: &[(&str, &str)] = &[
    ("cat", "/bin/cat"),
    ("echo", "/bin/echo"),
    ("ls", "/bin/ls"),
    ("ping", "/bin/ping"),
    ("sh", "/bin/sh"),
    ("sleep", "/bin/sleep"),
    ("uname", "/bin/uname"),
    ("head", "/usr/bin/head"),
    ("id", "/usr/bin/id"),
    ("whoami", "/usr/bin/whoami"),
];

/// One simple command. Returns (stdout, stderr, status).
fn exec(argv: &[String], stdin: &str, depth: usize) -> (String, String, i32) {
    let name = argv[0].as_str();
    // merged /usr (Debian 12): /bin and /usr/bin are the same directory
    let base = if name.contains('/') {
        fs::resolve("/srv/app", name).ok().and_then(|r| {
            r.strip_prefix("/usr/bin/")
                .or_else(|| r.strip_prefix("/bin/"))
                .map(str::to_string)
        })
    } else {
        Some(name.to_string())
    };
    let cmd = base.and_then(|b| BINARIES.iter().find(|(n, _)| *n == b).map(|(n, _)| *n));
    let args = &argv[1..];
    let Some(cmd) = cmd else {
        return (String::new(), format!("sh: 1: {name}: not found\n"), 127);
    };
    match cmd {
        "id" => (format!("{ID_OUTPUT}\n"), String::new(), 0),
        "whoami" => ("www-data\n".into(), String::new(), 0),
        "uname" => {
            let all = args.iter().any(|a| a == "-a");
            (
                format!("{}\n", if all { UNAME_A } else { "Linux" }),
                String::new(),
                0,
            )
        }
        "echo" => (format!("{}\n", args.join(" ")), String::new(), 0),
        "sleep" | "sh" => (String::new(), String::new(), 0),
        "ls" => {
            let dir = args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
                .unwrap_or(".");
            match fs::resolve("/srv/app", dir) {
                Ok(d) if fs::is_dir(&d) => (fs::list(&d).join("\n") + "\n", String::new(), 0),
                Ok(f) if fs::read("/", &f).is_ok() => (format!("{dir}\n"), String::new(), 0),
                _ => (
                    String::new(),
                    format!("ls: cannot access '{dir}': No such file or directory\n"),
                    2,
                ),
            }
        }
        "cat" | "head" => {
            let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            if files.is_empty() {
                let text = if cmd == "head" {
                    stdin.lines().take(10).flat_map(|l| [l, "\n"]).collect()
                } else {
                    stdin.to_string()
                };
                return (text, String::new(), 0);
            }
            let (mut out, mut err, mut status) = (String::new(), String::new(), 0);
            for f in files {
                match fs::read("/srv/app", f) {
                    Ok(c) if cmd == "head" => {
                        out.extend(c.lines().take(10).map(|l| format!("{l}\n")));
                    }
                    Ok(c) => out.push_str(c),
                    Err(e) => {
                        err.push_str(&format!("{cmd}: {f}: {}\n", e.message()));
                        status = 1;
                    }
                }
            }
            (out, err, status)
        }
        "ping" => ping(args, depth),
        _ => (String::new(), String::new(), 0),
    }
}

fn ping(args: &[String], _depth: usize) -> (String, String, i32) {
    // `-c 1` and other options; the last operand is the host
    let mut hosts = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
            continue;
        }
        if a == "-c" || a == "-W" || a == "-i" {
            skip = true;
        } else if !a.starts_with('-') {
            hosts.push(a.as_str());
        }
    }
    let Some(host) = hosts.last() else {
        return (
            String::new(),
            "ping: usage error: Destination address required\n".into(),
            1,
        );
    };
    let ip = match *host {
        "localhost" | "127.0.0.1" => Some("127.0.0.1"),
        "example.com" | "shop.example" => Some("93.184.215.14"),
        h if h.split('.').count() == 4 && h.split('.').all(|o| o.parse::<u8>().is_ok()) => Some(h),
        _ => None,
    };
    match ip {
        Some(ip) => (
            format!(
                "PING {host} ({ip}) 56(84) bytes of data.\n64 bytes from {ip}: icmp_seq=1 ttl=64 time=0.042 ms\n\n--- {host} ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss, time 0ms\n"
            ),
            String::new(),
            0,
        ),
        None => (
            String::new(),
            format!("ping: {host}: Name or service not known\n"),
            2,
        ),
    }
}

struct Simple {
    argv: Vec<String>,
    redirects: Vec<(u32, &'static str, String)>,
}

pub(super) fn execute(toks: &[Token], depth: usize) -> Output {
    // split into and-or lists of pipelines
    let mut out = String::new();
    let mut status = 0;
    let mut i = 0;
    let mut skip_next = false; // && / || short-circuit
    while i < toks.len() {
        // one pipeline
        let mut pipeline: Vec<Simple> = Vec::new();
        let mut cur = Simple {
            argv: Vec::new(),
            redirects: Vec::new(),
        };
        let mut sep = ";";
        while i < toks.len() {
            match &toks[i] {
                Token::Word(p) => cur.argv.extend(fields(p)),
                Token::Redirect { fd, kind } => {
                    let target = match toks.get(i + 1) {
                        Some(Token::Word(p)) => fields(p).join(" "),
                        _ => {
                            return Output {
                                stdout: out,
                                status: 2,
                            };
                        }
                    };
                    cur.redirects.push((*fd, kind, target));
                    i += 1;
                }
                Token::Op("|") => {
                    pipeline.push(std::mem::replace(
                        &mut cur,
                        Simple {
                            argv: Vec::new(),
                            redirects: Vec::new(),
                        },
                    ));
                }
                Token::Op(op) => {
                    sep = op;
                    i += 1;
                    break;
                }
            }
            i += 1;
        }
        pipeline.push(cur);
        if !skip_next {
            let mut stdin = String::new();
            for (k, cmd) in pipeline.iter().enumerate() {
                let last = k + 1 == pipeline.len();
                let mut input = std::mem::take(&mut stdin);
                for (fd, kind, target) in &cmd.redirects {
                    if *fd == 0 && *kind == "<" {
                        input = fs::read("/srv/app", target).unwrap_or("").to_string();
                    }
                }
                let (so, se, st) = if cmd.argv.is_empty() {
                    (String::new(), String::new(), 0)
                } else {
                    exec(&cmd.argv, &input, depth)
                };
                status = st;
                let (mut so, mut se) = (so, se);
                for (fd, kind, target) in &cmd.redirects {
                    match (*fd, *kind, target.as_str()) {
                        (2, ">&", "1") => {
                            so.push_str(&se);
                            se.clear();
                        }
                        (1, ">&", "2") => {
                            se.push_str(&so);
                            so.clear();
                        }
                        (1, ">" | ">>", _) => so.clear(),
                        (2, ">" | ">>", _) => se.clear(),
                        _ => {}
                    }
                }
                // what is left on stderr is not captured
                drop(se);
                if last {
                    out.push_str(&so);
                } else {
                    stdin = so;
                }
            }
        }
        skip_next = match sep {
            "&&" => skip_next || status != 0,
            "||" => !skip_next && status == 0,
            _ => false,
        };
    }
    Output {
        stdout: out,
        status,
    }
}
