//! Expansion: variables, pathname globbing against the fake file system, and field
//! splitting.

use super::lexer::Piece;
use crate::app::fs;

pub(super) fn variable(name: &str) -> String {
    match name {
        "IFS" => " \t\n".into(),
        "HOME" => "/var/www".into(),
        "PATH" => "/usr/bin:/bin".into(),
        "PWD" => "/srv/app".into(),
        "USER" | "LOGNAME" => "www-data".into(),
        "SHELL" => "/bin/sh".into(),
        "?" => "0".into(),
        "$" => "4242".into(),
        "#" => "0".into(),
        "0" => "sh".into(),
        _ => String::new(),
    }
}

/// Glob match of one path component (`*`, `?`, `[…]`).
fn glob_match(pat: &[char], s: &[char]) -> bool {
    match pat.first() {
        None => s.is_empty(),
        Some('*') => (0..=s.len()).any(|k| glob_match(&pat[1..], &s[k..])),
        Some('?') => !s.is_empty() && glob_match(&pat[1..], &s[1..]),
        Some('[') => {
            let Some(close) = pat.iter().skip(1).position(|&c| c == ']').map(|p| p + 1) else {
                return s.first() == Some(&'[') && glob_match(&pat[1..], &s[1..]);
            };
            let set = &pat[1..close];
            let (neg, set) = match set.first() {
                Some('!') | Some('^') => (true, &set[1..]),
                _ => (false, set),
            };
            let Some(&ch) = s.first() else { return false };
            let mut hit = false;
            let mut k = 0;
            while k < set.len() {
                if k + 2 < set.len() && set[k + 1] == '-' {
                    hit |= set[k] <= ch && ch <= set[k + 2];
                    k += 3;
                } else {
                    hit |= set[k] == ch;
                    k += 1;
                }
            }
            hit != neg && glob_match(&pat[close + 1..], &s[1..])
        }
        Some(c) => s.first() == Some(c) && glob_match(&pat[1..], &s[1..]),
    }
}

/// Pathname expansion of an absolute or cwd-relative pattern against the fake file system.
fn glob(pattern: &str) -> Vec<String> {
    let abs = if pattern.starts_with('/') {
        pattern.to_string()
    } else {
        format!("/srv/app/{pattern}")
    };
    let pat: Vec<&str> = abs.split('/').skip(1).collect();
    let mut hits: Vec<String> = fs::all_paths()
        .filter(|p| {
            let comps: Vec<&str> = p.split('/').skip(1).collect();
            comps.len() == pat.len()
                && comps.iter().zip(&pat).all(|(c, q)| {
                    // `*` doesn't match a leading dot
                    (!c.starts_with('.') || q.starts_with('.'))
                        && glob_match(
                            &q.chars().collect::<Vec<_>>(),
                            &c.chars().collect::<Vec<_>>(),
                        )
                })
        })
        .map(|p| {
            if pattern.starts_with('/') {
                p.to_string()
            } else {
                p.trim_start_matches("/srv/app/").to_string()
            }
        })
        .collect();
    hits.sort();
    hits
}

/// Field splitting and globbing: the words a token becomes.
pub(super) fn fields(pieces: &[Piece]) -> Vec<String> {
    let mut words: Vec<(String, bool)> = Vec::new(); // (text, has unquoted glob chars)
    let mut cur = String::new();
    let mut cur_glob = false;
    let mut have = false;
    for p in pieces {
        match p {
            Piece::Quoted(s) => {
                cur.push_str(s);
                have = true;
            }
            Piece::Plain(s) => {
                cur_glob |= s.contains(['*', '?', '[']);
                cur.push_str(s);
                have = true;
            }
            Piece::Expanded(s) => {
                let mut parts = s.split([' ', '\t', '\n']).peekable();
                let mut first = true;
                while let Some(part) = parts.next() {
                    if !first {
                        if have || !cur.is_empty() {
                            words.push((std::mem::take(&mut cur), cur_glob));
                        }
                        cur_glob = false;
                        have = false;
                    }
                    first = false;
                    if !part.is_empty() {
                        cur_glob |= part.contains(['*', '?', '[']);
                        cur.push_str(part);
                        have = true;
                    }
                    let _ = parts.peek();
                }
            }
        }
    }
    if have || !cur.is_empty() {
        words.push((cur, cur_glob));
    }
    let mut out = Vec::new();
    for (w, g) in words {
        if g {
            let hits = glob(&w);
            if hits.is_empty() {
                out.push(w);
            } else {
                out.extend(hits);
            }
        } else {
            out.push(w);
        }
    }
    out
}
