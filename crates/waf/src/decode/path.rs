//! A value read as a file API reads a path, and the climb a filter that strips `../`
//! leaves.

/// Top directories of a file system's root that applications don't have themselves:
/// Unix (`etc`, `proc`...) and a Windows drive's (`windows`, `inetpub`...). A climb that
/// ends at one, or a path that starts at one, has left the application for the system.
/// Directories that applications also have (`home`, `lib`, `bin`, `tmp`, `dev`, `users`)
/// are not among them.
pub(crate) const ROOT_DIRS: &[&str] = &[
    "etc",
    "proc",
    "sys",
    "boot",
    "root",
    "var",
    "usr",
    "opt",
    "srv",
    "mnt",
    "windows",
    "winnt",
    "inetpub",
    "programdata",
    "program files",
    "program files (x86)",
    "progra~1",
    "progra~2",
    "documents and settings",
];

/// Whether `v` (decoded, lowercased) is a relative path whose first directory is one of
/// [`ROOT_DIRS`] (`etc/shadow`, `proc\self\environ`): a path from the file system's root
/// without its leading `/`, which an application that prepends `/` or runs in `/` opens.
pub(crate) fn from_root_dir(v: &str) -> bool {
    v.split_once(['/', '\\'])
        .is_some_and(|(first, rest)| !rest.is_empty() && ROOT_DIRS.contains(&first))
}

/// `s` (decoded, lowercased) as a file API reads it as a path, for the traversal
/// indicators and the OS-file list: full-width ASCII (`ｅｔｃ`, NFKC and Windows best-fit
/// mapping fold it) and look-alike dots and slashes folded, `\` read as `/` (Windows, and
/// Java, PHP and .NET there), each segment's `;` parameters dropped (Tomcat and Jetty
/// resolve `..;/` as `../`), a run of separators read as one and `.` segments dropped
/// (`/etc//passwd`, `/./etc/./passwd`). `name/..` is left as written: the climb is what
/// the indicators count. The private-use separators ([`join_private_use`]) count where
/// they join two parts. `None` when this changes nothing.
pub(crate) fn canonical_path(s: &str) -> Option<String> {
    let joined = join_private_use(s);
    let folded = match fold_path_chars(joined.as_deref().unwrap_or(s)) {
        Some(f) => f,
        None => joined?,
    };
    let canonical = path_segments(&folded);
    (canonical != s).then_some(canonical)
}

/// `s` with the private-use characters U+F025 and U+EFC8 (`%uf025`, `%uefc8`) read as `/`
/// where they join two parts (not white space, not the start or end of the value). Old
/// IIS bypass lists and CRS rule 930100 count them as separators, but no decoder that
/// could be found makes one of them: Windows' best-fit tables map neither to `/` or `\`
/// (Big5 turns them into 83 73 and 82 D5), and their low bytes are `%` and `È`. So they
/// are read as look-alike separators only, where a separator would stand; with white space
/// or the value's end beside them (`Rabatt 50`, then a Symbol-font `%` from a word
/// processor: U+F025) they are left.
fn join_private_use(s: &str) -> Option<String> {
    let private = |c: char| matches!(c, '\u{f025}' | '\u{efc8}');
    if !(s.contains('\u{f025}') || s.contains('\u{efc8}')) {
        return None;
    }
    let chars: Vec<char> = s.chars().collect();
    let part = |i: Option<usize>| {
        i.and_then(|i| chars.get(i))
            .is_some_and(|c| !c.is_whitespace())
    };
    let joined: String = (chars.iter().enumerate())
        .map(|(i, &c)| match c {
            c if private(c) && part(i.checked_sub(1)) && part(Some(i + 1)) => '/',
            c => c,
        })
        .collect();
    (joined != s).then_some(joined)
}

/// The path left when a filter removes `../` (or `..\`) once, as `str_replace('../', '',
/// $p)` does, in [`canonical_path`] form, when that leaves more climbing steps than the
/// path itself has: `....//` and `..././` are written to become `../` there.
pub(crate) fn stripped_climb(s: &str) -> Option<String> {
    // `..` before a separator, as written or once look-alikes are folded
    if !(s.contains("../") || s.contains("..\\") || (!s.is_ascii() && s.contains(".."))) {
        return None;
    }
    let folded = fold_path_chars(s).unwrap_or_else(|| s.to_string());
    if !folded.contains("../") {
        return None;
    }
    // climbing steps: `..` segments with a separator after them
    let steps = |p: &str| {
        let segs: Vec<&str> = p.split('/').collect();
        segs[..segs.len() - 1]
            .iter()
            .filter(|seg| **seg == "..")
            .count()
    };
    let stripped = path_segments(&folded.replace("../", ""));
    (steps(&stripped) > steps(&path_segments(&folded))).then_some(stripped)
}

/// A dot, slash or backslash look-alike that path canonicalisers fold (full-width `．`
/// `／` `＼`, one-dot leader, small full stop, division and fraction slashes, set minus),
/// as a path reads it: a dot or `/`.
fn path_lookalike(c: char) -> Option<char> {
    Some(match c {
        '\u{ff0e}' | '\u{2024}' | '\u{fe52}' => '.',
        '\u{ff0f}' | '\u{2215}' | '\u{2044}' | '\u{29f8}' | '\u{ff3c}' | '\u{2216}'
        | '\u{fe68}' | '\u{29f9}' => '/',
        _ => return None,
    })
}

/// `s` with look-alike dots and slashes and full-width ASCII folded to ASCII and `\` read
/// as `/`; `None` when it has nothing a path canonicaliser would change. Full-width
/// letters are folded only in a value with a separator: in text they are just text.
fn fold_path_chars(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let ascii_sep = b.iter().any(|&c| c == b'/' || c == b'\\');
    let wide = !s.is_ascii()
        && s.chars().any(|c| {
            path_lookalike(c).is_some() || (ascii_sep && ('\u{ff01}'..='\u{ff5e}').contains(&c))
        });
    // `//` after a scheme's `:` is a URL, not a run of separators
    let run = s
        .match_indices("//")
        .any(|(i, _)| i == 0 || b[i - 1] != b':');
    // a segment's `;` parameters, which a servlet container drops (a `;` in text is none)
    let params = b.contains(&b';')
        && s.split('/')
            .any(|seg| seg.split_once(';').is_some_and(|(_, p)| path_params(p)));
    let changes = wide || b.contains(&b'\\') || run || params || s.contains("./");
    if !changes {
        return None;
    }
    if !wide {
        return Some(s.replace('\\', "/"));
    }
    Some(
        s.chars()
            .map(|c| match c {
                '\\' => '/',
                c if wide => path_lookalike(c).unwrap_or_else(|| match c {
                    '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0)
                        .unwrap_or(c)
                        .to_ascii_lowercase(),
                    c => c,
                }),
                c => c,
            })
            .collect(),
    )
}

/// Whether `params`, what follows a path segment's first `;`, are path parameters: a name
/// and value (`;jsessionid=a1`) or nothing (`..;/`). Random text (a bot manager's sensor
/// string) with a `;` somewhere before a `/` is not.
fn path_params(params: &str) -> bool {
    params
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b'_' | b'-' | b'.' | b';'))
}

/// `/`-separated `p` with each segment's `;` parameters ([`path_params`]) dropped, empty
/// segments (runs of separators) and `.` segments dropped; a leading `/` is kept.
fn path_segments(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    if p.starts_with('/') {
        out.push('/');
    }
    let mut first = true;
    for seg in p.split('/') {
        let seg = match seg.split_once(';') {
            Some((name, params)) if path_params(params) => name,
            _ => seg,
        };
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !first {
            out.push('/');
        }
        out.push_str(seg);
        first = false;
    }
    // `../.` is a directory, as `../` is
    if !first && (p.ends_with('/') || p.ends_with("/.")) {
        out.push('/');
    }
    out
}
