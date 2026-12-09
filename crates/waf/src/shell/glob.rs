//! Wildcard paths (`/u?r/b?n/i?`, `/e*c/pa*wd`): reading one, matching it, and the
//! command it runs.

use super::Shell;
use super::words::BIN_DIRS;

/// One element of a wildcard pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Tok {
    Lit(u8),
    /// `?`
    Any,
    /// `*`
    Star,
    /// `[abc]`, `[a-z]`, `[!x]`: (negated, inclusive byte ranges)
    Set(bool, Vec<(u8, u8)>),
}

/// An absolute path written with shell wildcards, component by component.
pub(super) struct GlobPath<'a> {
    parts: Vec<Vec<Tok>>,
    /// The path without its last character when that is the only wildcard, a `?`
    /// (`/bin/i?`, but also "is it in /bin/ls?").
    pub(super) question: Option<&'a str>,
}

impl GlobPath<'_> {
    /// Whether the pattern matches the literal absolute path `path`.
    pub(super) fn matches(&self, path: &str) -> bool {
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
pub(super) fn glob_path(word: &str) -> Option<GlobPath<'_>> {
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
pub(super) fn tokens(c: &str) -> Option<Vec<Tok>> {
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
pub(super) fn glob_match(p: &[Tok], s: &str) -> bool {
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

impl Shell {
    /// The command a wildcard path runs, if it can run one from a standard directory
    /// (dangerous commands first). A name that is only `*` matches anything and is not
    /// taken as a command.
    pub(super) fn glob_command(&self, p: &GlobPath) -> Option<&str> {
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
