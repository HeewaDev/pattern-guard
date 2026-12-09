//! Matching a request's path or a template against the documented operations.

use std::collections::HashMap;

use super::operation::{Operation, ParamKind, Piece, Seg};
use super::{ApiSpec, MAX_MATCH_BYTES};

impl ApiSpec {
    pub fn operations(&self) -> &[Operation] {
        &self.ops
    }

    pub fn operation(&self, i: usize) -> Option<&Operation> {
        self.ops.get(i)
    }

    /// The operation documenting `METHOD template`, where `template` is a discovery
    /// template (`/orders/{n}`, see `discovery::template`) or a raw path. The most
    /// specific match wins (most literal segments, then document order). `HEAD` also
    /// matches `GET`; `OPTIONS` (CORS preflight) matches any operation on the path.
    pub fn find(&self, method: &str, template: &str) -> Option<usize> {
        if template.len() > MAX_MATCH_BYTES {
            return None;
        }
        let segs: Vec<&str> = split(template);
        let candidates: Vec<usize> = match method {
            "OPTIONS" => (0..self.ops.len()).collect(),
            "HEAD" => [self.by_method.get("HEAD"), self.by_method.get("GET")]
                .into_iter()
                .flatten()
                .flatten()
                .copied()
                .collect(),
            m => self.by_method.get(m).cloned().unwrap_or_default(),
        };
        let mut best: Option<(usize, usize)> = None;
        for base in &self.bases {
            let Some(rest) = strip_base(&segs, base) else {
                continue;
            };
            for &i in &candidates {
                let op = &self.ops[i];
                if op.segs.len() == rest.len()
                    && op.segs.iter().zip(rest).all(|(s, t)| seg_matches(s, t))
                {
                    let score = op.literals();
                    if best.is_none_or(|(_, b)| score > b) {
                        best = Some((i, score));
                    }
                }
            }
        }
        best.map(|(i, _)| i)
    }

    /// The inventory template of a request that operation `i` documents, matched against
    /// its raw path `raw` (see [`ApiSpec::find`]; `template` is its discovery template).
    /// Segments at the operation's parameters become a placeholder, the discovery
    /// template's own (`{n}`, `{uuid}`, …) or `{param}`, and a segment that mixes text and
    /// parameters keeps its text (`{param}.json`). Literal segments stay as documented. So
    /// a documented parameter never keeps a value (`/users/alice` under
    /// `/users/{username}` is `/users/{param}`), and a documented literal is never
    /// collapsed or taken for a token (`/api/getS3PresignedURL`). `None` when the two paths
    /// don't line up or the operation doesn't match.
    pub fn template_of(&self, i: usize, raw: &str, template: &str) -> Option<String> {
        use crate::observability::template::{PARAM, is_placeholder};
        let op = self.ops.get(i)?;
        if raw.len() > MAX_MATCH_BYTES {
            return None;
        }
        let (raw_segs, t_segs) = (split(raw), split(template));
        if raw_segs.len() != t_segs.len() {
            return None;
        }
        for base in &self.bases {
            let Some(rest) = strip_base(&raw_segs, base) else {
                continue;
            };
            if op.segs.len() != rest.len()
                || !op.segs.iter().zip(rest).all(|(s, t)| seg_matches(s, t))
            {
                continue;
            }
            let head = raw_segs.len() - rest.len();
            let mut out = String::with_capacity(template.len());
            for (k, t) in t_segs.iter().enumerate() {
                out.push('/');
                if k < head {
                    out.push_str(t);
                    continue;
                }
                match &op.segs[k - head] {
                    Seg::Lit(l) => out.push_str(l),
                    Seg::Param(_) => out.push_str(if is_placeholder(t) { t } else { PARAM }),
                    Seg::Mixed(pieces) => {
                        for p in pieces {
                            match p {
                                Piece::Lit(l) => out.push_str(l),
                                Piece::Param => out.push_str(PARAM),
                            }
                        }
                    }
                }
            }
            if out.is_empty() || (template.len() > 1 && template.ends_with('/')) {
                out.push('/');
            }
            return Some(out);
        }
        None
    }
}

/// Path segments without the leading slash and without a trailing empty one.
pub(super) fn split(path: &str) -> Vec<&str> {
    let p = path.strip_prefix('/').unwrap_or(path);
    let p = p.strip_suffix('/').unwrap_or(p);
    if p.is_empty() {
        return Vec::new();
    }
    p.split('/').collect()
}

fn strip_base<'a, 'b>(segs: &'a [&'b str], base: &[String]) -> Option<&'a [&'b str]> {
    if segs.len() < base.len() {
        return None;
    }
    let (head, rest) = segs.split_at(base.len());
    head.iter()
        .zip(base)
        .all(|(t, b)| template_matches_literal(t, b))
        .then_some(rest)
}

pub(super) fn segment(s: &str, kinds: &HashMap<String, ParamKind>) -> Seg {
    if !s.contains('{') {
        return Seg::Lit(s.to_string());
    }
    if let Some(name) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        if !name.contains(['{', '}']) {
            return Seg::Param(kinds.get(name).copied().unwrap_or(ParamKind::Any));
        }
    }
    let mut pieces = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        if open > 0 {
            pieces.push(Piece::Lit(rest[..open].to_string()));
        }
        match rest[open..].find('}') {
            Some(close) => {
                pieces.push(Piece::Param);
                rest = &rest[open + close + 1..];
            }
            None => {
                pieces.push(Piece::Lit(rest[open..].to_string()));
                rest = "";
            }
        }
    }
    if !rest.is_empty() {
        pieces.push(Piece::Lit(rest.to_string()));
    }
    Seg::Mixed(pieces)
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether a spec segment accepts a template (or raw) segment.
fn seg_matches(s: &Seg, t: &str) -> bool {
    match s {
        Seg::Lit(l) => template_matches_literal(t, l),
        Seg::Param(ParamKind::Any) => !t.is_empty(),
        Seg::Param(ParamKind::Integer) => {
            t == "{n}" || (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        }
        Seg::Param(ParamKind::Uuid) => t == "{uuid}" || is_uuid(t),
        Seg::Mixed(pieces) => mixed_matches(pieces, &sample(t)),
    }
}

/// Whether template segment `t` (`v{n}`, `{n}_{n}.jpg`, `{uuid}`) can stand for the
/// literal `l` (`v2`). A segment without placeholders must equal it.
pub(super) fn template_matches_literal(t: &str, l: &str) -> bool {
    match t {
        "{uuid}" => return is_uuid(l),
        "{hex}" => return l.len() >= 16 && l.bytes().all(|b| b.is_ascii_hexdigit()),
        "{token}" => {
            return (l.len() >= 24 && l.bytes().any(|b| b.is_ascii_digit()))
                || crate::observability::template::generated(l);
        }
        "{param}" => return false,
        "{email}" => return crate::observability::discovery::is_email(l),
        _ => {}
    }
    let (mut t, mut l) = (t, l);
    loop {
        match t.find("{n}") {
            None => return t == l,
            Some(i) => {
                let Some(rest) = l.strip_prefix(&t[..i]) else {
                    return false;
                };
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                if digits == 0 {
                    return false;
                }
                t = &t[i + 3..];
                l = &rest[digits..];
            }
        }
    }
}

/// A raw segment that template segment `t` stands for (`v{n}` → `v1`).
fn sample(t: &str) -> String {
    match t {
        "{uuid}" => "00000000-0000-0000-0000-000000000000".into(),
        "{hex}" => "0123456789abcdef".into(),
        "{token}" => "t0000000000000000000000000".into(),
        "{email}" => "user@example.com".into(),
        _ => t.replace("{n}", "1"),
    }
}

/// `{id}.json` against `12.json`: each parameter takes at least one character. Dynamic
/// programming over (piece, position): O(pieces × length), whatever the segment holds
/// (`{a}-{b}.json` against 8 000 hyphens used to take O(n²) and more).
pub(super) fn mixed_matches(pieces: &[Piece], s: &str) -> bool {
    let n = s.len();
    // ok[j]: s[j..] matches the pieces after the current one; starts as "matches nothing"
    let mut ok = vec![false; n + 1];
    ok[n] = true;
    for piece in pieces.iter().rev() {
        let mut next = vec![false; n + 1];
        match piece {
            Piece::Lit(l) => {
                for j in 0..=n {
                    next[j] =
                        s.is_char_boundary(j) && s[j..].starts_with(l.as_str()) && ok[j + l.len()];
                }
            }
            Piece::Param => {
                // a parameter takes s[j..k] for some k > j on a char boundary with ok[k]
                let mut any_after = false;
                for j in (0..=n).rev() {
                    next[j] = any_after && s.is_char_boundary(j);
                    if s.is_char_boundary(j) && ok[j] {
                        any_after = true;
                    }
                }
            }
        }
        ok = next;
    }
    ok[0]
}
