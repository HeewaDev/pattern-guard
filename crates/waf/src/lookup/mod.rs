//! Log4j's lookups resolved as Log4j 2 resolves them in what it logs, so that a JNDI
//! lookup spelled out by other lookups reads as one (Log4Shell, CVE-2021-44228).
//!
//! Log4j replaces every `${name}` in a message (`StrSubstitutor`): the name is resolved
//! first (lookups nest to any depth), a default follows the first `:-`, and the name is
//! `prefix:key`, the prefix naming a lookup. `lower` and `upper` return the key in that
//! case, `date` formats the time with the key as a `SimpleDateFormat` pattern (a quoted
//! literal is itself), and an unknown prefix or an unset name gives the default. So
//! `${${lower:j}${::-n}${env:X:-d}${date:'i'}:ldap://…}` is `${jndi:ldap://…}`, and the
//! JNDI lookup runs. A resolved value is resolved again (Log4j substitutes what a lookup
//! returns), and `$${` is an escape: one `$` is dropped and the rest read on as text.
//!
//! [`resolve`] gives the text Log4j would log, with each JNDI lookup kept as
//! `${jndi:<its resolved name>}` rather than run, so the JNDI indicators read it. What
//! the environment holds (`${env:X}`, `${sys:x}` without a default) the request doesn't
//! tell: such a lookup is left as text, and when that reading holds no JNDI lookup, it is
//! read as empty too, as on a server where it is (`${sys:sun.cpu.isalist}` is empty
//! outside Solaris, and pads `j${sys:sun.cpu.isalist}ndi`). It is bounded: lookups nested
//! deeper than [`MAX_DEPTH`], past [`MAX_LOOKUPS`] or past [`MAX_WORK`] characters read
//! are left as text.

#[cfg(test)]
mod tests;

/// Lookups nested deeper than this are left as text.
const MAX_DEPTH: usize = 16;
/// Lookups resolved in one value, at most (a window holds fewer than this).
const MAX_LOOKUPS: usize = 4096;
/// Characters read in one value, at most, counting each time a nested name or a value
/// is read again: a window's nesting to [`MAX_DEPTH`], on every pass.
const MAX_WORK: usize = 1 << 17;
/// How many times the result is resolved again: a lookup's text that only forms once an
/// escape or a lookup is resolved (`${::-$}{jndi:…}`, `$${…}`) runs where the message is
/// substituted twice.
const PASSES: usize = 3;

/// `s` (decoded, lower-cased) as Log4j would log it, its lookups resolved and each JNDI
/// lookup kept as `${jndi:<name>}`, lower-cased; `None` when `s` holds no lookup. The
/// environment's lookups are left as text, or read as empty when only that holds a JNDI
/// lookup.
pub(crate) fn resolve(s: &str) -> Option<String> {
    if !s.contains("${") || inert(s) {
        return None;
    }
    let kept = substitute_all(s, false);
    if kept.contains("${jndi:") || !kept.contains("${") {
        return Some(kept);
    }
    let empty = substitute_all(s, true);
    Some(if empty.contains("${jndi:") {
        empty
    } else {
        kept
    })
}

/// Whether Log4j leaves every lookup in `s` as it is, in any environment: none is nested
/// in another, has a default, is escaped or names a lookup that returns the sender's text
/// (`${ifs}`, `${name}`). Most text with a `${` is such, and is left as it is here without
/// being resolved twice. (A `${` left unclosed still counts as open, so some text is
/// resolved that needn't be.)
fn inert(s: &str) -> bool {
    let b = s.as_bytes();
    let mut open = 0usize;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'$' if b.get(i + 1) == Some(&b'$') && b.get(i + 2) == Some(&b'{') => return false,
            b'$' if b.get(i + 1) == Some(&b'{') => {
                if open > 0 {
                    return false;
                }
                let rest = &b[i + 2..];
                if let Some(p) = rest.iter().position(|&c| c == b':' || c == b'}') {
                    let prefix: Vec<char> = s[i + 2..i + 2 + p].chars().collect();
                    if rest[p] == b':' && named(&prefix).is_some() {
                        return false;
                    }
                }
                open += 1;
                i += 2;
                continue;
            }
            b'}' => open = open.saturating_sub(1),
            b':' if open > 0 && b.get(i + 1) == Some(&b'-') => return false,
            _ => {}
        }
        i += 1;
    }
    true
}

/// `s` resolved, then resolved again up to [`PASSES`] times while that changes it, with
/// the environment's lookups left as text or `empty`; lower-cased.
fn substitute_all(s: &str, empty: bool) -> String {
    let mut budget = Budget {
        lookups: MAX_LOOKUPS,
        work: MAX_WORK,
        empty,
    };
    let mut text: Vec<char> = s.chars().collect();
    for _ in 0..PASSES {
        let (next, _) = budget.substitute(&text, &matches(&text), 0);
        if next == text {
            break;
        }
        text = next;
        if !text.windows(2).any(|w| w == ['$', '{']) {
            break;
        }
    }
    text.into_iter().collect::<String>().to_lowercase()
}

/// No match for a `${`.
const OPEN: u32 = u32::MAX;

/// For each `${` in `s`, how far on its matching `}` is, as Log4j finds it (a `}` closes
/// the latest `${` still open; escapes don't count), or [`OPEN`]. Within a lookup's name
/// the matches are the same, so a name is read with its slice of these.
fn matches(s: &[char]) -> Vec<u32> {
    let mut end = vec![OPEN; s.len()];
    let mut open = Vec::new();
    let mut i = 0;
    while i < s.len() {
        if s[i] == '$' && s.get(i + 1) == Some(&'{') {
            open.push(i);
            i += 2;
            continue;
        }
        if s[i] == '}' {
            if let Some(start) = open.pop() {
                end[start] = (i - start) as u32;
            }
        }
        i += 1;
    }
    end
}

struct Budget {
    lookups: usize,
    work: usize,
    /// A lookup with no value and no default is read as empty, not left as text.
    empty: bool,
}

impl Budget {
    /// `s` with its lookups replaced, as `StrSubstitutor.substitute` does (`ends` from
    /// [`matches`]), and whether a lookup was left as text for a bound.
    fn substitute(&mut self, s: &[char], ends: &[u32], depth: usize) -> (Vec<char>, bool) {
        if self.work < s.len() {
            return (s.to_vec(), true);
        }
        self.work -= s.len();
        let mut cut = false;
        let mut out = Vec::with_capacity(s.len());
        let mut i = 0;
        while i < s.len() {
            if s[i] != '$' {
                out.push(s[i]);
                i += 1;
                continue;
            }
            // `$${`: the escape. One `$` stays; the `{` and what follows are read as text.
            if s.get(i + 1) == Some(&'$') && s.get(i + 2) == Some(&'{') {
                out.push('$');
                i += 2;
                continue;
            }
            // a `$` alone, an unclosed `${`: text
            if ends[i] == OPEN {
                out.push('$');
                i += 1;
                continue;
            }
            let end = i + ends[i] as usize;
            if depth >= MAX_DEPTH || self.lookups == 0 {
                out.extend_from_slice(&s[i..=end]);
                cut = true;
                i = end + 1;
                continue;
            }
            self.lookups -= 1;
            let (expr, expr_cut) = self.substitute(&s[i + 2..end], &ends[i + 2..end], depth + 1);
            cut |= expr_cut;
            let (name, default) = split_default(&expr);
            let value = match lookup(name) {
                Value::Jndi(key) => {
                    out.extend("${jndi:".chars());
                    out.extend_from_slice(key);
                    out.push('}');
                    i = end + 1;
                    continue;
                }
                Value::Text(v) => v,
                Value::Unset => match default {
                    Some(d) => d.to_vec(),
                    None if self.empty => {
                        i = end + 1;
                        continue;
                    }
                    // left as it was, with its name resolved
                    None => {
                        out.extend(['$', '{']);
                        out.extend_from_slice(&expr);
                        out.push('}');
                        i = end + 1;
                        continue;
                    }
                },
            };
            // What a lookup returns is substituted again. A name cut short by a bound
            // isn't: its value would restart the count of the levels inside it.
            if expr_cut || !value.contains(&'$') {
                out.extend(value);
            } else {
                let (v, c) = self.substitute(&value, &matches(&value), depth + 1);
                out.extend(v);
                cut |= c;
            }
            i = end + 1;
        }
        (out, cut)
    }
}

/// The name and the default after the first `:-`.
fn split_default(expr: &[char]) -> (&[char], Option<&[char]>) {
    match expr.windows(2).position(|w| w == [':', '-']) {
        Some(p) => (&expr[..p], Some(&expr[p + 2..])),
        None => (expr, None),
    }
}

enum Value<'a> {
    /// A JNDI lookup of this name: what Log4Shell runs.
    Jndi(&'a [char]),
    /// What a lookup returns.
    Text(Vec<char>),
    /// No value: an unknown prefix, an unset name, a lookup of the environment.
    Unset,
}

/// What the lookup `name` (`prefix:key`) returns, as far as the request alone tells:
/// the lookups that return text the sender picks. The environment's (`env`, `sys`,
/// `ctx`…) are unset: an attacker names one that is, to get the default.
fn lookup(name: &[char]) -> Value<'_> {
    let Some(colon) = name.iter().position(|&c| c == ':') else {
        return Value::Unset;
    };
    let key = &name[colon + 1..];
    let text = || key.iter().collect::<String>();
    match named(&name[..colon]) {
        Some("jndi") => Value::Jndi(key),
        Some("lower") => Value::Text(text().to_lowercase().chars().collect()),
        Some("upper") => Value::Text(text().to_uppercase().chars().collect()),
        Some("date") => Value::Text(date(key)),
        _ => Value::Unset,
    }
}

/// The lookup `prefix` names, of those whose value the sender picks: in any case (Log4j
/// lower-cases it), white space around it ignored.
fn named(prefix: &[char]) -> Option<&'static str> {
    let start = (prefix.iter().position(|c| !c.is_whitespace())).unwrap_or(prefix.len());
    let end = (prefix.iter().rposition(|c| !c.is_whitespace())).map_or(start, |e| e + 1);
    let prefix = &prefix[start..end];
    ["jndi", "lower", "upper", "date"].into_iter().find(|want| {
        prefix.len() == want.len()
            && (prefix.iter().zip(want.chars())).all(|(c, w)| c.to_lowercase().eq([w]))
    })
}

/// The time formatted with `pattern` as `SimpleDateFormat` does: quoted text is itself
/// (`''` is a quote), a letter is a field of the date (written `0` here), anything else
/// is itself.
fn date(pattern: &[char]) -> Vec<char> {
    let mut out = Vec::new();
    let mut quoted = false;
    let mut i = 0;
    while i < pattern.len() {
        let c = pattern[i];
        if c == '\'' {
            if pattern.get(i + 1) == Some(&'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            quoted = !quoted;
        } else if quoted || !c.is_ascii_alphabetic() {
            out.push(c);
        } else {
            out.push('0');
        }
        i += 1;
    }
    out
}
