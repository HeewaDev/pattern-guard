//! Markup and script: tag and attribute names, slashes, entities, JavaScript and URI schemes.

use super::case::random_case;
use crate::rng::Rng;

/// Applies `f` to the tag and attribute names inside `<…>`.
fn xss_names(s: &str, mut f: impl FnMut(&str) -> String) -> String {
    let mut out = String::new();
    let mut i = 0;
    let b = s.as_bytes();
    while i < b.len() {
        if b[i] == b'<'
            && b.get(i + 1)
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/')
        {
            let end = s[i..].find('>').map_or(s.len(), |e| i + e);
            let tag = &s[i..end];
            // names: runs of letters before `=` or at the tag start
            let mut t = String::new();
            let mut word = String::new();
            let mut in_value = false;
            let mut quote: Option<char> = None;
            for c in tag.chars() {
                if let Some(q) = quote {
                    t.push(c);
                    if c == q {
                        quote = None;
                        in_value = false;
                    }
                    continue;
                }
                if in_value {
                    if c == '"' || c == '\'' {
                        quote = Some(c);
                        t.push(c);
                        continue;
                    }
                    if c == ' ' || c == '/' {
                        in_value = false;
                    }
                    t.push(c);
                    continue;
                }
                if c.is_ascii_alphabetic() {
                    word.push(c);
                    continue;
                }
                if !word.is_empty() {
                    t.push_str(&f(&word));
                    word.clear();
                }
                if c == '=' {
                    in_value = true;
                }
                t.push(c);
            }
            if !word.is_empty() {
                t.push_str(&f(&word));
            }
            out.push_str(&t);
            i = end;
        } else {
            let ch = s[i..].chars().next().expect("char");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub(super) fn xss_case(s: &str, rng: &mut Rng) -> String {
    xss_names(s, |w| random_case(w, rng))
}

pub(super) fn xss_slash(s: &str) -> String {
    // `<svg onload=…>` → `<svg/onload=…>` (only the first space in each tag)
    let mut out = String::new();
    let mut in_tag_name = false;
    for c in s.chars() {
        if c == '<' {
            in_tag_name = true;
            out.push(c);
            continue;
        }
        if in_tag_name && c == ' ' {
            out.push('/');
            in_tag_name = false;
            continue;
        }
        if !c.is_ascii_alphanumeric() {
            in_tag_name = false;
        }
        out.push(c);
    }
    out
}

/// HTML-entity-encodes the first letters of `alert` / `confirm` / `prompt` / `javascript`
/// inside attribute values (browsers decode them).
pub(super) fn xss_entities(s: &str) -> String {
    // inside `<script>` entities are not decoded: leave those alone
    if s.to_ascii_lowercase().contains("<script") {
        return s.to_string();
    }
    let mut out = s.to_string();
    for (word, ent) in [
        ("alert", "&#97;lert"),
        ("confirm", "&#x63;onfirm"),
        ("prompt", "&#112;rompt"),
        ("javascript:", "&#106;avascript&colon;"),
    ] {
        out = out.replace(word, ent);
    }
    out
}

pub(super) fn xss_js(s: &str, rng: &mut Rng) -> String {
    let alts = [
        "alert`1`",
        "top['al'+'ert'](1)",
        "window['alert'](1)",
        "(alert)(1)",
        "[1].find(alert)",
        "confirm(1)",
        "prompt(1)",
        "self[atob('YWxlcnQ=')](1)",
        "eval('ale'+'rt(1)')",
        "setTimeout('alert(1)')",
    ];
    for f in ["alert(1)", "confirm(1)", "prompt(1)"] {
        if s.contains(f) {
            let alt = *rng.pick(&alts);
            return s.replacen(f, alt, 1);
        }
    }
    s.to_string()
}

pub(super) fn xss_scheme(s: &str, rng: &mut Rng) -> String {
    let alts = [
        "java&#x09;script:",
        "&#106;avascript:",
        "JaVaScRiPt:",
        " javascript:",
        "java&Tab;script:",
        "javas&#99;ript:",
    ];
    if s.contains("javascript:") {
        let alt = *rng.pick(&alts);
        s.replacen("javascript:", alt, 1)
    } else {
        s.to_string()
    }
}
