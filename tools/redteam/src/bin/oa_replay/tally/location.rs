//! Where a finding was, generalised as `causes.py` does.

/// Digit runs as `N`, as `causes.py` generalises parameter names.
pub fn digits_as_n(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_digits = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push('N');
            }
            in_digits = true;
        } else {
            out.push(ch);
            in_digits = false;
        }
    }
    out
}

/// `causes.py`'s `where`: a finding's location as (kind, generalised name).
pub fn location(loc: &str) -> (String, String) {
    let cut = |name: &str| -> String {
        let name = digits_as_n(name);
        match name.char_indices().nth(40) {
            Some((i, _)) => format!("{}…", &name[..i]),
            None => name,
        }
    };
    if let Some(rest) = loc.strip_prefix("json") {
        if rest.starts_with(['.', '[']) {
            return ("json".into(), cut(rest.trim_start_matches('.')));
        }
    }
    const KINDS: [&str; 7] = [
        "query",
        "body",
        "cookie",
        "header",
        "filename",
        "json",
        "param-name",
    ];
    for sep in [':', '.'] {
        if let Some((kind, name)) = loc.split_once(sep) {
            if KINDS.contains(&kind) {
                return (kind.into(), cut(name));
            }
        }
    }
    (loc.into(), String::new())
}

/// `kind:name`, or the kind alone.
pub fn location_key(loc: &str) -> String {
    match location(loc) {
        (k, n) if n.is_empty() => k,
        (k, n) => format!("{k}:{n}"),
    }
}
