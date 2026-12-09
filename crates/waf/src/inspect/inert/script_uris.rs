//! Script URIs that run nothing: `javascript:void(0)` and its kin.

/// Whether every script URI in `v` (decoded, lower-cased) whose script starts with a name
/// is `javascript:void` of a number or a plain string (`void(0)`, `void 0`, `void('0')`)
/// that nothing extends into more code. A browser runs a `javascript:` URI's whole text as
/// one script, and these leave it inert:
/// - the end of the value, or `;` (the statement ends);
/// - `&name=`, the next parameter of a value that holds parameters (an analytics cookie
///   recording the clicked link): as script, `void(0)&name=…` assigns to an expression,
///   a syntax error, so nothing runs whatever follows;
/// - a bracket that nothing opened (`void(0);}&…`): a syntax error as well;
/// - a quote right after `void(0)` (the end of an HTML attribute): a string after an
///   expression is a syntax error too;
/// - after `;`, the quote that opened the URI (`"destination":"javascript:void(0);"`, a
///   JSON string; `href='javascript:void(0);'`), then the end or what can follow a
///   string there (`,` `}` `]` `)` `>` `/` `&` `;` or white space): the string, and with
///   it the URI, ends at that quote, so its script is `void(0);` alone.
///
/// Anything else is code: `void(0);alert(1)`, `void(alert(1))`, `void(0)&alert(1)`,
/// `void(0)||x()`, a line break, comment or `,` before more script, `void(0);'…'` (a
/// string result replaces the page) unless that quote closes one that opened the URI,
/// and every `vbscript:` call.
pub(in crate::inspect) fn inert_script_uris(v: &str) -> bool {
    let mut inert = false;
    for (i, _) in v.match_indices("script") {
        let vb = v[..i].ends_with("vb");
        if !vb && !v[..i].ends_with("java") {
            continue;
        }
        let Some(script) = v[i + "script".len()..].trim_start().strip_prefix(':') else {
            continue;
        };
        let script = script.trim_start();
        // a script that doesn't start with a name (`javascript:;`) calls nothing here
        let named = script
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || !c.is_ascii() || "_.[]$".contains(c));
        if !named {
            continue;
        }
        // the quote right before the scheme, if one opened the URI
        let opener = v[..i - if vb { 2 } else { 4 }]
            .chars()
            .next_back()
            .filter(|c| matches!(c, '"' | '\''));
        if vb || !void_literal_then_nothing(script, opener) {
            return false;
        }
        inert = true;
    }
    inert
}

/// `void(0)`, `void 0` (any number), `void('0')` (a string without quotes, backslashes or
/// line breaks in it) followed by what can't make it run code (see [`inert_script_uris`]).
/// `opener` is the quote that opened the URI, if one did.
fn void_literal_then_nothing(script: &str, opener: Option<char>) -> bool {
    let digits = |s: &str| s.len() - s.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    // a string literal: its length with both quotes, 0 if `s` doesn't start with one
    let string = |s: &str| {
        let Some(q) = s.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
            return 0;
        };
        match s[1..].find([q, '\\', '\n', '\r']) {
            Some(end) if s[1 + end..].starts_with(q) => end + 2,
            _ => 0,
        }
    };
    let Some(r) = script.strip_prefix("void") else {
        return false;
    };
    let rest = if let Some(inner) = r.trim_start().strip_prefix('(') {
        let inner = inner.trim_start();
        let n = digits(inner).max(string(inner));
        match inner[n..].trim_start().strip_prefix(')') {
            Some(rest) if n > 0 => rest,
            _ => return false,
        }
    } else if r.starts_with(char::is_whitespace) {
        let operand = r.trim_start();
        match digits(operand) {
            0 => return false,
            n => &operand[n..],
        }
    } else {
        return false;
    };
    if rest.starts_with(['"', '\'']) {
        return true;
    }
    let mut rest = rest.trim_start();
    while let Some(r) = rest.strip_prefix(';') {
        rest = r.trim_start();
    }
    // the end, or a bracket that nothing opened (`void(0);}`): a syntax error
    if rest.is_empty() || rest.starts_with([')', ']', '}']) {
        return true;
    }
    // the quote that opened the URI closes it, and the value goes on as a JSON document,
    // an HTML tag or parameters would
    if let Some(after) = opener.and_then(|q| rest.strip_prefix(q)) {
        return after.is_empty()
            || after.starts_with(char::is_whitespace)
            || after.starts_with([',', '}', ']', ')', '>', '/', '&', ';']);
    }
    // `&name=` (not `==`, not `=>`): an assignment to `void(0)&name`
    let Some(param) = rest.strip_prefix('&') else {
        return false;
    };
    let name = param.len()
        - param
            .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "_$.-[]".contains(c))
            .len();
    name > 0 && param[name..].starts_with('=') && !param[name + 1..].starts_with(['=', '>'])
}
