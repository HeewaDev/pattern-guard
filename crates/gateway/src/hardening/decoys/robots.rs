//! The decoy routes as `Disallow:` lines in robots.txt.

use crate::policy::deception::Decoys;

/// A line without content: blank or only a comment (RFC 9309 `emptyline`), which may
/// stand between the `User-agent` lines of one group.
fn is_empty_line(line: &str) -> bool {
    let t = line.trim();
    t.is_empty() || t.starts_with('#')
}

fn is_agent_line(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let (k, v) = t.split_once(':')?;
    k.trim()
        .eq_ignore_ascii_case("user-agent")
        .then(|| v.split('#').next().unwrap_or("").trim())
}

/// robots.txt with the decoy routes disallowed for every crawler: after the `User-agent`
/// lines of every group, and in a `User-agent: *` group appended if there is none (a
/// crawler follows the most specific group that names it, only).
pub fn robots(existing: Option<&str>, d: &Decoys) -> String {
    let nl = if existing.is_some_and(|e| e.contains("\r\n")) {
        "\r\n"
    } else {
        "\n"
    };
    let rules: String = d.disallowed().iter().fold(String::new(), |mut s, p| {
        s.push_str("Disallow: ");
        s.push_str(p);
        s.push_str(nl);
        s
    });
    let Some(text) = existing.filter(|t| !t.trim().is_empty()) else {
        return format!("User-agent: *{nl}{rules}");
    };
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut out = String::with_capacity(text.len() + 4 * rules.len());
    let mut star = false;
    for (n, line) in lines.iter().enumerate() {
        out.push_str(line);
        if let Some(agent) = is_agent_line(line) {
            star |= agent == "*";
            // the group's rules start at its first line that isn't a User-agent line,
            // looking past blank and comment lines
            let next = lines[n + 1..].iter().find(|l| !is_empty_line(l));
            let next_is_agent = next.is_some_and(|l| is_agent_line(l).is_some());
            if !next_is_agent {
                if !line.ends_with('\n') {
                    out.push_str(nl);
                }
                out.push_str(&rules);
            }
        }
    }
    if !star {
        if !out.ends_with('\n') {
            out.push_str(nl);
        }
        out.push_str(nl);
        out.push_str("User-agent: *");
        out.push_str(nl);
        out.push_str(&rules);
    }
    out
}
