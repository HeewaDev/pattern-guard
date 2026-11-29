//! Exclusions: indicators left out at some locations, for an application that sends what
//! looks like an attack there (a CMS editor's HTML, a password's random characters, a
//! code-sharing field). They apply where each indicator is added to a value's score, so
//! a value keeps whatever else it matches: excluding `xss` from a field leaves its SQL
//! injection score as it was.

use crate::indicators::AttackClass;

/// Indicators left out at some locations (see [`Inspector::inspect_excluding`](crate::Inspector::inspect_excluding)).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Exclusion {
    /// Location patterns, in [`Finding::location`](crate::Finding::location) syntax
    /// (`query:id`, `body:content`, `json.post.body`, `header:referer`, `path`): `*`
    /// matches any run of characters (`json.styles.*`, `body:widget-text[*][text]`), and
    /// `args:NAME` stands for `query:NAME` and `body:NAME`. ASCII case-insensitive.
    /// Empty: every location.
    pub locations: Vec<String>,
    /// Indicator names, as logged (`script_tag`, `unix_command_path`).
    pub indicators: Vec<String>,
    /// Attack classes.
    pub classes: Vec<AttackClass>,
}

impl Exclusion {
    /// Whether `location` is one of its locations.
    pub fn covers(&self, location: &str) -> bool {
        self.locations.is_empty() || self.locations.iter().any(|p| location_matches(p, location))
    }

    /// Whether it leaves out `indicator` (of `class`) at `location`: listed by name or
    /// class, or every indicator when it lists neither.
    pub fn excludes(&self, location: &str, indicator: &str, class: AttackClass) -> bool {
        self.covers(location)
            && ((self.indicators.is_empty() && self.classes.is_empty())
                || self
                    .indicators
                    .iter()
                    .any(|i| i.eq_ignore_ascii_case(indicator))
                || self.classes.contains(&class))
    }
}

fn location_matches(pattern: &str, location: &str) -> bool {
    if let Some(name) = pattern.strip_prefix("args:") {
        return ["query:", "body:"].iter().any(|source| {
            location
                .get(..source.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(source))
                && location
                    .get(source.len()..)
                    .is_some_and(|rest| glob(name, rest))
        });
    }
    glob(pattern, location)
}

/// Whether `text` matches `pattern`, where `*` matches any run of characters (also
/// none); ASCII case-insensitive.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None; // (pattern index after '*', text index)
    while j < t.len() {
        if i < p.len() && p[i] == b'*' {
            star = Some((i + 1, j));
            i += 1;
        } else if i < p.len() && p[i].eq_ignore_ascii_case(&t[j]) {
            i += 1;
            j += 1;
        } else if let Some((si, sj)) = star {
            i = si;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("body:content", "BODY:Content"));
        assert!(glob("json.styles.*", "json.styles.css"));
        assert!(glob("json.styles.*", "json.styles."));
        assert!(!glob("json.styles.*", "json.style"));
        assert!(glob(
            "body:widget-text[*][text]",
            "body:widget-text[12][text]"
        ));
        assert!(!glob(
            "body:widget-text[*][text]",
            "body:widget-text[12][title]"
        ));
        assert!(glob("*", ""));
        assert!(glob("*/wp-admin/post.php", "/blog/wp-admin/post.php"));
        assert!(!glob("*/wp-admin/post.php", "/blog/wp-admin/post.php/x"));
        assert!(glob("a*b*c", "a-x-b-y-c") && !glob("a*b*c", "a-x-c-y-b"));
    }

    #[test]
    fn args_and_what_is_excluded() {
        let e = Exclusion {
            locations: vec!["args:pwd".into()],
            ..Exclusion::default()
        };
        assert!(
            e.covers("query:pwd")
                && e.covers("body:PWD")
                && !e.covers("json.pwd")
                && !e.covers("cookie:pwd")
        );
        assert!(
            e.excludes("body:pwd", "anything", AttackClass::SqlInjection),
            "lists nothing: every indicator"
        );
        let xss = Exclusion {
            locations: vec!["body:content".into()],
            classes: vec![AttackClass::CrossSiteScripting],
            ..Exclusion::default()
        };
        assert!(xss.excludes(
            "body:content",
            "script_tag",
            AttackClass::CrossSiteScripting
        ));
        assert!(!xss.excludes("body:content", "sql_tautology", AttackClass::SqlInjection));
        assert!(!xss.excludes(
            "body:comment",
            "script_tag",
            AttackClass::CrossSiteScripting
        ));
        let named = Exclusion {
            indicators: vec!["unix_command_path".into()],
            ..Exclusion::default()
        };
        assert!(named.excludes(
            "query:q",
            "unix_command_path",
            AttackClass::CommandInjection
        ));
        assert!(!named.excludes("query:q", "shell_chain", AttackClass::CommandInjection));
        // multi-byte locations never panic
        assert!(!e.covers("jsön.x") && !e.covers("é"));
    }
}
