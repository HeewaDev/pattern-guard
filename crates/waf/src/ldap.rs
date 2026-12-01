//! LDAP filter injection (RFC 4515 search filters).
//!
//! An application builds a search filter around a value, `(&(uid=VALUE)(userPassword=…))`.
//! An injected value closes the item it was put in and adds components of its own
//! (`admin)(|(uid=*`, `*)(objectClass=*`), glues a filter to a value (`*(|(cn=*))`), or
//! probes the password attribute (`(!(&(1=0)(userPassword=q)))`,
//! `userPassword:2.5.13.18:=x`). The grammar decides, not words:
//! - an **item** is `(attribute operator value)`: an attribute description (`cn`,
//!   `objectclass`, `1.2.840.113556.1.4.803`, options after `;`), `=`, `~=`, `>=`, `<=`
//!   or an extensible `:dn:rule:=`, and a value without parentheses (LDAP escapes them);
//! - a **filter** is `(&…)`, `(|…)` or `(!…)` around items or filters;
//! - a **breakout** is a value whose first parenthesis closes one (the value opened
//!   none), followed by a new component.
//!
//! A complete, valid filter is not an attack on its own: directory admin consoles
//! (Keycloak, Nextcloud, Active Directory tools) send `(&(objectCategory=computer)
//! (userAccountControl:1.2.840.113556.1.4.803:=8192))` as a setting, and OWASP CRS
//! (rule 921200) keeps such filters out of its LDAP rule. So a filter's shape is logged,
//! and what blocks is what only an injection does: closing the application's item, a
//! filter glued to a value, an always-true or always-false item on a numeric pseudo
//! attribute (`(1=0)`), an assertion on a password attribute. Text that shows a filter
//! (documentation, a help page) has words around it: then only a breakout or a glued
//! filter counts (prose never closes a parenthesis it didn't open).

use regex::{Regex, RegexSet};

/// An attribute description: a name or a numeric OID, options after `;`, extensible
/// match parts after `:` (`cn:dn:caseexactmatch`).
const ATTR: &str = r"[a-z0-9][a-z0-9.;_-]*(?::[a-z0-9.-]+)*";

/// Attributes that hold passwords or password hashes. A directory never needs a search
/// on them; an attacker reads them a character at a time with filters.
const PASSWORD_ATTRS: &str = "userpassword|unicodepwd|authpassword|sambantpassword|sambalmpassword|ms-mcs-admpwd|msds-managedpassword|supplementalcredentials|ntpwdhistory|lmpwdhistory|dbcspwd|krbprincipalkey";

// Indexes into `Ldap::set`, in the order of `Ldap::new`.
const BREAKOUT: usize = 0;
const GLUED: usize = 1;
const LIST: usize = 2;
const OPERATOR: usize = 3;
const PRESENCE: usize = 4;
const ABSOLUTE: usize = 5;
const EXTENSIBLE: usize = 6;
const PASSWORD: usize = 7;
const NUMERIC: usize = 8;

pub(crate) struct Ldap {
    set: RegexSet,
    prose: Regex,
}

impl Ldap {
    pub(crate) fn new() -> Self {
        let item = format!(r"\({ATTR}[~<>:]?=[^()]*\)");
        let set = RegexSet::new([
            // BREAKOUT: `admin)(|(uid=*`, `*)(objectclass=*`, `x))(&)`, `x)&(cn=a`,
            // `x) ( |`: the value's first parenthesis closes and a component follows (not
            // after `:)` or `:-)`, a smiley; across a space only an operator)
            format!(
                r"^(?:[^()]*[^():;\s-])?\)+(?:[&|!]?\((?:[&|!]|{ATTR}[~<>:]?=)|\s?\(\s?[&|!])"
            ),
            // GLUED: a filter glued to the value before it, `*(|(objectclass=*)`
            format!(r"^[^()\s]+\([&|!]{item}"),
            // LIST: an operator over two components, `(&(uid=a)(cn=b)`, `(|(a=1)(!(`
            format!(r"\([&|](?:{item}|\(!{item}\))(?:{item}|\([&|!])"),
            // OPERATOR: an operator over an item, `(|(objectclass=*)`, `(!(cn=x)`
            format!(r"\([&|!]{item}"),
            // PRESENCE: `(attr=*)`, `attr=*` at the end, `*)` at the start
            r"=\*\)|=\*$|^\*\)".to_string(),
            // ABSOLUTE: the absolute true / false filters `(&)` and `(|)` (RFC 4526)
            r"\([&|]\)".to_string(),
            // EXTENSIBLE: `userpassword:2.5.13.18:=x`, `cn:dn:=x`, `:caseexactmatch:=x`
            r"(?-u:\b)[a-z][a-z0-9-]*(?:;[a-z0-9-]+)*(?::dn)?:(?:\d+(?:\.\d+)+|[a-z][a-z0-9-]*match):=|(?-u:\b)[a-z][a-z0-9-]*:dn:=|(?:^|\()\s?:(?:dn:)?(?:\d+(?:\.\d+)+|[a-z][a-z0-9-]*match):=".to_string(),
            // PASSWORD: an item or an extensible match on a password attribute
            format!(r"(?:^|\()\s?(?:{PASSWORD_ATTRS})(?:;[a-z0-9-]+)*(?::[a-z0-9.-]+)*[~<>:]?="),
            // NUMERIC: `(1=0)`, `(1=1)`: no attribute is a bare number (an OID has dots)
            r"\(\d+[~<>]?=\d+\)".to_string(),
        ])
        .expect("LDAP patterns compile");
        Self {
            set,
            // three words in a row: a sentence, not a filter
            prose: Regex::new(r"(?-u:\b)[a-z]{2,} [a-z]{2,} [a-z]{2,}(?-u:\b)").unwrap(),
        }
    }

    /// Indicators for one decoded, lowercased value.
    pub(crate) fn scan(&self, value: &str) -> Vec<(&'static str, f64)> {
        if !value.contains(['(', ')']) && !value.contains(":=") {
            return Vec::new();
        }
        let hits = self.set.matches(value);
        if !hits.matched_any() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if hits.matched(BREAKOUT) {
            out.push(("ldap_filter_breakout", 7.0));
        }
        if hits.matched(GLUED) {
            out.push(("ldap_glued_filter", 5.0));
        }
        // a filter shown in a sentence: only the shapes above count
        if self.prose.is_match(&outside_parentheses(value)) {
            return out;
        }
        // (a glued filter or a list is an operator over an item too: counted once)
        if hits.matched(LIST) {
            out.push(("ldap_filter_list", 3.0));
        } else if hits.matched(OPERATOR) && !hits.matched(GLUED) {
            out.push(("ldap_filter_operator", 2.0));
        }
        if hits.matched(PRESENCE) {
            out.push(("ldap_presence_wildcard", 3.0));
        }
        if hits.matched(ABSOLUTE) {
            out.push(("ldap_absolute_filter", 3.0));
        }
        if hits.matched(EXTENSIBLE) {
            out.push(("ldap_extensible_match", 3.0));
        }
        if hits.matched(PASSWORD) {
            out.push(("ldap_password_attribute", 4.0));
        }
        if hits.matched(NUMERIC) {
            out.push(("ldap_numeric_item", 4.0));
        }
        out
    }
}

/// `v` without what is inside parentheses (an unmatched `)` is dropped).
fn outside_parentheses(v: &str) -> String {
    let mut depth = 0usize;
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn score(l: &Ldap, v: &str) -> f64 {
        l.scan(&v.to_lowercase()).iter().map(|(_, w)| w).sum()
    }

    #[test]
    fn filter_injections_score_high() {
        let l = Ldap::new();
        for v in [
            // breakouts
            "admin)(|(uid=*",
            "*)(objectClass=*",
            "*)(uid=*))(|(uid=*",
            "admin)(&)",
            "admin))(|(password=*)",
            "jdoe)(!(memberOf=cn=admins,dc=example,dc=com)",
            "x)(userPassword=a*",
            "eb9adbd87d)!(sn=*",
            "val)&(cn=admin",
            "test) ( & ",
            "x)(userAccountControl:1.2.840.113556.1.4.803:=2",
            // a filter glued to a value, password probes, always-false items
            "*(|(objectclass=*))",
            "admin*(|(mail=*))",
            "(&(uid=admin)(!(&(1=0)(userPassword=q))))",
            "userPassword:2.5.13.18:=123",
            "(&(uid=admin)(userPassword=a*))",
        ] {
            assert!(score(&l, v) >= 7.0, "{v}: {:?}", l.scan(&v.to_lowercase()));
        }
    }

    #[test]
    fn valid_filters_prose_and_code_stay_low() {
        let l = Ldap::new();
        for v in [
            // what directory admin consoles send as settings (OWASP CRS 921200 negatives)
            "(&(objectCategory=computer)  (userAccountControl:1.2.840.113556.1.4.803:=8192))",
            "(objectSID=S-1-5-21-73586283-152049171-839522115-1111)",
            "(userAccountControl:1.2.840.113556.1.4.803:=67108864)(&(objectCategory=group)(groupType:1.2.840.113556.1.4.803:=2147483648))",
            "(&(objectClass=user)(sAMAccountName=*))",
            "(|(uid=*)(cn=*))",
            "(&(objectclass=inetOrgPerson)(memberof=cn=staff,ou=groups,dc=example,dc=com))",
            "(objectclass=*)",
            "cn:dn:=jdoe",
            // prose and documentation
            "(see note) & more*",
            "Tom (&) Jerry",
            "Prices (incl. VAT) apply*",
            "Use the filter (&(objectClass=user)(sAMAccountName=jdoe)) to find a user.",
            "Search with (|(cn=John*)(sn=Smith)) in the directory",
            "Never search on (userPassword=*) in a production directory",
            "LDAP filters look like (cn=Babs Jensen) or (!(cn=Tim Howes))",
            "Thanks :)(ref=123)",
            "Great :-)(x=1)",
            "smile :) (wink=1)",
            "Answers: 1) (x=5) and 2) (y=6)",
            // maths and code
            "f(x) = (a+b)*(c)",
            "(1+2)+(3+4)",
            "(a=1)(b=2)",
            "x=(a)(b=c)",
            "if (!(a == b)) { return; }",
            "if(!(a=b)) return",
            "memset(&(buf[0]), 0, n)",
            "print(end=\"\")",
            "a := b",
            "(n := 10)",
            "ratio 1:2.5",
            "foo|bar",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)",
        ] {
            assert!(score(&l, v) < 7.0, "{v}: {:?}", l.scan(&v.to_lowercase()));
        }
    }
}
