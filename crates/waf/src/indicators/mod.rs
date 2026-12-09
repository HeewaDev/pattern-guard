//! Weighted attack indicators, grouped by attack class.
//!
//! The indicators of each family are in a file of their own; [`indicators`] joins them in
//! a fixed order, which is the regex set's and the order in which a finding names its
//! indicators. The strict indicators of paranoia level 2 come last (`strict.rs`).

use std::borrow::Cow;

mod code;
mod java;
mod nosql;
mod php;
mod scanners;
mod sessions;
mod shell;
mod sql;
mod ssrf;
mod strict;
mod templates;
mod traversal;
mod xss;
mod xxe;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AttackClass {
    SqlInjection,
    CrossSiteScripting,
    PathTraversal,
    CommandInjection,
    Ssrf,
    JndiInjection,
    Xxe,
    TemplateInjection,
    NoSqlInjection,
    PhpInjection,
    JavaInjection,
    RemoteFileInclusion,
    CodeInjection,
    PrototypePollution,
    SessionFixation,
    MaliciousUpload,
    ProtocolViolation,
    /// A line break followed by an HTTP header or status line: response splitting and
    /// header injection (`crlf.rs`).
    CrlfInjection,
    /// A line break followed by SMTP, IMAP or POP3 commands, or by mail headers
    /// (`crlf.rs`).
    MailInjection,
    /// LDAP search-filter syntax that closes or rewrites a filter (`ldap.rs`).
    LdapInjection,
    /// A security scanner that names itself in the User-Agent, or a scanner's
    /// out-of-band callback host in a value (`scanner.rs`).
    Scanner,
}

impl AttackClass {
    /// Every class.
    pub const ALL: [AttackClass; 21] = [
        AttackClass::SqlInjection,
        AttackClass::CrossSiteScripting,
        AttackClass::PathTraversal,
        AttackClass::CommandInjection,
        AttackClass::Ssrf,
        AttackClass::JndiInjection,
        AttackClass::Xxe,
        AttackClass::TemplateInjection,
        AttackClass::NoSqlInjection,
        AttackClass::PhpInjection,
        AttackClass::JavaInjection,
        AttackClass::RemoteFileInclusion,
        AttackClass::CodeInjection,
        AttackClass::PrototypePollution,
        AttackClass::SessionFixation,
        AttackClass::MaliciousUpload,
        AttackClass::ProtocolViolation,
        AttackClass::CrlfInjection,
        AttackClass::MailInjection,
        AttackClass::LdapInjection,
        AttackClass::Scanner,
    ];

    /// The class named `name` ([`as_str`](Self::as_str)).
    pub fn from_name(name: &str) -> Option<AttackClass> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AttackClass::SqlInjection => "sql_injection",
            AttackClass::CrossSiteScripting => "xss",
            AttackClass::PathTraversal => "path_traversal",
            AttackClass::CommandInjection => "command_injection",
            AttackClass::Ssrf => "ssrf",
            AttackClass::JndiInjection => "jndi_injection",
            AttackClass::Xxe => "xxe",
            AttackClass::TemplateInjection => "template_injection",
            AttackClass::NoSqlInjection => "nosql_injection",
            AttackClass::PhpInjection => "php_injection",
            AttackClass::JavaInjection => "java_injection",
            AttackClass::RemoteFileInclusion => "remote_file_inclusion",
            AttackClass::CodeInjection => "code_injection",
            AttackClass::PrototypePollution => "prototype_pollution",
            AttackClass::SessionFixation => "session_fixation",
            AttackClass::MaliciousUpload => "malicious_upload",
            AttackClass::ProtocolViolation => "protocol_violation",
            AttackClass::CrlfInjection => "crlf_injection",
            AttackClass::MailInjection => "mail_injection",
            AttackClass::LdapInjection => "ldap_injection",
            AttackClass::Scanner => "scanner",
        }
    }
}

pub(crate) struct Indicator {
    pub(crate) class: AttackClass,
    pub(crate) name: &'static str,
    pub(crate) weight: f64,
    /// A literal, or built from the shared command / operator lists (owned, so building
    /// an `Inspector` allocates nothing it doesn't free).
    pub(crate) pattern: Cow<'static, str>,
    /// The paranoia level from which it counts (`InspectLimits::paranoia`): 1 for every
    /// indicator but the strict ones, which also fire on text real users send.
    pub(crate) paranoia: u8,
}

/// An indicator with a literal pattern.
fn i(class: AttackClass, name: &'static str, weight: f64, pattern: &'static str) -> Indicator {
    Indicator {
        class,
        name,
        weight,
        pattern: Cow::Borrowed(pattern),
        paranoia: 1,
    }
}

/// An indicator with a pattern built from the shared command / operator lists.
fn built(class: AttackClass, name: &'static str, weight: f64, pattern: String) -> Indicator {
    Indicator {
        class,
        name,
        weight,
        pattern: Cow::Owned(pattern),
        paranoia: 1,
    }
}

/// An indicator of paranoia level 2: what CRS flags at its default level but real users
/// also send.
fn strict(class: AttackClass, name: &'static str, weight: f64, pattern: &'static str) -> Indicator {
    Indicator {
        class,
        name,
        weight,
        pattern: Cow::Borrowed(pattern),
        paranoia: 2,
    }
}

pub(crate) fn indicators() -> Vec<Indicator> {
    [
        sql::sql(),
        xss::xss(),
        traversal::traversal(),
        shell::shell(),
        ssrf::ssrf(),
        java::jndi(),
        xxe::xxe(),
        templates::templates(),
        php::php(),
        java::java(),
        code::code(),
        code::prototype_pollution(),
        templates::expression_language(),
        sessions::session_fixation(),
        scanners::scanners(),
        nosql::nosql(),
        // ---- paranoia level 2 (`[waf] paranoia = 2`): stricter, at the cost of blocking
        // text some applications receive legitimately (code in posts, templates, jQuery) ----
        strict::level_2(),
    ]
    .into_iter()
    .flatten()
    .collect()
}
