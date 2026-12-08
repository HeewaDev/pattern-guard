//! Weighted attack indicators, grouped by attack class.

use std::borrow::Cow;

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

use AttackClass::*;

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

const CMDS: &str = r"(cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|powershell|pwsh|cmd|ping|nslookup|dig|python[23]?|perl|ruby|php|rm|chmod|chown|echo|printenv|env|ifconfig|ipconfig|systeminfo|tasklist|base64|telnet|ssh|scp)";
const MONGO_OPS: &str =
    r"(ne|eq|gt|gte|lt|lte|in|nin|regex|exists|where|expr|or|and|not|nor|elemmatch|function)";

pub(crate) fn indicators() -> Vec<Indicator> {
    let i = |class, name, weight, pattern: &'static str| Indicator {
        class,
        name,
        weight,
        pattern: Cow::Borrowed(pattern),
        paranoia: 1,
    };
    let built = |class, name, weight, pattern: String| Indicator {
        class,
        name,
        weight,
        pattern: Cow::Owned(pattern),
        paranoia: 1,
    };
    // paranoia level 2: what CRS flags at its default level but real users also send
    let strict = |class, name, weight, pattern: &'static str| Indicator {
        class,
        name,
        weight,
        pattern: Cow::Borrowed(pattern),
        paranoia: 2,
    };
    // A bare command piped on (`|cat|`) only into another command (`|id|base64`) or the
    // application's own text (`a|id|` at the value's end): the fields of a delimited
    // list (`brand|cat|facet`) are piped into nothing that runs.
    let cmd_chain = format!(
        r#"([;&|\n]|\$\()\s*{CMDS}(\s*$|\s*[;&`)]|\s*\|\||\s*\|\s*({CMDS}\b|['"]?\s*$)|\s+[-/]|\s+(https?|ftp)://|\s+\$)"#
    );
    let backtick_args = format!(r"`\s*{CMDS}\s+[^`]+`");
    let backtick_bare = format!(r"`\s*{CMDS}\s*`");
    // glued to the argument before it, as a shell reads it (`127.0.0.1`id``): Markdown
    // puts a space before inline code, and MySQL a dot before a quoted column
    let backtick_glued = format!(r"[a-z0-9=]`\s*{CMDS}\s*`");
    let abs_cmd = format!(r"(^|[;&|(\s])/(usr/)?s?bin/{CMDS}\b");
    let mongo_bracket = format!(r#"\[\s*\${MONGO_OPS}\s*\]|"\${MONGO_OPS}"\s*:|^\${MONGO_OPS}$"#);
    // `$or: [`, `{$gt: ''}`, `'$ne': 1`: a query operator as an object key in JavaScript
    // or Mongo shell syntax (unquoted or single-quoted), followed by a value. (Analytics
    // properties such as `$set`, `$browser` and JSON Schema's `$ref` are not operators.)
    let mongo_key =
        format!(r#"(^|[\s{{,(\[;])'?\${MONGO_OPS}'?\s*:\s*([\[{{'"\d/-]|true\b|false\b|null\b)"#);
    let mut all = vec![
        // SQL shapes that are attacks as a whole value (fragments appended to a query)
        // or attack-only on their own. Values are decoded and lower-cased.
        i(
            SqlInjection,
            "sql_time_delay",
            7.0,
            r"\bwaitfor\s+delay\s*['\x22]|\bpg_sleep\s*\(|\bselect\s+pg_sleep\b|\bbenchmark\s*\(\s*\d",
        ),
        i(
            SqlInjection,
            "sql_order_by_column",
            7.0,
            r"^\s*[)'\x22]*\s*(order|group)\s+by\s+\d+\s*(asc|desc)?\s*(--|#|;|,|/\*|$)",
        ),
        i(
            SqlInjection,
            "sql_having_tautology",
            7.0,
            r"\bhaving\s+\(?\s*\d+\s*=\s*\d+",
        ),
        // MySQL reads `1.e(` as a float followed by a call: a known filter evasion
        i(
            SqlInjection,
            "sql_scientific_notation",
            6.0,
            r"\b\d+\.e\s*[(.]\s*[a-z(]",
        ),
        i(
            SqlInjection,
            "sql_catalog_value",
            2.0,
            r"^\s*(information_schema|pg_catalog|pg_shadow|mysql\.user|sysobjects|syscolumns|tempdb|msdb|sqlite_master)(\.[a-z_]+)?\s*$",
        ),
        // ---- SQL injection ----
        i(
            SqlInjection,
            "union_select",
            8.0,
            r"\bunion(\s+(all|distinct))?\s*\(?\s*select\b",
        ),
        // A closed string, `or` / `and` as words (not `"order-…`, `'android-…`), then a
        // comparison (`' or 1=1`, `' or ''='`, `x' or name like '%`) or arithmetic. The
        // arithmetic is between literals, numbers or quoted words (`' or ''-'`, `' and 1*1`,
        // `'||'inj'||'`; not the punctuation between the quotes of a bot-sensor string),
        // or has its operator last, so that the query's own closing quote is its operand
        // (`' or xyz-`). Arithmetic between bare words or nothing in the middle of a value
        // is the fields of a delimited beacon (`"||checkout|…`, `"||-|1700000000000|…`).
        i(
            SqlInjection,
            "quote_tautology",
            7.0,
            concat!(
                r#"['"]\s*\)*\s*(or\b|and\b|\|\||&&)\s*\(*\s*"#,
                r#"(['"]?\w*['"]?\s*\)*\s*(=|<>|!=|<|>|\blike\b|\bis\s+(not\s+)?(null|true|false)\b)"#,
                r#"|('[\w\s]*'|"[\w\s]*"|\d+)\s*\)*\s*(\|\||[-*^&|+/%])\s*[-+~!]*\s*[\w'"(@]"#,
                r#"|['"]?\w*['"]?\s*\)*\s*(\|\||[-*^&|+/%])\s*$)"#,
            ),
        ),
        i(
            SqlInjection,
            "quote_boolean",
            4.0,
            r#"['"]\s*\)*\s*(or|and)\s+(true|false|not|\d+)\b"#,
        ),
        i(
            SqlInjection,
            "quote_block_comment",
            3.0,
            r#"['"]\s*\)*\s*/\*"#,
        ),
        i(
            SqlInjection,
            "numeric_tautology",
            7.0,
            r"\b(or|and)\s+\(*\s*(\d+|'\d+')\s*(=|<>|!=)\s*(\d+|'\d+')",
        ),
        i(
            SqlInjection,
            "quote_and_function",
            5.0,
            r#"['"]\s*\)?\s*(or|and)\s+\w+\s*\("#,
        ),
        i(
            SqlInjection,
            "quote_comment",
            4.0,
            r#"['"]\s*\)*\s*(--|#|;|/\*)"#,
        ),
        i(
            SqlInjection,
            "quote_line_comment_end",
            3.0,
            r#"['"]\s*\)*\s*(--(\s|-|$)|#\s*$)"#,
        ),
        i(
            SqlInjection,
            "paren_comment_end",
            2.0,
            r"\)\s*(--(\s|-|$)|#\s*$)",
        ),
        i(
            SqlInjection,
            "operator_time_function",
            3.0,
            r"(\bor\b|\band\b|\|\||&&|,|\(|=)\s*(sleep|pg_sleep|benchmark)\s*\(",
        ),
        i(
            SqlInjection,
            "order_by_injection",
            3.0,
            r"\border\s+by\s+[\d,\s]*(sleep|benchmark|if|case|select|\()",
        ),
        i(
            SqlInjection,
            "ddl_statement",
            3.0,
            r"\b(drop|truncate|alter)\s+(table|database|schema|column|user)\b|\bdelete\s+from\b|\binsert\s+into\b",
        ),
        i(
            SqlInjection,
            "stacked_query",
            6.0,
            r";\s*(drop|delete|insert|update|alter|create|truncate|exec(ute)?|declare|shutdown|grant|revoke)\b",
        ),
        i(
            SqlInjection,
            "time_based",
            6.0,
            r"\b(sleep|pg_sleep)\s*\(\s*\d|\bbenchmark\s*\(\s*\d|\bwaitfor\s+delay\b|\bdbms_lock\.sleep",
        ),
        i(
            SqlInjection,
            "schema_probe",
            6.0,
            r"\b(information_schema|sysobjects|syscolumns|pg_catalog|pg_shadow|pg_user|sqlite_master|sqlite_schema|mysql\.(user|db)|all_tables|user_tables|sys\.tables|sys\.objects|tempdb|msdb|master\.\.sys\w*)\b",
        ),
        i(
            SqlInjection,
            "dangerous_function",
            7.0,
            r"\b(load_file|xp_cmdshell|utl_http|sp_oacreate)\b|\binto\s+(out|dump)file\b",
        ),
        i(
            SqlInjection,
            "select_from",
            3.0,
            r"\bselect\b[\s\S]{1,100}?\bfrom\b",
        ),
        i(
            SqlInjection,
            "sql_function",
            2.0,
            r"\b(concat|concat_ws|group_concat|char|chr|ascii|substring|substr|mid|hex|unhex|extractvalue|updatexml|cast|convert|md5|sha1|if|ifnull|iif|nullif)\s*\(",
        ),
        i(
            SqlInjection,
            "fingerprint_function",
            4.0,
            r"@@version|@@datadir|\bversion\s*\(\s*\)|\b(current_user|database|user|schema)\s*\(\s*\)",
        ),
        i(
            SqlInjection,
            "boolean_literal",
            3.0,
            r"\b(or|and)\s+(true|false|null)\b",
        ),
        i(
            SqlInjection,
            "order_by_probe",
            7.0,
            r"\border\s+by\s+\d+\s*(--|#)",
        ),
        i(
            SqlInjection,
            "having_probe",
            6.0,
            r"\bhaving\s+\d+\s*=\s*\d+",
        ),
        i(
            SqlInjection,
            "sql_json_operator",
            4.0,
            // `?` (has key) between a JSON document or path and a quoted key:
            // `'{"a":"b"}' ? 'a'`, `data->'a' ? 'b'`. Not `"?"` alone, a field of a
            // quote-delimited string.
            r#"('[\{\[][^']*'|->>?\s*'[^']*')\s*\?\s*'|::\s*jsonb?\b|\bjsonb?_(extract\w*|pretty|each\w*|object_keys|array_elements\w*|typeof|path_\w+)\s*\(|['"]\s*(->>?|#>>?|<@|@>|\?\||\?&)\s*['"\[]|\barray\s*\[[^\]]*\]\s*(<@|@>|&&)"#,
        ),
        i(
            SqlInjection,
            "sql_type_cast",
            4.0,
            r"(\w|\))\s*::\s*(int|int4|int8|integer|bigint|smallint|bool|boolean|text|varchar|char|numeric|float|real|regclass|oid|bytea|date|inet)\b",
        ),
        i(
            SqlInjection,
            "sql_from_system_table",
            7.0,
            r#"\bfrom\s*[`'"\[]?\s*(information_schema|pg_catalog|pg_shadow|sysobjects|syscolumns|sqlite_master|sqlite_schema|mysql\.(user|db)|master\.\.sys\w*|sys\.(tables|objects|columns)|all_tables|user_tables|dba_\w+)\b"#,
        ),
        i(
            SqlInjection,
            "sql_logic_json",
            4.0,
            r#"\b(or|and)\s+(json\w*\s*\(|'\s*[\[{])"#,
        ),
        i(
            SqlInjection,
            "sql_stored_procedure",
            6.0,
            r"\bprocedure\s+analyse\s*\(|\bdeclare\s+@|\bexec(ute)?\s*\(\s*@|\bexec(ute)?\s+(master\.|xp_|sp_)|\b(sp_executesql|sp_makewebtask|sp_addextendedproc|sp_password)\b",
        ),
        i(
            SqlInjection,
            "sql_case_when",
            3.0,
            r"\bcase\s+when\b[\s\S]{1,200}?\bthen\b",
        ),
        i(
            SqlInjection,
            "sql_integer_overflow",
            5.0,
            r"^\s*(-?0000023456|4294967295|4294967296|2147483648|2147483647|-2147483648|-2147483649|0000012345|2\.2250738585072007e-308|2\.2250738585072011e-308|1e309)\s*$",
        ),
        i(
            SqlInjection,
            "float_parsing_dos",
            7.0,
            r"^\s*(2\.2250738585072011e-308|2\.2250738585072012e-308|1e309)\s*$",
        ),
        // ---- cross-site scripting ----
        i(CrossSiteScripting, "script_tag", 8.0, r"<\s*/?\s*script\b"),
        i(
            CrossSiteScripting,
            "js_uri",
            3.0,
            r"\b(java|vb|live)script\s*:",
        ),
        // A script URI whose script is code: a browser runs the URI's whole text as one
        // script. After the scheme, JavaScript skips white space and comments (a `//`
        // comment ends at a line break, `javascript://%0aalert(1)`; decoded values have
        // their line breaks as spaces, and the comment doesn't run past a quote or `<`
        // `>`, which end an attribute's value or a tag); a call may come after one
        // statement or operand (`1;alert(1)`, `0,alert(1)`), behind unary operators, a
        // block, parentheses or an arrow function's head (`!alert(1)`, `{alert(1)}`,
        // `(()=>alert(1))()`) or `void`, `typeof`, `await`, `new`, `delete`, with its
        // callee in parentheses (`(alert)(1)`) or optional (`alert?.(1)`); an assignment
        // of a value (`location=name`, `a=alert;a(1)`) runs as well. `javascript:void(0)`
        // and the like are let through where the indicator is scored.
        i(
            CrossSiteScripting,
            "js_uri_call",
            7.0,
            r#"\b(java|vb)script\s*:(\s|//[^"'<>]*?\s|/\*([^*]|\*+[^*/])*\*+/)*(([\w.$'\[\]=]+|'[^'\n]*'|\x22[^\x22\n]*\x22)\s*[;,]\s*)?[!~+\-({\s]*((\(\s*\)|[\w$]+)\s*=>\s*[({\s]*)?((void|typeof|await|new|delete)\s+)?([\w.$\[\]]+\s*\)*\s*(\?\.\s*)?[(`]|[\w$]+(\.[\w$]+|\[[^\]\n]*\])*=\s*[\w$'"`(\[!~+\-])"#,
        ),
        // a script URI as a link or form target: the browser runs it on a click
        // (`<a href="vbscript:MsgBox 1">`: VBScript calls take no parentheses)
        i(
            CrossSiteScripting,
            "script_uri_attribute",
            7.0,
            r#"\b(href|src|action|formaction|data|background|lowsrc|dynsrc)\s*=\s*['"]?\s*(java|vb|live)script\s*:"#,
        ),
        i(
            CrossSiteScripting,
            "tag_event_handler",
            8.0,
            r"<[a-z][\w-]*[^>]*?[\s/]on[a-z]{3,}\s*=",
        ),
        i(
            CrossSiteScripting,
            "event_handler",
            4.0,
            r"\bon(error|load|mouseover|mouseenter|focus|blur|click|toggle|animationstart|transitionend|pointerover|begin|start|unload|beforeunload|message|hashchange|input|change|submit|keydown|keyup|wheel)\s*=",
        ),
        // `<meta>` and `<link>` count only when they set something of the page; the
        // markup reading (`markup::indicators`) gives this indicator for them
        i(
            CrossSiteScripting,
            "dangerous_tag",
            4.0,
            r"<\s*(iframe|frame|object|embed|svg|math|base|form|img|video|audio|body|details|marquee|isindex|applet|style|template)\b",
        ),
        i(
            CrossSiteScripting,
            "dom_sink",
            4.0,
            r"\b(document\s*\.\s*(cookie|domain|write|location)|window\s*\.\s*location|localstorage|sessionstorage|innerhtml|outerhtml)\b",
        ),
        i(
            CrossSiteScripting,
            "js_string_breakout",
            5.0,
            r#"['"]\s*[-+*/;,|&]\s*(alert|prompt|confirm|eval)\s*[(`]"#,
        ),
        i(
            CrossSiteScripting,
            "js_exec_call",
            3.0,
            r"\b(alert|prompt|confirm|eval|settimeout|setinterval|atob)\s*(\(|`)",
        ),
        // `xlink:href` with a value that isn't a fragment: `#icon` refers to an element of
        // the same document (an SVG sprite's `<use>`), which loads and runs nothing
        i(
            CrossSiteScripting,
            "srcdoc",
            5.0,
            r##"\b(srcdoc|formaction)\s*=|\bxlink:href\s*=\s*(['"]\s*)?[^\s'"#]"##,
        ),
        i(
            CrossSiteScripting,
            "css_expression",
            4.0,
            r"expression\s*\(|-moz-binding|\bbehavior\s*:",
        ),
        i(
            CrossSiteScripting,
            "data_uri_html",
            5.0,
            r"data\s*:\s*(text/html|text/javascript|application/javascript)",
        ),
        i(
            CrossSiteScripting,
            "html_breakout",
            4.0,
            r#"['"]\s*/?>\s*<"#,
        ),
        i(
            CrossSiteScripting,
            "attribute_breakout_handler",
            7.0,
            r##"["'`]\s*/?\s*(on[a-z]{3,40}|formaction|srcdoc)\s*=|["'`]\s*/?\s*xlink:href\s*=\s*(['"]\s*)?[^\s'"#]"##,
        ),
        i(
            CrossSiteScripting,
            "generic_event_handler",
            4.0,
            r#"(^|[\s"'/;])on[a-z]{3,40}\s*="#,
        ),
        i(
            CrossSiteScripting,
            "js_bracket_global",
            7.0,
            r#"\b(window|self|top|parent|globalthis|frames|document|content|opener)\s*\)?\s*\[\s*['"`]"#,
        ),
        // `top[/al/.source+/ert/.source](1)`, `self[8680439..tostring(30)](1)`: a global
        // function called by a name the payload computes, so that no name shows
        i(
            CrossSiteScripting,
            "js_computed_global_call",
            7.0,
            r#"\b(window|self|top|parent|globalthis|frames)\s*\)?\s*\[[^\[\]\s]*[+(/'"`][^\[\]\s]*\]\s*\("#,
        ),
        // `48e71;alert(1)//x`, `}alert(1);{//`: a value that starts by ending the page's
        // script statement or block (one token, then `;` or `}`), calls, and comments out
        // or opens a block for the rest of the page's line. Code (`f(){ x(); } alert(…);
        // // done`) opens what it closes, so it doesn't start that way.
        i(
            CrossSiteScripting,
            "js_statement_breakout",
            4.0,
            r"^[^\s(){};]{0,40}[;}]\s*(alert|prompt|confirm)\s*\([^()]{0,100}\)\s*;?\s*(//|<!--|\{)",
        ),
        i(
            CrossSiteScripting,
            "js_cookie_domain",
            3.0,
            r"\bdocument\s*\.\s*(cookie|domain)\b",
        ),
        i(
            CrossSiteScripting,
            "js_call_without_parens",
            7.0,
            r"\.\s*(call|apply|bind)\s*`[^`]*\$\{|`[^`]*\$\{\s*(alert|prompt|confirm|eval|navigation\s*\.\s*navigate|fetch|import)\b",
        ),
        i(
            CrossSiteScripting,
            "js_call_value",
            4.0,
            r"^\s*(alert|prompt|confirm|eval|settimeout|setinterval|execscript)\s*[(`]",
        ),
        i(
            CrossSiteScripting,
            "jsfuck",
            7.0,
            r"!\s*!\s*\[\s*\]|\(\s*!\s*\[\s*\]\s*\+?\s*\[\s*\]\s*\)|\[\s*\]\s*\[\s*\(",
        ),
        i(
            CrossSiteScripting,
            "namespaced_tag",
            8.0,
            r"<\s*[a-z][\w-]*\s*:\s*(script|vmlframe|iframe|object|embed|svg|img|style|link|meta|base|form|image|animate|set|handler)\b",
        ),
        i(
            CrossSiteScripting,
            "xhtml_namespace",
            5.0,
            r#"xmlns(:[\w-]+)?\s*=\s*['"]?\s*https?://www\.w3\.org/1999/xhtml"#,
        ),
        i(
            CrossSiteScripting,
            "css_script_url",
            7.0,
            r#"url\s*\(\s*['"]?\s*(javascript|vbscript|livescript)\b"#,
        ),
        // ---- path traversal ----
        i(PathTraversal, "dotdot", 3.0, r"\.\.[/\\]"),
        // levels are counted as the file system resolves them: a run of separators is
        // one (`..//`, `..\/`) and `./` stays put (`./.././../`), so padding the steps
        // doesn't make a deep climb look shallow
        i(
            PathTraversal,
            "dotdot_multi",
            3.0,
            r"(\.\.[/\\]+(\.[/\\]+)*){2,}",
        ),
        i(
            PathTraversal,
            "dotdot_deep",
            2.0,
            r"(\.\.[/\\]+(\.[/\\]+)*){4,}",
        ),
        // a file's NTFS stream (`index.php::$DATA`, `web.config:x:$DATA`) or a
        // directory's (`admin::$INDEX_ALLOCATION`): Windows opens the file or directory
        // itself, but IIS and extension filters see another name, so the server hands out
        // a script's source or a directory it protects. No form or link names a stream;
        // PHP's static properties (`self::$data`, `\App\User::$data`) have no file
        // extension before them.
        i(
            PathTraversal,
            "ntfs_stream",
            7.0,
            r"[\w-]\.[a-z0-9]{1,8}:\w*:\$data(?-u:\b)|:\$index_allocation(?-u:\b)",
        ),
        i(
            PathTraversal,
            "sensitive_file",
            7.0,
            r"/etc/(passwd|shadow|group|hosts|issue)\b|/proc/(self|\d+)/|\bc:\\\\?windows\\|\bboot\.ini\b|\bwin\.ini\b|/\.ssh/|\bweb-inf/web\.xml|/\.env\b|/\.git/|/\.aws/",
        ),
        // ---- command injection ----
        built(CommandInjection, "shell_chain", 7.0, cmd_chain),
        i(
            CommandInjection,
            "command_substitution",
            4.0,
            r"\$\(\s*[a-z]+[^)]*\)",
        ),
        built(
            CommandInjection,
            "backtick_command_args",
            7.0,
            backtick_args,
        ),
        // `ls` is also how people write code in Markdown: log, don't block, on its own.
        built(CommandInjection, "backtick_command", 4.0, backtick_bare),
        built(
            CommandInjection,
            "backtick_command_glued",
            7.0,
            backtick_glued,
        ),
        built(CommandInjection, "absolute_path_command", 7.0, abs_cmd),
        i(
            CommandInjection,
            "ssi_directive",
            8.0,
            r"<!--\s*#\s*(exec|include|echo|config|printenv)\b",
        ),
        i(
            CommandInjection,
            "shell_path",
            6.0,
            r"(/bin/(ba|z|da)?sh\b|/usr/bin/(env|python|perl)\b|\bcmd(\.exe)?\s+/c\b|powershell(\.exe)?\s+-)",
        ),
        i(
            CommandInjection,
            "reverse_shell",
            6.0,
            r"/dev/(tcp|udp)/|>\s*/dev/null|\bnc\s+-[elvnp]",
        ),
        i(CommandInjection, "ifs_evasion", 5.0, r"\$\{?ifs\}?"),
        // `() { :; }; …`: a value that starts as a Bash function definition, the shape an
        // environment variable takes to run code in Bash before 4.3 (Shellshock). CGI
        // passes every header to the program as a variable, so it counts in every header.
        i(
            CommandInjection,
            "shellshock_function",
            7.0,
            r"^\s*\(\s*\)\s*\{",
        ),
        // ---- server-side request forgery ----
        i(
            Ssrf,
            "cloud_metadata",
            8.0,
            r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|\b100\.100\.100\.200\b|\bfd00:ec2::254\b|/latest/meta-data",
        ),
        i(
            Ssrf,
            "dangerous_scheme",
            7.0,
            r"\b(gopher|dict|ldap|tftp|jar|netdoc|expect|phar|local_file)://",
        ),
        i(Ssrf, "file_scheme", 6.0, r"\bfile://"),
        // a whole value that Java's `URL` opens as an archive entry (`jar:http://x/a.zip!/b`,
        // `jar:file:/app.jar!/x`) or as a file behind the `url:` prefix it strips
        // (`url:file:///etc/passwd`, past a check for `file:` at the start). A stack trace
        // that mentions `jar:file:…!/` has words around it.
        i(
            Ssrf,
            "java_url_wrapper",
            7.0,
            r"^\s*(url:)?jar:[a-z][a-z0-9+.\-]*:[^\s!]*!|^\s*url:(file|jar|netdoc):",
        ),
        i(
            Ssrf,
            "internal_url",
            5.0,
            r"\bhttps?://(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|0x7f\w*|2130706433|\[::1?\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)",
        ),
        // ---- JNDI / Log4Shell ----
        i(JndiInjection, "jndi_lookup", 10.0, r"\$\{\s*jndi\s*:"),
        i(
            JndiInjection,
            "nested_lookup",
            6.0,
            r"\$\{[^}]{0,40}\$\{|\$\{\s*(lower|upper|env|sys|date|main|ctx|base64|::-)",
        ),
        i(
            JndiInjection,
            "jndi_protocol",
            3.0,
            r"\b(ldaps?|rmi|iiop|corba|nds|nis)://",
        ),
        // ---- XML external entities ----
        i(Xxe, "entity_declaration", 6.0, r"<!entity\b"),
        i(
            Xxe,
            "external_entity",
            4.0,
            r"<!entity[^>]*\b(system|public)\b",
        ),
        i(Xxe, "doctype_subset", 3.0, r"<!doctype[^>]*\["),
        i(Xxe, "xinclude", 5.0, r"xi:include|xmlns:xi\s*="),
        // an XInclude element that fetches a document: the parser reads it in
        i(
            Xxe,
            "xinclude_href",
            3.0,
            r"<\s*xi:include\b[^>]*\bhref\s*=",
        ),
        // ---- server-side template injection ----
        i(
            TemplateInjection,
            "template_math",
            7.0,
            r#"\{\{\s*\d+\s*[*+\-/]\s*['"]?\d+['"]?\s*\}\}|\$\{\s*\d+\s*[*+\-/]\s*['"]?\d+['"]?\s*\}|<%=\s*\d+\s*[*+]\s*\d+\s*%>|#\{\s*\d+\s*[*+]\s*\d+\s*\}"#,
        ),
        i(
            TemplateInjection,
            "template_dangerous_name",
            7.0,
            r"(\{\{|\{%|\$\{|<%|#\{)[^}%>]{0,300}(\bself\b|\brequest\b|\bconfig\b|\bapp\.|getclass\s*\(|\|\s*attr\b|\bos\.(system|popen)|\bpopen\b|subprocess|forname\s*\(|newinstance\s*\(|scriptengine|\.iteritems\s*\(|\bimport\s+os\b|\bsystem\s*\()",
        ),
        i(
            TemplateInjection,
            "template_object_access",
            8.0,
            r"(\{\{|\{%|\$\{|<%)[^}%>]{0,200}(__class__|__globals__|__builtins__|__mro__|__subclasses__|config\.items|request\.application|self\._|lipsum|cycler|joiner|getruntime|processbuilder|freemarker\.template|\bexec\s*\()",
        ),
        // ---- PHP code injection ----
        i(PhpInjection, "php_open_tag", 5.0, r"<\?(php\b|=)"),
        // Smarty's `{php}…{/php}` block (templates before 3.1 run it as PHP): a template
        // injection that needs no `<?`
        i(PhpInjection, "php_smarty_tag", 7.0, r"\{php\}"),
        i(
            PhpInjection,
            "php_tag_with_code",
            7.0,
            r"<\?(php\b|=|\s)\s*(echo\b|print\b|\$\w|[a-z_]\w*\s*\()",
        ),
        // a high-risk PHP function called with a string, variable or number, or with none,
        // comments allowed before the parenthesis (`exec/*x*/('id')`); prose puts words
        // in parentheses (`the system (as designed)`)
        i(
            PhpInjection,
            "php_high_risk_call",
            7.0,
            r#"\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|assert|create_function|call_user_func(_array)?)\s*(/\*.*?\*/\s*)*\(\s*(["'$\d]|\))"#,
        ),
        // `<?=` is PHP's echo: any expression after it (`<?= "x"`, `<?=1;echo 1;`) is code
        i(PhpInjection, "php_short_echo", 2.0, r#"<\?=\s*(["'(\[\d])"#),
        i(
            PhpInjection,
            "php_tag_with_execution",
            8.0,
            r"<\?(php\b|=|\s)[\s\S]{0,300}?(`|\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|eval|assert|include|require|include_once|require_once|base64_decode|file_put_contents|fwrite|fputs)\s*\()",
        ),
        i(
            PhpInjection,
            "php_superglobal",
            3.0,
            r"\$_(get|post|request|cookie|server|files|env|session)\b",
        ),
        // PHP's own stream wrappers, every one an `include`/`fopen` accepts: `php://` I/O
        // streams, compression and archive readers (`zip://upload.jpg#shell.php`), SSH2.
        // No browser, app or other language sends these scheme names.
        i(
            PhpInjection,
            "php_stream_wrapper",
            7.0,
            r"\bphp://(filter|input|fd|memory|temp|stdin|stdout|stderr|output)|\bdata://text/plain|\b(compress\.zlib|compress\.bzip2|glob|zip|rar|ogg|ssh2\.(shell|exec|tunnel|sftp|scp))://",
        ),
        // PHP filter-chain RCE (2022): `convert.iconv.UTF8.CSISO2022KR|convert.base64-decode…`
        // builds code out of charset conversions; the pieces mean nothing outside PHP filters
        i(
            PhpInjection,
            "php_filter_chain",
            7.0,
            r"\bconvert\.iconv\.[a-z0-9_:-]+\.[a-z0-9_:-]+|\bconvert\.(base64|quoted-printable)-(en|de)code\|",
        ),
        i(
            PhpInjection,
            "php_serialized_object",
            7.0,
            r#"\bo:\d+:"[a-z0-9_\\]+":\d+:\{"#,
        ),
        i(
            PhpInjection,
            "php_obfuscated_call",
            7.0,
            r#"["'](system|exec|passthru|shell_exec|assert|eval|popen|proc_open|pcntl_exec)["']\s*\(|\(\s*["']?(system|exec|passthru|shell_exec|assert|popen|proc_open)["']?\s*\)\s*\(|\[\s*["']?(system|exec|passthru|shell_exec|assert|popen|proc_open)["']?\s*\](\s*\[[^\]]*\])*\s*\("#,
        ),
        i(
            PhpInjection,
            "php_variable_function",
            4.0,
            r#"\$\{?[\w$]+\}?(\s*(\[[^\]]{0,40}\]|\{[^}]{0,40}\}))*\s*\(|\$\{\s*[$'"]"#,
        ),
        i(
            PhpInjection,
            "script_upload",
            7.0,
            r#"filename\s*=\s*"?[^"\r\n]*\.(php\d?|phtml|phar|pht|phps|asp|aspx|jsp|jspx|cgi)"?(\s|;|$)"#,
        ),
        i(
            PhpInjection,
            "php_dangerous_call",
            4.0,
            r"\b(eval|assert|system|passthru|shell_exec|popen|proc_open|pcntl_exec|create_function|call_user_func(_array)?)\s*\(",
        ),
        // ---- Java attacks (deserialization, expression / class abuse) ----
        // A Java serialized object: AC ED 00 05 in base64 at each of its three alignments,
        // or in hex. The stream is read by `java_serial.rs` (`inspect.rs` scores it by the
        // classes it names). `KztAA`, not CRS's `KztAAU`: the sixth character holds the top
        // bits of the next byte, and every object's first byte (0x70–0x7E) makes it `V`.
        i(
            JavaInjection,
            "java_serialized_object",
            8.0,
            r"\b(ro0ab|kztaa|cs7qaf|aced0005)",
        ),
        i(
            JavaInjection,
            "java_gadget",
            7.0,
            r"(rocessbuilder|nvokertransformer|nstantiatetransformer|nstantiatefactory|lonetransformer|hainedtransformer|onstanttransformer|\bforclosure|hileclosure|rototypeclonefactory|rototypeserializationfactory|emplatesimpl|\bxmldecoder)|runtime\s*\.\s*getruntime\s*\(|\bclass\.module\.classloader|\bjava\.lang\.reflect\.|\bjavax\.script\.scriptenginemanager",
        ),
        i(
            JavaInjection,
            "java_dotted_exec",
            7.0,
            r"\bjava\.[a-z0-9_.]{0,60}\b(runtime|processbuilder)\b",
        ),
        // ---- server-side JavaScript (Node.js) and Perl code injection ----
        i(
            CodeInjection,
            "node_deserialization",
            8.0,
            r"_\$\$nd_func\$\$_|\b__js_function\b",
        ),
        i(
            CodeInjection,
            "node_function_constructor",
            7.0,
            r"\bnew\s+function\s*\(|\bconstructor\s*\.\s*constructor\b|\bconstructor\s*\[\s*['\x22]constructor",
        ),
        i(
            CodeInjection,
            "node_module_loading",
            7.0,
            r#"\brequire\s*\(\s*['"`]?(child_process|fs|net|vm|os|http|https|dgram|cluster|worker_threads)\b|\brequire\s*\[|\brequire\.main\b|\bconstructor\s*\.\s*_load\s*\(|\bprocess\s*\.\s*(mainmodule|binding|dlopen)\b|\bprocess\s*\[|\bglobal\s*\.\s*process\b"#,
        ),
        i(
            CodeInjection,
            "node_child_process",
            6.0,
            r"\bchild_process\b|\.\s*(execsync|spawnsync|execfilesync)\s*\(",
        ),
        i(
            CodeInjection,
            "node_process_env",
            5.0,
            r"\bprocess\s*\.\s*env\b",
        ),
        i(
            CodeInjection,
            "node_module_exports",
            5.0,
            r"\bmodule\s*\.\s*exports\s*=",
        ),
        i(
            CodeInjection,
            "node_console_call",
            4.0,
            r#"\bconsole\s*(\.\s*|\[\s*['"])(log|info|warn|error|debug|trace|dir)\b"#,
        ),
        i(
            CodeInjection,
            "eval_decoded_string",
            7.0,
            r"\b(eval|function|settimeout|setinterval)\s*\(\s*(string\s*\.\s*fromcharcode|atob|buffer\s*\.\s*from|unescape|decodeuricomponent)\s*\(",
        ),
        i(
            CodeInjection,
            "react_flight_gadget",
            8.0,
            r#""\$[0-9a-f@]*:(__proto__|constructor|prototype)\b|"\$[0-9a-f]*:[a-z_]*:(__proto__|constructor|prototype)\b|\bresolved_model\b[\s\S]{0,200}\b_response\b"#,
        ),
        i(
            CodeInjection,
            "node_event_loop_block",
            7.0,
            r"\bwhile\s*\(\s*!\s*[-+]?\s*(0|false|\[\s*\]|''|\x22\x22)\s*\)|\bfor\s*\(\s*;\s*;\s*\)\s*[{;]?\s*[};]",
        ),
        i(CodeInjection, "perl_interpolation", 7.0, r"@\{\s*\["),
        // ---- prototype pollution ----
        i(
            PrototypePollution,
            "proto_property",
            7.0,
            r#"\b__proto__\b|\bconstructor\s*(\.|\[\s*['"]?)\s*prototype\b"#,
        ),
        // ---- expression language / Velocity ----
        i(
            TemplateInjection,
            "velocity_directive",
            4.0,
            r"#\s*(set|foreach|if|elseif|macro|evaluate|define|parse|include)\s*\(\s*[$\[]",
        ),
        i(
            TemplateInjection,
            "reflection_call",
            4.0,
            r"\.\s*(getmethod|getdeclaredmethod|getdeclaredfield|invoke|forname|getclass|newinstance|getconstructor|getruntime)\s*\(",
        ),
        i(
            TemplateInjection,
            "expression_language_exec",
            7.0,
            r"[#$]\{[^}]{0,200}\b(runtime|processbuilder|\.exec\s*\(|invoke\s*\(|getclass\s*\(|forname\s*\()",
        ),
        i(
            TemplateInjection,
            "template_control_block",
            5.0,
            r"\{%-?\s*(if|for|set|import|include|macro|raw|debug)\b[^%]{0,200}%\}[\s\S]{0,300}\{%-?\s*end|<%=?\s*(if|for|each|unless)\b[^%]{0,200}%>[\s\S]{0,300}<%\s*end",
        ),
        // ---- session fixation: setting the victim's cookie (CRS 943100) ----
        i(
            SessionFixation,
            "cookie_setting",
            7.0,
            r"\.cookie\b.*?;\W*?(expires|domain)\W*?=|\bhttp-equiv\W+set-cookie\b",
        ),
        // ---- security scanners ----
        // an out-of-band callback host of interactsh or Burp Collaborator (what Nuclei,
        // ZAP and Burp put into a payload to see whether it is fetched): a correlation id
        // of 20 or more letters and digits under the service's domain
        i(
            Scanner,
            "oast_callback_host",
            7.0,
            r"\b[a-z0-9]{20,}\.(oast\.(pro|live|site|online|fun|me)|interact\.sh|interactsh\.com|oastify\.com|burpcollaborator\.net)\b",
        ),
        // ---- NoSQL injection ----
        built(NoSqlInjection, "mongo_operator", 7.0, mongo_bracket),
        i(NoSqlInjection, "mongo_where", 8.0, r#"\$where\b"#),
        built(NoSqlInjection, "mongo_operator_key", 7.0, mongo_key),
        // `db.users.insert({…})`, `db.x.update({…}, {$set: …})`, `db.dropDatabase()`: a
        // Mongo shell call that writes, deletes or runs code. Other clients called `db`
        // (Prisma, Sequelize, SQLAlchemy's `db.session.remove()`) take no Mongo document or
        // update operator there.
        i(
            NoSqlInjection,
            "mongo_shell_write",
            7.0,
            r#"\bdb\s*(\.\s*[a-z_$][\w$]*|\.\s*getcollection\s*\(\s*['"][^'"]{0,64}['"]\s*\)|\[\s*['"][^'"]{0,64}['"]\s*\])\s*\.\s*(insert(one|many)?\s*\(\s*[\[{]|update(one|many)?\s*\(\s*\{[^;]{0,120}\$(set|unset|inc|push|pull|pullall|addtoset|rename|mul|min|max|currentdate|setoninsert|where)\b|(replaceone|findandmodify|findoneand(update|replace|delete)|bulkwrite|remove)\s*\(\s*[\[{]|delete(one|many)\s*\(\s*\{\s*\}|drop\s*\(\s*\)|mapreduce\s*\(\s*function\b|renamecollection\s*\()|\bdb\s*\.\s*(dropdatabase|eval|runcommand|admincommand|createuser|dropuser|dropallusers|grantrolestouser|getsiblingdb|shutdownserver|loadserverscripts|copydatabase|fsynclock)\s*\("#,
        ),
        // `do{d=new Date()}while(d-s<5000)`, `while(Date.now()-t<5000){}`: a loop that
        // waits on the clock, the time-based probe of server-side JavaScript (`$where`,
        // mapReduce, `eval`)
        i(
            NoSqlInjection,
            "js_busy_wait",
            7.0,
            r"\bdo\s*\{[^{}]{0,120}(new\s+date\(|date\s*\.\s*now\s*\(|\.gettime\s*\()[^{}]{0,120}\}\s*while\s*\(|\bwhile\s*\([^){]{0,100}(new\s+date\(|date\s*\.\s*now\s*\(|\.gettime\s*\(|performance\s*\.\s*now\s*\()|(new\s+date\(|date\s*\.\s*now\s*\()[^{}]{0,120}\bwhile\s*\(\s*[\w$.]+\s*-\s*[\w$.]+",
        ),
    ];
    // ---- paranoia level 2 (`[waf] paranoia = 2`): stricter, at the cost of blocking
    // text some applications receive legitimately (code in posts, templates, jQuery) ----
    all.extend([
        // `$a(1)`, `$f('x')`: a PHP variable function call (jQuery's `$(` has no name)
        strict(
            PhpInjection,
            "php_variable_call",
            7.0,
            r"\$[a-z_]\w*(\s*\[[^\]]{0,40}\])*\s*\(",
        ),
        // `opcache.jit=…`, `allow_url_include=1`: a PHP ini directive being set
        strict(
            PhpInjection,
            "php_ini_directive",
            7.0,
            r"\b(allow_url_include|allow_url_fopen|auto_prepend_file|auto_append_file|disable_functions|open_basedir|safe_mode|opcache\.[a-z_]+|zend\.[a-z_]+|session\.save_path)\s*=",
        ),
        // `<(cmd)`, `>(cmd)`: Bash process substitution
        strict(
            CommandInjection,
            "shell_process_substitution",
            7.0,
            r"[<>]\(\s*[a-z]",
        ),
        // `cat<<<ifconfig`: a here-string feeding a command (and PHP's heredoc)
        strict(CommandInjection, "shell_here_string", 7.0, r"[a-z]\s*<<<"),
        // `function() {`, `module.exports=`, `require(`: Node.js code
        strict(
            CodeInjection,
            "node_code",
            7.0,
            r"\bfunction\s*\([^)]{0,40}\)\s*\{|\bmodule\.exports\s*=|\bprocess\.(env|mainmodule|binding)\b|\brequire\s*\(\s*['\x22]",
        ),
        // `[php]…[/php]`: BBCode in forums, PHP for some template engines
        strict(PhpInjection, "php_bbcode_tag", 7.0, r"\[/?php\]"),
        // `~+`, `~-1`: Bash's directory stack and working directories
        strict(
            CommandInjection,
            "shell_tilde_expansion",
            7.0,
            r"(^|[\s;|&(])~[+-]\d*(\s|$|[;|&)])",
        ),
        // `{l,-lh}s`, `{cat,/etc/passwd}`: brace expansion builds a command
        strict(
            CommandInjection,
            "shell_brace_expansion",
            7.0,
            r"\{[^\s{}]*,[^\s{}]*\}",
        ),
        // `${cmd}`, `${IFS}`: a shell parameter expansion (and a JS template literal)
        strict(
            CommandInjection,
            "shell_parameter_expansion",
            7.0,
            r"\$\{[a-z_][a-z0-9_]*\}",
        ),
        // `onabc=` anywhere: an event handler attribute outside a tag (query names too)
        strict(
            CrossSiteScripting,
            "event_attribute_anywhere",
            7.0,
            r#"(^|[\s"'/;])on[a-z]{3,40}\s*="#,
        ),
        // `window.location`, `document.cookie`: a DOM property on its own
        strict(
            CrossSiteScripting,
            "dom_property",
            7.0,
            r"\b(window\.location|document\.cookie|document\.domain|document\.write|localstorage\.|sessionstorage\.)",
        ),
        // `<style>@import 'http://…'`: a stylesheet fetched into the page
        strict(
            CrossSiteScripting,
            "style_import",
            7.0,
            r"<\s*style\b[^>]*>[\s\S]{0,300}@import",
        ),
        // `while(true);`, `while(!``);`: an endless loop for a Node.js event loop
        strict(
            CodeInjection,
            "endless_loop",
            7.0,
            r"\bwhile\s*\(\s*(!\s*``|true|[+-]?infinity|-?\d+|!0|!\[\]|this|new\s+\w+|\[\]|\{\})\s*\)\s*(;|\{\s*\})",
        ),
    ]);
    all
}
