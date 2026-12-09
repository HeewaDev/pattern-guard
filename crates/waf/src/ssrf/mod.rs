//! URL analysis for server-side request forgery and remote file inclusion.
//!
//! Finds URLs (and bare host names) in a value, normalises the host the way URL
//! parsers and `inet_aton` would (Unicode look-alike digits, decimal / hex / octal
//! and shortened IPv4 forms, IPv4-mapped IPv6), then classifies the address.
//! Obfuscated IP notation is never typed by legitimate users; internal addresses
//! and names are what SSRF targets.

use std::net::{Ipv4Addr, Ipv6Addr};

use regex::Regex;

/// Parameter names that PHP applications have historically used to include files
/// (CRS 931110).
const RFI_PARAMS: &[&str] = &[
    "mosconfig_absolute_path",
    "_conf[path]",
    "_server[document_root]",
    "gallery_basedir",
    "path[docroot]",
    "appserv_root",
    "config[root_dir]",
];

/// Parameter names of PHP's include idiom (`include($_GET['page'] . '.php')`): the file,
/// page, template, module or language an application includes. Analytics beacons send
/// the current page's URL as `page` or `path` too, so a URL there counts only a little
/// on its own; with a cut ([`cuts_suffix`]) or a raw address it blocks.
const FILE_PARAMS: &[&str] = &[
    "file",
    "filename",
    "file_name",
    "filepath",
    "file_path",
    "page",
    "pg",
    "include",
    "inc",
    "incl",
    "require",
    "path",
    "template",
    "tpl",
    "document",
    "doc",
    "module",
    "mod",
    "view",
    "load",
    "read",
    "lang",
    "language",
    "dir",
    "folder",
    "conf",
    "config",
    "style",
    "layout",
    "content",
    "show",
    "cat",
    "nav",
    "root",
    "prefix",
    "basedir",
    "base_dir",
];

/// Whether `rest`, what follows a URL's host, ends in what cuts off the extension an
/// application appends to an included file: an empty query (`?`, `??`) or an empty
/// fragment (`#`). `include($p . '.php')` with `http://host/shell.txt?` fetches
/// `shell.txt?.php`: the remote server serves the text. An empty last parameter
/// (`?x=`) cuts too, but a search form's URL ends so (`…&sortby=`), a page's own URL
/// that analytics and error reports send as `page`.
fn cuts_suffix(rest: &str) -> bool {
    rest.ends_with('?') || rest.ends_with('#')
}

/// Host names that resolve to the local machine, a container host or a cluster.
const INTERNAL_SUFFIXES: &[&str] = &[
    ".localdomain",
    ".localdomain4",
    ".localdomain6",
    ".internal",
    ".cluster.local",
    ".localtest.me",
    ".lvh.me",
    ".localhost",
];
const INTERNAL_NAMES: &[&str] = &[
    "localhost",
    "localhost4",
    "localhost6",
    "ip6-localhost",
    "ipv6-localhost",
    "ip6-loopback",
    "ipv6-loopback",
    "localtest.me",
    "lvh.me",
];
const METADATA_NAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.packet.net",
    "metadata.azure.com",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Characters RFC 3986 allows nowhere in a URI (space and `\` are handled apart).
const NOT_IN_URI: &[char] = &['"', '<', '>', '{', '}', '|', '^', '`'];

pub(crate) struct Ssrf {
    url: Regex,
    bare_host: Regex,
    script: Regex,
}

impl Ssrf {
    pub(crate) fn new() -> Self {
        Self {
            // scheme, optional slashes, authority (bracketed IPv6 or up to / ? # space)
            url: Regex::new(r"(?:^|[^a-z0-9+.\-])([a-z][a-z0-9+.\-_]+):(/{0,3})(\[[^\]\s]+\][^/?#\s]*|[^/?#\s\[]+)([^\s]*)").unwrap(),
            // a value that is only a host (optionally :port and path): `localhost/`
            bare_host: Regex::new(r"^([a-z0-9][a-z0-9.\-]*)(:\d+)?(/\S*)?$").unwrap(),
            script: Regex::new(r"\.(php\d?|phtml|txt|sh|pl|py|asp|aspx|jsp|cgi|inc)([?#].*)?$").unwrap(),
        }
    }

    /// Indicators for one decoded, lowercased value. `param` is the parameter name
    /// when known; `strict`: paranoia level 2 or more.
    pub(crate) fn scan(
        &self,
        value: &str,
        param: Option<&str>,
        strict: bool,
    ) -> Vec<(&'static str, f64)> {
        let mut out = Vec::new();
        let mut push = |name: &'static str, w: f64| {
            if !out.iter().any(|(n, _)| *n == name) {
                out.push((name, w));
            }
        };
        let v = fold_lookalikes(value);
        let v = v.trim();
        let whole_value_is_url = !v.contains(' ');
        let mut found_url = false;
        // `http://good.com &@good.com# @127.0.0.1/`: parsers disagree on which host
        // is meant when the authority holds `@` together with spaces or `#`
        if let Some(i) = v.find("://") {
            let authority = v[i + 3..].split('/').next().unwrap_or("");
            // (e-mail addresses in user agents have a word right before their `@`)
            let b = authority.as_bytes();
            if b.windows(2)
                .any(|w| w[1] == b'@' && matches!(w[0], b' ' | b'&' | b'#'))
            {
                push("url_parser_confusion", 7.0);
            }
        }

        for c in self.url.captures_iter(v) {
            let scheme = &c[1];
            let slashes = c[2].len();
            if !is_url_scheme(scheme) {
                continue;
            }
            // `http:2852039166` and `http:/x` are accepted by lenient parsers;
            // other schemes need `//` to be URLs rather than prose ("note:").
            if slashes < 2 && !matches!(scheme, "http" | "https" | "ftp") {
                continue;
            }
            found_url = true;
            let mut authority = c[3].replace('\\', "");
            let rest = &c[4];
            let several_users = authority.matches('@').count() > 1
                || (authority.contains('@') && rest.contains('@'));
            if let Some(i) = authority.rfind('@') {
                authority = authority[i + 1..].to_string();
            }
            let host = strip_port(&authority);
            // parser confusion: several `@`, or a fragment / space before the user part,
            // in front of a host. Text after the last `@` that holds a character no URI
            // has (`"`, `{`, `<`, …) is no host any parser fetches from: JSON around a URL
            // (`[{"@context":"http://schema.org","@type":…}]`), not a URL with user parts.
            // The URL isn't cut at those characters: `http://a"@127.0.0.1/` has the user
            // `a"` and the host `127.0.0.1` for a WHATWG parser, classified below.
            if several_users && !host.contains(NOT_IN_URI) {
                push("url_parser_confusion", 7.0);
            }
            self.classify_host(host, true, whole_value_is_url, &mut push);

            // remote file inclusion: URL to a raw IP that ends in a script, or with a
            // trailing `?` that cuts off the suffix the application appends
            if matches!(scheme, "http" | "https" | "ftp" | "ftps") {
                let raw_ip = host.parse::<Ipv4Addr>().is_ok() || host.starts_with('[');
                if raw_ip && whole_value_is_url {
                    push("rfi_ip_url", 5.0);
                }
                if raw_ip && self.script.is_match(rest) {
                    push("rfi_remote_script", 3.0);
                }
                if whole_value_is_url && rest.ends_with('?') && rest.len() > 1 {
                    push("rfi_trailing_question_mark", 4.0);
                }
                if let Some(p) = param {
                    // parameter names are case-insensitive in PHP (`_CONF[path]`)
                    let p = p.to_ascii_lowercase();
                    if RFI_PARAMS.contains(&p.as_str()) {
                        push("rfi_known_parameter", 7.0);
                    }
                    // a whole URL in a parameter named for the file an application
                    // includes (`page=`, `file=`, `template=`); with what cuts off the
                    // extension the application appends, or a raw address, it blocks
                    let base = p.split('[').next().unwrap_or(&p);
                    if whole_value_is_url && FILE_PARAMS.contains(&base) {
                        push("rfi_file_parameter", 3.0);
                        if cuts_suffix(rest) {
                            push("rfi_cut_suffix", 4.0);
                        }
                    }
                }
            }
        }
        // a bare host name as the whole value (`url=localhost/`)
        if !found_url {
            // A bare number may be an order id: numeric IP notations need a scheme.
            // A bare name needs a port or path (`localhost/`), not just `localhost`.
            if let Some(c) = self.bare_host.captures(v) {
                let host = &c[1];
                let plain_ip = host.parse::<Ipv4Addr>().is_ok();
                let numeric = host
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == '.' || c == 'x');
                let has_tail = c.get(2).is_some() || c.get(3).is_some();
                if has_tail && (plain_ip || !numeric) {
                    // An address and a port alone (`10.1.2.3:443`: no scheme, no path) is how
                    // browsers report where a connection went (Network Error Logging and
                    // Domain Reliability `server_ip`: a proxy, an intranet server, a local
                    // antivirus proxy) and what settings forms take as a server address. An
                    // internal one counts from paranoia level 2 only (CRS at level 1: cloud
                    // metadata, internal names before a path; an IP in a URL is its level 2);
                    // a cloud-metadata address still counts at 1, and so do a path
                    // (`10.0.0.1/admin`) and a scheme (`http://10.0.0.1:8080`).
                    let address_only = plain_ip && c.get(3).is_none();
                    self.classify_host(host, false, strict || !address_only, &mut push);
                }
            }
        }
        out
    }

    fn classify_host(
        &self,
        host: &str,
        is_url: bool,
        whole_value: bool,
        push: &mut impl FnMut(&'static str, f64),
    ) {
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return;
        }
        // where the request would go, and whether the notation is unusual
        let (addr, obfuscated) = if let Some(inner) = host.strip_prefix('[') {
            let inner = inner.split(']').next().unwrap_or("");
            let inner = inner.split('%').next().unwrap_or(""); // zone id
            match inner.parse::<Ipv6Addr>() {
                Ok(a6) => match a6.to_ipv4_mapped() {
                    Some(a4) => (Some(a4), true),
                    None => {
                        let seg = a6.segments();
                        // loopback, unspecified, link-local (fe80::/10), unique local (fc00::/7)
                        if a6.is_loopback()
                            || a6.is_unspecified()
                            || (seg[0] & 0xffc0) == 0xfe80
                            || (seg[0] & 0xfe00) == 0xfc00
                        {
                            push("ssrf_internal_address", 7.0);
                        } else if whole_value {
                            push("ssrf_ipv6_literal", 4.0);
                        }
                        return;
                    }
                },
                Err(_) => return,
            }
        } else {
            match parse_ipv4_lenient(host) {
                Some((a, unusual)) => (Some(a), unusual),
                None => (None, false),
            }
        };
        if let Some(a) = addr {
            if obfuscated {
                push("ssrf_obfuscated_ip", 7.0);
            }
            if is_metadata(a) {
                push("ssrf_cloud_metadata", 8.0);
            } else if is_internal(a) && (whole_value || obfuscated) {
                push("ssrf_internal_address", 7.0);
            }
            return;
        }
        // names
        if !host.contains('.') && !INTERNAL_NAMES.contains(&host) && !is_url {
            return;
        }
        if METADATA_NAMES.contains(&host) {
            push("ssrf_cloud_metadata", 8.0);
        } else if INTERNAL_NAMES.contains(&host)
            || host.starts_with("localhost")
            || INTERNAL_SUFFIXES.iter().any(|s| host.ends_with(s))
        {
            push("ssrf_internal_name", if whole_value { 7.0 } else { 4.0 });
        }
    }
}

fn is_url_scheme(s: &str) -> bool {
    matches!(
        s,
        "http"
            | "https"
            | "ftp"
            | "ftps"
            | "sftp"
            | "ssh"
            | "telnet"
            | "gopher"
            | "dict"
            | "ldap"
            | "ldaps"
            | "tftp"
            | "imap"
            | "imaps"
            | "pop3"
            | "pop3s"
            | "smtp"
            | "irc"
            | "rtmp"
            | "rtsp"
            | "acap"
            | "ws"
            | "wss"
            | "jar"
            | "netdoc"
            | "local_file"
            | "redis"
            | "mysql"
            | "smb"
    )
}

fn strip_port(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    }
}

/// `inet_aton` rules: 1–4 parts, each decimal, `0x` hex or `0` octal; the last part
/// fills the remaining bytes. Returns the address and whether the notation is
/// anything other than plain dotted decimal.
fn parse_ipv4_lenient(host: &str) -> Option<(Ipv4Addr, bool)> {
    if host.parse::<Ipv4Addr>().is_ok() {
        return host.parse().ok().map(|a| (a, false));
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut nums = Vec::with_capacity(4);
    for p in &parts {
        let n = if let Some(h) = p.strip_prefix("0x") {
            // hex digits only: anything else is no number, and cutting it below would
            // slice through a character (`0x` and U+FFFD from an invalid byte)
            if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            // `0x41414141a9fea9fe`: some parsers keep only the low 32 bits
            let h = if h.len() > 8 { &h[h.len() - 8..] } else { h };
            u64::from_str_radix(h, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') {
            u64::from_str_radix(p, 8).ok()?
        } else {
            p.parse::<u64>().ok()?
        };
        nums.push(n);
    }
    let last = *nums.last()?;
    let head = &nums[..nums.len() - 1];
    if head.iter().any(|&n| n > 255) {
        return None;
    }
    let shift = 8 * (4 - head.len() as u32);
    if shift < 32 && last >= (1u64 << shift) {
        return None;
    }
    if last > u32::MAX as u64 {
        return None;
    }
    let mut v: u32 = 0;
    for (i, &n) in head.iter().enumerate() {
        v |= (n as u32) << (24 - 8 * i as u32);
    }
    v |= last as u32;
    // a single small decimal number is just a number, not an address
    if parts.len() == 1 && last < (1 << 24) {
        return None;
    }
    Some((Ipv4Addr::from(v), true))
}

fn is_metadata(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a == Ipv4Addr::new(169, 254, 169, 254)
        || a == Ipv4Addr::new(100, 100, 100, 200)
        || a == Ipv4Addr::new(192, 0, 0, 192)
        || (o[0] == 169 && o[1] == 254 && o[2] == 170 && o[3] == 2)
}

fn is_internal(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
}

/// Maps characters that URL parsers fold to ASCII (IDNA / NFKC): circled and
/// full-width digits and letters, ideographic and full-width dots.
fn fold_lookalikes(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    s.chars()
        .map(|c| {
            let u = c as u32;
            match u {
                0x2460..=0x2468 => char::from(b'1' + (u - 0x2460) as u8),
                0x24ea => '0',
                0x24d0..=0x24e9 => char::from(b'a' + (u - 0x24d0) as u8),
                0x24b6..=0x24cf => char::from(b'a' + (u - 0x24b6) as u8),
                0xff10..=0xff19 => char::from(b'0' + (u - 0xff10) as u8),
                0xff41..=0xff5a => char::from(b'a' + (u - 0xff41) as u8),
                0xff21..=0xff3a => char::from(b'a' + (u - 0xff21) as u8),
                0x3002 | 0xff0e | 0xff61 => '.',
                _ => c,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
