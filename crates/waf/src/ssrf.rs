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
            script: Regex::new(r"\.(php\d?|phtml|txt|sh|pl|py|asp|aspx|jsp|cgi|inc)(\?.*)?$").unwrap(),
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
                    if RFI_PARAMS.contains(&p.to_ascii_lowercase().as_str()) {
                        push("rfi_known_parameter", 7.0);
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
mod tests {
    use super::*;

    fn score(s: &Ssrf, v: &str) -> f64 {
        s.scan(v, None, false).iter().map(|(_, w)| w).sum()
    }

    #[test]
    fn a_hex_part_with_other_characters_is_no_number() {
        // found by fuzzing: the last 8 bytes of `\u{FFFD}aaaaaaa` start inside U+FFFD
        for host in [
            "0x\u{FFFD}aaaaaaa",
            "0xet x\u{FFFD}",
            "0x\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            assert_eq!(parse_ipv4_lenient(host), None, "{host}");
        }
        let s = Ssrf::new();
        assert_eq!(
            score(&s, "ftp://0xet x\u{FFFD}/pl"),
            score(&s, "ftp://example/pl")
        );
        assert_eq!(
            parse_ipv4_lenient("0x7f.1").map(|(a, _)| a),
            Some(Ipv4Addr::new(127, 0, 0, 1))
        );
        assert_eq!(
            parse_ipv4_lenient("0x41414141a9fea9fe").map(|(a, _)| a),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
    }

    #[test]
    fn obfuscated_and_internal_targets_score_high() {
        let s = Ssrf::new();
        for v in [
            "http://2852039166/",
            "http://0xa9.0xfe.0xa9.0xfe/",
            "http://0xa9fea9fe/",
            "http://0x41414141a9fea9fe/",
            "http://0251.0376.0251.0376/",
            "http://169.254.43518/",
            "http://169.16689662/",
            "http://[::ffff:a9fe:a9fe]",
            "http://[0:0:0:0:0:ffff:a9fe:a9fe]",
            "ssh://0177.00.00.01",
            "rtmp://017700000001",
            "http:2852039166",
            "http:/2852039166",
            "http://169。254。169。254/",
            "acap://①②⑦.⓪.⓪.①",
            "irc://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ",
            "http://[::]/",
            "http://[fe80::%zone1]",
            "http://localhost/",
            "http://127.0.0.1:8080/admin",
            "localhost/",
            "host.docker.internal/",
            "kubernetes.default.svc.cluster.local/",
            "lvh.me/",
            "https://metadata.packet.net/userdata",
            "http://192.0.0.192/latest/user-data/",
            "http:127.0.0.1",
            "http://google.com:80 &@google.com:80# @127.88.23.245:22/",
            "http://\\l\\o\\c\\a\\l\\h\\o\\s\\t/",
            "http://66.240.183.75/crash.php",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v, None, false));
        }
        assert!(
            s.scan("https://foo.bar", Some("_conf[path]"), false)
                .iter()
                .any(|(n, _)| *n == "rfi_known_parameter")
        );
    }

    /// An internal address and a port alone, as browsers report where a connection went
    /// (`server_ip` in Network Error Logging and Domain Reliability uploads), counts from
    /// paranoia level 2. With a scheme, a path, a cloud-metadata address or an internal
    /// name it still counts at level 1.
    #[test]
    fn an_internal_address_and_port_alone_counts_at_paranoia_2() {
        let s = Ssrf::new();
        let at = |v: &str, strict| -> f64 { s.scan(v, None, strict).iter().map(|(_, w)| w).sum() };
        for v in [
            "127.0.0.1:8888",
            "10.20.30.40:443",
            "192.168.1.10:8080",
            "172.16.0.5:3128",
        ] {
            assert!(at(v, false) < 7.0, "{v}: {:?}", s.scan(v, None, false));
            assert!(at(v, true) >= 7.0, "{v}: {:?}", s.scan(v, None, true));
        }
        for v in [
            "169.254.169.254:80",
            "100.100.100.200:80",
            "127.0.0.1:6379/",
            "10.0.0.1/admin",
            "127.0.0.1/",
            "http://10.20.30.40:443",
            "gopher://127.0.0.1:6379/_flushall",
            "wss://127.0.0.1:5939/",
            "http://trusted.example@127.0.0.1:8080/",
            "localhost:8080",
            "redis.internal:6379",
        ] {
            assert!(at(v, false) >= 7.0, "{v}: {:?}", s.scan(v, None, false));
        }
        // a public address and port is no target either way
        assert!(at("203.0.113.7:443", true) < 7.0);
    }

    /// A browser's Domain Reliability upload (shape from recorded traffic: the browser went
    /// through a local proxy) passes at paranoia level 1; the same address as a fetch
    /// target with a scheme still blocks.
    #[test]
    fn a_browser_report_of_an_internal_server_ip_passes_at_level_1() {
        use crate::inspect::{HttpRequest, InspectLimits, Inspector};
        let w = Inspector::new();
        let report = br#"{"entries":[{"failure_data":{"custom_error":"net::ERR_CONNECTION_CLOSED"},"http_response_code":200,"network_changed":false,"protocol":"HTTP/1.1","quic_broken":false,"request_age_ms":31250,"request_elapsed_ms":142,"sample_rate":0.05,"server_ip":"127.0.0.1:8888","status":"ok","url":"https://www.example.com/static/app.js","was_proxied":true}],"reporter":"chrome"}"#;
        let fetch = br#"{"webhook":{"url":"http://127.0.0.1:8888/admin"}}"#;
        let score = |body: &[u8], paranoia| {
            w.inspect_with(
                &HttpRequest {
                    path_and_query: "/domainreliability/upload",
                    headers: &[],
                    content_type: Some("application/json; charset=utf-8"),
                    body,
                },
                InspectLimits::default().with_paranoia(paranoia),
            )
            .max_score()
        };
        assert!(score(report, 1) < 7.0);
        assert!(score(report, 2) >= 7.0);
        assert!(score(fetch, 1) >= 7.0);
    }

    #[test]
    fn ordinary_urls_and_text_stay_low() {
        let s = Ssrf::new();
        for v in [
            "https://example.com/page?id=1",
            "http://www.google.com/search?q=rust",
            "note: call me at 12345678",
            "see http://127.0.0.1:7878 in your browser to test the server",
            "mailto:someone@example.com",
            "localhost is where i test",
            "https://8.8.8.8",
            "http://user@example.com/",
            "version 1.2.3.4 released",
            "12345678901",
            "2852039166",
            "0x41414141a9fea9fe",
            "localhost",
            "https://[2001:db8::1]:443/x is documented",
            "buzzbot/1.0 (buzzbot; http://www.buzzstream.com; buzzbot@buzzstream.com)",
            "amibot - http://www.amidalla.de - tech@amidalla.com libwww-perl/5.831",
        ] {
            assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v, None, false));
        }
    }

    /// User parts that make parsers disagree on the host still count; JSON with
    /// `@`-keys around a URL (JSON-LD that pixels send in a form or query value) does not.
    #[test]
    fn parser_confusion_needs_a_host_after_the_user_parts() {
        let s = Ssrf::new();
        let confused = |v: &str| {
            s.scan(&v.to_lowercase(), None, false)
                .iter()
                .any(|(n, _)| *n == "url_parser_confusion")
        };
        for v in [
            "http://trusted.example#@evil.example/",
            "http://trusted.example &@evil.example# @trusted.example/",
            "http://a@trusted.example@evil.example/",
            "http://trusted.example@evil.example#@trusted.example",
            "http://trusted.example\"@127.0.0.1@trusted.example/",
            "http://foo@127.0.0.1:11211@trusted.example/",
            "http://a@b@0x7f.1/",
            "http://a@b@[::1]/",
        ] {
            assert!(confused(v), "{v}: {:?}", s.scan(v, None, false));
        }
        // the user part alone is no confusion; the host it hides is classified
        for v in [
            "http://trusted.example@127.0.0.1/",
            "http://trusted.example\"@127.0.0.1/",
            "http://a\"b@169.254.169.254/latest/meta-data/",
        ] {
            assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v, None, false));
        }
        // JSON-LD shapes from recorded pixel traffic (sites anonymised)
        for v in [
            r#"[{"@context":"http://schema.org","@type":"Product","offers":{"priceCurrency":"USD","price":"19.99","@type":"Offer"}}]"#,
            r#"[{"extractorID":"3","jsonLD":{"@context":"http://schema.org","@type":"Product","offers":{"@type":"Offer"}}}]"#,
            r#"[{"@context":"https://schema.org","@graph":[{"@type":"WebSite","@id":"https://shop.example/#website","url":"https://shop.example/"}]}]"#,
            r#"[{"@context":"https://schema.org","@type":"BreadcrumbList","itemListElement":[{"@type":"ListItem","position":1,"item":"https://shop.example/"}]}]"#,
            r#"{"@context":"http://schema.org","@type":"Organization","email":"info@shop.example"}"#,
            r#"{"@context":"http://schema.org","@type":"Organization","sameAs":"https://social.example/@shop"}"#,
            r#"{'@context':'http://schema.org','@type':'Person'}"#,
        ] {
            assert!(!confused(v), "{v}: {:?}", s.scan(v, None, false));
            assert!(score(&s, &v.to_lowercase()) < 7.0, "{v}");
        }
    }

    /// The same JSON-LD in a form body, as a pixel posts it, passes the whole inspector.
    #[test]
    fn json_ld_in_a_form_value_passes() {
        use crate::inspect::{HttpRequest, Inspector};
        let w = Inspector::new();
        let body = "id=123456789&ev=PageView&cd[JSON-LD]=%5B%7B%22%40context%22%3A%22https%3A%2F%2Fschema.org%22%2C%22%40type%22%3A%22BreadcrumbList%22%2C%22itemListElement%22%3A%5B%7B%22%40type%22%3A%22ListItem%22%2C%22position%22%3A1%2C%22name%22%3A%22Home%22%2C%22item%22%3A%22https%3A%2F%2Fshop.example%2F%22%7D%5D%7D%5D";
        let inspection = w.inspect(&HttpRequest {
            path_and_query: "/tr/",
            headers: &[],
            content_type: Some("application/x-www-form-urlencoded"),
            body: body.as_bytes(),
        });
        assert!(inspection.max_score() < 7.0, "{:?}", inspection.findings);
    }
}
