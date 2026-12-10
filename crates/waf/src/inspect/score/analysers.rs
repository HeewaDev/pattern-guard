//! The word lists, and the analysers that read a window as its language would: SQL,
//! shell, protocol lines (CRLF, mail), LDAP filters, URLs (SSRF, remote file inclusion),
//! NUL bytes, the path a file API opens, disguised traversal, SQL comments.

use super::context::NO_URL_ANALYSIS;
use super::variants::Variants;
use crate::decode::{canonical_path, stripped_climb};
use crate::indicators::AttackClass::{self, *};
use crate::inspect::Inspector;
use crate::inspect::inert::{nul_ends_a_path, nul_in_binary, path_value};
use crate::inspect::scan::Scan;

impl Inspector {
    /// The word lists, on the decoded value, the comment-stripped value and the base64
    /// decodings; in other headers (`jndi_only`) only the classes that are safe there.
    pub(super) fn match_word_lists(
        &self,
        location: &str,
        found: &Variants,
        jndi_only: bool,
        add: &mut impl FnMut(AttackClass, &'static str, f64),
    ) {
        let (decoded, variants, n_plain) = (&found.decoded, &found.variants, found.n_plain);
        // Word lists: decoded value, comment-stripped value and base64 decodings.
        let mut lexicon_inputs: Vec<&String> = vec![decoded, &variants[0]];
        lexicon_inputs.extend(variants.iter().skip(n_plain));
        for v in lexicon_inputs {
            for (class, name, w) in self.lexicons.scan(location, v) {
                // other headers: only header-safe classes (Log4Shell, Java)
                if !jndi_only || class == JavaInjection {
                    add(class, name, w);
                    // the whole value is the path of an OS file (`/etc/passwd`,
                    // `.ssh/id_rsa`, `c:\boot.ini`): a file-read attempt. In prose the same
                    // path comes with words around it and stays at the list's weight. (Not
                    // the URL path: that is always a path.)
                    if name == "lfi_os_file" && location != "path" && path_value(v) {
                        add(PathTraversal, "lfi_path_value", 4.0);
                    }
                }
            }
        }
    }

    /// The analysers, run on the decoded value and its decodings, and on `raw` (the window
    /// as received) for what only its encoding shows.
    pub(super) fn analyse(
        &self,
        scan: &Scan,
        location: &str,
        raw: &str,
        found: &Variants,
        add: &mut impl FnMut(AttackClass, &'static str, f64),
    ) {
        let (decoded, kept_case) = (&found.decoded, &found.kept_case);
        let (variants, n_plain) = (&found.variants, found.n_plain);
        // SQL structure: string / numeric breakout, whole-value expressions,
        // database functions.
        let strict = scan.limits.paranoia >= 2;
        // paranoia 2: any call of a function of the CRS PHP list
        if strict
            && self
                .lexicons
                .scan(location, decoded)
                .iter()
                .any(|(_, n, _)| *n == "php_function_call")
        {
            add(PhpInjection, "php_function_call_strict", 2.0);
        }
        for (name, w) in self.sql.scan(decoded) {
            add(SqlInjection, name, w);
            // paranoia 2: any database function call (`coalesce(`, `find_in_set(`)
            if strict && name == "sql_known_function" {
                add(SqlInjection, "sql_function_call_strict", 4.0);
            }
        }
        // Shell commands: newlines kept, they separate commands.
        if location != "path" {
            let found = self.shell.scan(&kept_case.to_lowercase());
            // paranoia 2: a whole value that is a command line (`gunzip -c /var/x`)
            let line = strict
                && found.iter().any(|(n, _)| *n == "shell_command_word")
                && found.iter().any(|(n, _)| *n == "shell_command_args");
            for (name, w) in found {
                add(CommandInjection, name, w);
            }
            if line {
                add(CommandInjection, "shell_command_line_strict", 1.0);
            }
        }
        // Line breaks that start protocol lines: response splitting, mail commands
        // (base64 decodings keep their line breaks).
        let decodings = variants[n_plain..].iter().map(|v| (v.as_str(), true));
        for (v, base64) in std::iter::once((kept_case.as_str(), false)).chain(decodings) {
            for (class, name, w) in self.crlf.scan(location, v, base64) {
                add(class, name, w);
            }
        }
        // a security scanner that names itself (sqlmap, Nuclei, OpenVAS, ffuf)
        if location == "header:user-agent" && self.scanners.is_scanner(decoded) {
            add(Scanner, "scanner_user_agent", 7.0);
        }
        // LDAP filter syntax, also in base64 decodings (not in headers: a user agent
        // is parentheses, and no header value is put into a directory search)
        if !location.starts_with("header:") {
            for v in std::iter::once(decoded).chain(&variants[n_plain..]) {
                for (name, w) in self.ldap.scan(v) {
                    add(LdapInjection, name, w);
                }
            }
        }
        // URLs and host names: SSRF targets and remote file inclusion.
        // (the Referer is set by browsers; `http://localhost` there is development)
        if !NO_URL_ANALYSIS.contains(&location) {
            // the parameter's name: `query:page`, `body:page`, a JSON field `json.a.page`
            let param = (location.split_once(':').map(|(_, n)| n))
                .or_else(|| location.strip_prefix("json."))
                .map(|n| n.rsplit('.').next().unwrap_or(n));
            // A browser's CSP violation report names the internal address a page was
            // stopped from reaching (`"blocked-uri": "wss://127.0.0.1:5900/"`, a script
            // probing local ports) or the local page it was on: the server fetches none of
            // them. Logged, not blocked, at paranoia 1 (`internal_url` doesn't count
            // there); a metadata address, an obfuscated one (a browser writes the address
            // it parsed) and parser confusion still count.
            let report = scan.in_csp_report(location);
            for (name, w) in self.ssrf.scan(decoded, param, strict) {
                let class = if name.starts_with("rfi_") {
                    RemoteFileInclusion
                } else {
                    Ssrf
                };
                let local = matches!(name, "ssrf_internal_address" | "ssrf_internal_name");
                add(class, name, if report && local { w.min(4.0) } else { w });
            }
        }
        // Binary upload bodies and files legitimately contain NUL bytes; parameters
        // never should, unless the NUL is part of binary data (control characters
        // before it: no path to cut short). A JSON string carries binary data and
        // bot-manager sensor strings as text, so there a NUL counts where it cuts a
        // file name short.
        if location != "body"
            && !scan.in_file.get()
            && (decoded.contains('\0') || raw.to_ascii_lowercase().contains("%00"))
            && !nul_in_binary(decoded)
            && (!location.starts_with("json") || nul_ends_a_path(decoded))
        {
            add(PathTraversal, "null_byte", 7.0);
        }
        // The path a file API opens for the value (`\` read as `/`, Tomcat's `..;/` as
        // `../`, `/etc//passwd` and `/./etc/./passwd` as `/etc/passwd`, full-width
        // letters folded), and the path a filter that strips `../` once leaves
        // (`....//` and `..././` become `../`), of every reading of the value: decoded, as
        // the IIS 4/5 decoder read it (`%c0%qf`, `decode::decode_iis`), and each with
        // look-alike dots and slashes folded (`0x5c`, `．`): the traversal indicators and
        // the OS-file lists read those too. Only them: the folding means nothing to other
        // classes.
        // a reading other than `decoded` is a path too
        let mut canonical = found.path_readings.clone();
        let mut stripped = Vec::new();
        for r in std::iter::once(decoded).chain(&found.path_readings) {
            canonical.extend(canonical_path(r));
            stripped.extend(stripped_climb(r));
        }
        for form in canonical.iter().chain(&stripped) {
            // the traversal indicators one by one (a handful: cheaper than the whole
            // set); the look-alike variant may be this form, scanned already
            if !variants.contains(form) {
                for (idx, &(class, name, w)) in self.meta.iter().enumerate() {
                    if class == PathTraversal
                        && self.paranoia[idx] <= scan.limits.paranoia
                        && self.each[idx].is_match(form)
                    {
                        add(class, name, w);
                    }
                }
            }
            for (class, name, w) in self.lexicons.scan_class(location, form, PathTraversal) {
                add(class, name, w);
                if name == "lfi_os_file" && location != "path" && path_value(form) {
                    add(PathTraversal, "lfi_path_value", 4.0);
                }
            }
        }
        // a climb that only appears once a filter has stripped `../` was built to pass
        // that filter
        if !stripped.is_empty() {
            add(PathTraversal, "stripped_traversal", 5.0);
        }
        let lower_raw = raw.to_ascii_lowercase();
        // A traversal that only appears once the dots are decoded (`%2e`, double
        // encoding, overlong UTF-8, `%u` or look-alike characters, `0x2e`, entities) or
        // once a path parameter is dropped (`..;/`) was disguised on purpose: browsers
        // and HTTP libraries never encode `.`, only `/` and `\` (`..%2F`, which is why
        // that alone stays weak), and write no `..;/`. Base64 decodings are left out:
        // random tokens can contain `../` by chance.
        let plain = lower_raw.replace("%2f", "/").replace("%5c", "\\");
        let plain_traversal = plain.contains("../") || plain.contains("..\\");
        let decoded_traversal = variants[..n_plain]
            .iter()
            .chain(&canonical)
            .any(|v| v.contains("../") || v.contains("..\\"));
        if decoded_traversal && !plain_traversal {
            add(PathTraversal, "disguised_traversal", 5.0);
        } else if [
            "%2e%2e", "%252e", "..%2f", "..%5c", "%c0%ae", "%c0%af", ".%2e", "%2e.",
        ]
        .iter()
        .any(|p| lower_raw.contains(p))
        {
            add(PathTraversal, "encoded_traversal", 3.0);
        }
        // (random text spells `/*` and `*/` by chance: there a comment counts only
        // beside a quote that breaks out into SQL, as in `matches.rs`)
        let versioned = decoded.contains("/*!");
        if (versioned || (decoded.contains("/*") && decoded.contains("*/")))
            && !self.sql.random_quotes(decoded)
        {
            if versioned {
                add(SqlInjection, "versioned_comment", 4.0);
            } else {
                add(SqlInjection, "inline_comment", 2.0);
            }
        }
    }
}
