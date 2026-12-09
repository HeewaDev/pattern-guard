//! Uploaded files: the name a server stores, the upload indicators of a file name, and
//! whether content is binary or hides server code.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

/// The file name a server is likely to store: lowercase, backslash escapes and
/// spaces around dots removed (`photo. php`, `1.j\s\p`), trailing dots, spaces and
/// slashes dropped (`shell.php/`, `shell.php.`), directory part removed.
pub(crate) fn normalize_filename(name: &str) -> String {
    let lower = name.to_ascii_lowercase().replace('\\', "");
    let mut out = String::with_capacity(lower.len());
    for (k, part) in lower.split('.').enumerate() {
        if k > 0 {
            out.push('.');
        }
        out.push_str(part.trim());
    }
    let out = out.trim_end_matches(['.', ' ', '/']);
    out.rsplit('/').next().unwrap_or(out).to_string()
}

/// Upload indicators for a file name.
pub(crate) fn filename_indicators(name: &str) -> Vec<(&'static str, f64)> {
    let mut out = Vec::new();
    let lower = name.to_ascii_lowercase();
    if lower.contains('\0') || lower.contains("%00") {
        out.push(("upload_null_byte", 8.0));
    }
    if lower.contains("../") || lower.contains("..\\") {
        out.push(("upload_path_traversal", 7.0));
    }
    if lower.starts_with('/') || lower.get(1..3) == Some(":\\") {
        out.push(("upload_absolute_path", 5.0));
    }
    let base = normalize_filename(&lower);
    let base = base.as_str();
    // PHP session files (sess_<id>) written to the session directory = code execution
    if base.starts_with("sess_") && base.len() >= 15 {
        out.push(("upload_php_session_file", 7.0));
    }
    if matches!(base, ".htaccess" | ".user.ini" | "web.config" | ".htpasswd") {
        out.push(("upload_server_config", 8.0));
    }
    let exts: Vec<&str> = base.split('.').skip(1).collect();
    let server_exec = |e: &str| {
        // php, php3 … php8 (not `phpinfo`, a name)
        e.strip_prefix("php")
            .is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit()))
            || matches!(
                e,
                "phtml"
                    | "phar"
                    | "pht"
                    | "phps"
                    | "asp"
                    | "aspx"
                    | "ascx"
                    | "ashx"
                    | "asmx"
                    | "asa"
                    | "cer"
                    | "jsp"
                    | "jspx"
                    | "jsw"
                    | "jsv"
                    | "jspf"
                    | "cgi"
                    | "shtml"
                    | "stm"
                    | "shtm"
            )
    };
    if let Some(last) = exts.last() {
        if server_exec(last) {
            out.push(("upload_server_script", 7.0));
        } else if matches!(
            *last,
            "py" | "pl" | "sh" | "rb" | "exe" | "dll" | "bat" | "ps1"
        ) {
            out.push(("upload_executable", 4.0));
        }
    }
    // shell.php.jpg: some servers execute by the first known extension
    if exts.len() >= 2 && exts[..exts.len() - 1].iter().any(|e| server_exec(e)) {
        out.push(("upload_double_extension", 6.0));
    }
    out
}

/// Whether file content is binary (images, archives): those are not text-inspected.
/// Text with a stray NUL or control byte is still text (one NUL at the start of a file
/// used to switch its inspection off); binary formats have many of them, or are not
/// UTF-8 at all.
pub(crate) fn is_binary(content: &[u8]) -> bool {
    let sample = &content[..content.len().min(4096)];
    // (a character cut at the end of the sample is still text)
    let utf8 = std::str::from_utf8(sample).map_or_else(|e| e.error_len().is_none(), |_| true);
    if utf8 {
        let controls = sample
            .iter()
            .filter(|&&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c)) || b == 0x7f)
            .count();
        return controls * 10 > sample.len();
    }
    let printable = sample
        .iter()
        .filter(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        .count();
    printable * 10 < sample.len() * 7
}

/// Server-side code hidden in an uploaded file, e.g. PHP in an image (polyglot).
pub(crate) fn embedded_code(content: &[u8]) -> Option<&'static str> {
    let markers: [(&[u8], &str); 4] = [
        (b"<?php", "upload_embedded_php"),
        (b"<?=", "upload_embedded_php"),
        (b"<%@", "upload_embedded_server_code"),
        (b"<%=", "upload_embedded_server_code"),
    ];
    // the whole file, which can be megabytes: one case-insensitive pass, no copy
    static MARKERS: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = MARKERS.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(markers.iter().map(|(m, _)| m))
            .expect("upload markers compile")
    });
    ac.find(content).map(|m| markers[m.pattern().as_usize()].1)
}
