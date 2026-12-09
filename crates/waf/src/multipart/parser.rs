//! The delimiter lines of a multipart body (RFC 2046), and its parts read one at a time.

use aho_corasick::AhoCorasick;

use super::head::{ALLOWED_CHARSETS, is_token_byte, param, params, split_head};
use super::{MAX_CHARSET_FIELD, MAX_FIELDS, MAX_PARTS, Part, Parts};

/// The body's parts, or `None` when it has no delimiter at all (not multipart).
pub(crate) fn parse<'a>(body: &'a [u8], boundary: &str) -> Option<Parts<'a>> {
    let delim = format!("--{boundary}");
    // the body can be megabytes (file uploads): find the delimiter with a substring
    // searcher, not byte by byte
    let delims = AhoCorasick::new([delim.as_bytes()]).ok()?;
    let mut parts = Parts {
        body,
        delim_len: delim.len(),
        delims,
        next: None,
        parsed: 0,
        fields: 0,
        anomalies: Vec::new(),
        truncated: false,
        headers_cut: false,
        crlf: false,
    };
    parts.next = match parts.find_delim(0)? {
        (_, Delim::Part(start)) => {
            parts.crlf = start >= 2 && &body[start - 2..start] == b"\r\n";
            Some(start)
        }
        (at, Delim::Close) => parts.after_close(at),
    };
    Some(parts)
}

/// A delimiter line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delim {
    /// `--boundary`, transport padding and a line break: a part starts at this offset.
    Part(usize),
    /// `--boundary--`, or `--boundary` at the very end of the body.
    Close,
}

impl Parts<'_> {
    /// The first delimiter line at or after `from` (its offset and kind), per RFC 2046:
    /// `--boundary` at the start of the body or of a line, followed by `--` (the closing
    /// delimiter) or by transport padding (spaces, tabs) and a line break. `--boundary`
    /// in the middle of a line, or followed by anything else (`--boundaryx`), is content:
    /// Go, Werkzeug and busboy read it so, and PHP starts no part there either. (It used
    /// to end the part, so `x--boundary--` in a value hid the parts after it, and
    /// `\r\n--boundaryx\r\nx: <payload>` in a value read as a header block.)
    fn find_delim(&self, mut from: usize) -> Option<(usize, Delim)> {
        let b = self.body;
        loop {
            let at = self.delims.find(&b[from..])?.start() + from;
            from = at + 1;
            if at > 0 && b[at - 1] != b'\n' {
                continue;
            }
            let after = &b[at + self.delim_len..];
            if after.starts_with(b"--") || after.is_empty() {
                return Some((at, Delim::Close));
            }
            let pad = after
                .iter()
                .take_while(|&&c| c == b' ' || c == b'\t')
                .count();
            let start = at + self.delim_len + pad;
            match &after[pad..] {
                [] => return Some((at, Delim::Close)),
                [b'\r', b'\n', ..] => return Some((at, Delim::Part(start + 2))),
                [b'\n', ..] => return Some((at, Delim::Part(start + 1))),
                _ => {}
            }
        }
    }

    /// Where a part after the closing delimiter at `at` starts, if one does. RFC 2046
    /// calls what follows the closing delimiter an epilogue, and Go, Werkzeug and busboy
    /// ignore it, but PHP only looks for the next `--boundary` line and parses the parts
    /// after it: they are inspected too, and flagged as an anomaly.
    fn after_close(&mut self, at: usize) -> Option<usize> {
        let mut from = (at + self.delim_len + 2).min(self.body.len());
        loop {
            let (at, delim) = self.find_delim(from)?;
            self.check_line_ending(at);
            match delim {
                Delim::Part(start) => {
                    self.anomaly("multipart_part_after_close", 5.0);
                    return Some(start);
                }
                Delim::Close => from = (at + self.delim_len + 2).min(self.body.len()),
            }
        }
    }

    /// Records a delimiter line at `at` that a bare LF precedes in a body whose lines end in
    /// CRLF. Parsers disagree on it: PHP and this parser start a part there, Go's
    /// `mime/multipart` reads it as content. Either way one of them sees a part, or a
    /// header block, that the other reads as a value or as file content, which is how a
    /// payload is hidden; no client mixes line endings, and the boundary is random, so it
    /// is an evasion (7).
    fn check_line_ending(&mut self, at: usize) {
        if self.crlf && at > 0 && !(at >= 2 && self.body[at - 2] == b'\r') {
            self.anomaly("multipart_bare_lf_delimiter", 7.0);
        }
    }

    fn anomaly(&mut self, name: &'static str, w: f64) {
        if !self.anomalies.iter().any(|(n, _)| *n == name) {
            self.anomalies.push((name, w));
        }
    }
}

impl<'a> Iterator for Parts<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        let start = self.next.take()?;
        if self.parsed >= MAX_PARTS {
            // parts past the cap would go to the application uninspected
            self.truncated = true;
            return None;
        }
        let end = self.find_delim(start);
        if let Some((at, _)) = end {
            self.check_line_ending(at);
        }
        let raw = &self.body[start..end.map_or(self.body.len(), |(at, _)| at)];
        // strip the line break that belongs to the next delimiter
        let raw = raw
            .strip_suffix(b"\r\n")
            .or_else(|| raw.strip_suffix(b"\n"))
            .unwrap_or(raw);
        let (head, content, cut) = split_head(raw);
        if cut {
            self.headers_cut = true;
            self.anomaly("multipart_header_too_large", 5.0);
        }
        let mut part = Part {
            name: String::new(),
            filename: None,
            alt_filename: None,
            content_type: None,
            body: content,
        };
        let mut dispositions = 0;
        for line in head.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                // a header line without a colon: malformed, but also what a part
                // without headers looks like
                self.anomaly("multipart_header_malformed", 4.0);
                continue;
            };
            let (hname, hval) = (&line[..colon], &line[colon + 1..]);
            // header names are RFC 7230 tokens: no controls, spaces or separators
            if hname.is_empty() || !hname.iter().all(|&b| is_token_byte(b)) {
                self.anomaly("multipart_header_invalid", 7.0);
            }
            let hname = String::from_utf8_lossy(hname).trim().to_ascii_lowercase();
            let hval = String::from_utf8_lossy(hval);
            let hval = hval.trim();
            match hname.as_str() {
                "content-disposition" => {
                    dispositions += 1;
                    let (ps, confusing) = params(hval);
                    if confusing {
                        self.anomaly("multipart_parameter_evasion", 7.0);
                    }
                    if let Some(n) = param(&ps, "name") {
                        part.name = n;
                    }
                    let star = param(&ps, "filename*");
                    let plain = param(&ps, "filename");
                    if let (Some(s), Some(p)) = (&star, &plain) {
                        if s != p {
                            part.alt_filename = Some(p.clone());
                        }
                    }
                    if let Some(f) = star.or(plain) {
                        part.filename = Some(f);
                    }
                }
                "content-type" => {
                    if let Some(cs) = param(&params(hval).0, "charset") {
                        let cs = cs.to_ascii_lowercase();
                        if !ALLOWED_CHARSETS.contains(&cs.as_str()) {
                            self.anomaly("multipart_part_charset", 7.0);
                        }
                    }
                    part.content_type = Some(hval.to_ascii_lowercase());
                }
                // deprecated by RFC 7578; some old HTTP client libraries still send it
                "content-transfer-encoding" => self.anomaly("multipart_transfer_encoding", 4.0),
                _ => {}
            }
        }
        if dispositions > 1 {
            self.anomaly("multipart_duplicate_disposition", 5.0);
        }
        // `_charset_` sets the charset of every other field
        if part.name.eq_ignore_ascii_case("_charset_") {
            let label = content.get(..MAX_CHARSET_FIELD + 1).unwrap_or(content);
            let cs = String::from_utf8_lossy(label).trim().to_ascii_lowercase();
            if !ALLOWED_CHARSETS.contains(&cs.as_str()) {
                self.anomaly("multipart_charset_field", 7.0);
            }
        }
        if !part.is_file() {
            if self.fields >= MAX_FIELDS {
                self.truncated = true;
                return None;
            }
            self.fields += 1;
        }
        self.parsed += 1;
        self.next = match end {
            Some((_, Delim::Part(next))) => Some(next),
            Some((at, Delim::Close)) => self.after_close(at),
            None => None,
        };
        Some(part)
    }
}
