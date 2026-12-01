//! Line breaks inside a value that start protocol lines.
//!
//! - **HTTP response splitting / header injection** (`crlf_injection`): a value that ends
//!   up in a response header (a redirect target, a cookie value, a file name) followed by
//!   CR / LF and a header or a status line of the attacker's (`/x%0d%0aSet-Cookie:a=1`).
//! - **Mail command injection** (`mail_injection`): a value that ends up in an SMTP, IMAP
//!   or POP3 conversation, or in a mail header, followed by CR / LF and commands
//!   (`RCPT TO:<…>`, `A1 FETCH 1:*`) or headers (`Bcc: …`).
//!
//! Both are lines appended to a value that the protocol reads as one line. Free text (a
//! message, an address block) has line breaks of its own, and people paste headers and
//! e-mails into it, so a protocol line alone isn't enough there. What decides is what
//! the break follows and what follows it:
//! - the **first line is a single token or empty**: what a one-line value with lines
//!   appended looks like (`/home`, `bob@example.com`, nothing). A message starts with
//!   words ("Hi Anna,"), a pasted header block with `Name: value`;
//! - **every following line is a protocol line**: what an injection appends. A message,
//!   a forwarded e-mail or a bug report has prose lines.
//!
//! Lines are recognised by their protocol grammar, not by a word: `Location:` must be
//! followed by a URL or a path, `RCPT TO:` by an address, an IMAP command by a tag and the
//! command's arguments. A line break is CR, LF or a character that a server writing
//! headers as Latin-1 truncates to one (U+560A `嘊`, U+560D `嘍`: the low byte is LF / CR).

use regex::{Regex, RegexSet};

use crate::indicators::AttackClass::{self, CrlfInjection, MailInjection};

/// Lines examined after the first one; a longer value is a document, not an injection.
const MAX_LINES: usize = 64;

/// Longer lines are never protocol lines (and aren't matched, so the work stays small).
const MAX_LINE: usize = 512;

// Indexes into `Crlf::lines`.
/// Headers only a server sends, a status line, a request line.
const HTTP_SERVER: usize = 0;
/// Headers a person may also write: each with a value of the header's own form.
const HTTP_HEADER: usize = 1;
/// Mail headers that carry an address, and MIME headers.
const MAIL_HEADER: usize = 2;
/// SMTP commands with their arguments (an address, a host, a mechanism).
const SMTP: usize = 3;
/// Bare SMTP / POP3 words that are also English (`quit`, `data`, `help`).
const BARE: usize = 4;
/// A mail `Subject:` line: a protocol line, but no evidence on its own.
const SUBJECT: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Line {
    Empty,
    HttpServer,
    HttpHeader,
    MailHeader {
        bcc: bool,
    },
    Subject,
    /// A command whose syntax only a protocol uses.
    Command,
    /// A command that is also a word or a numbered list item (`quit`, `1 select inbox`).
    WeakCommand,
    /// `DATA`: the lines after it are the message, until a line with a single `.`.
    Data,
    Other,
}

pub(crate) struct Crlf {
    lines: RegexSet,
    imap: Regex,
    address: Regex,
}

impl Crlf {
    pub(crate) fn new() -> Self {
        let lines = RegexSet::new([
            // HTTP_SERVER
            r"^(?:set-cookie2?\s*:\s*[^\s=;,]+\s*=|content-length\s*:\s*\d+\s*$|transfer-encoding\s*:\s*(?:chunked|identity|gzip|deflate|compress)(?-u:\b)|x-xss-protection\s*:\s*[01]|content-security-policy(?:-report-only)?\s*:|access-control-allow-(?:origin|credentials|headers|methods)\s*:|strict-transport-security\s*:\s*max-age|x-frame-options\s*:\s*(?:deny|sameorigin|allow-from)|x-content-type-options\s*:\s*nosniff|http/\d(?:\.\d)?\s+[1-5]\d\d(?-u:\b)|(?:get|post|put|patch|delete|head|options|connect|trace)\s+\S+\s+http/\d(?:\.\d)?$)",
            // HTTP_HEADER
            r"^(?:location\s*:\s*(?:(?:[a-z][a-z0-9+.-]*:)?//|/)\S*$|refresh\s*:\s*\d+\s*[;,]\s*url\s*=|content-type\s*:\s*[a-z]+/[a-z0-9.+-]+\s*(?:;|$)|content-disposition\s*:\s*(?:attachment|inline)(?-u:\b)|link\s*:\s*<|cache-control\s*:\s*(?:no-cache|no-store|max-age|public|private)(?-u:\b)|x-forwarded-(?:for|host|proto)\s*:|host\s*:\s*[a-z0-9.-]+(?::\d+)?$|connection\s*:\s*(?:close|keep-alive|upgrade)$|cookie\s*:\s*[^\s=;]+=)",
            // MAIL_HEADER
            r"^(?:(?:bcc|cc|to|from|reply-to|sender|return-path|disposition-notification-to)\s*:[^@]*[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|mime-version\s*:\s*1\.0|content-transfer-encoding\s*:\s*(?:7bit|8bit|binary|base64|quoted-printable)\s*$)",
            // SMTP
            r"^(?:mail\s+from\s*:\s*(?:<[^>]*>|[a-z0-9._%+-]+@\S+)|rcpt\s+to\s*:\s*(?:<[^>]*>|[a-z0-9._%+-]+@\S+)|(?:helo|ehlo)\s+(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+|\[[0-9a-f.:]+\])\s*$|auth\s+(?:plain|login|cram-md5|digest-md5|xoauth2|oauthbearer|ntlm|gssapi)(?-u:\b)|starttls\s*$|bdat\s+\d+(?:\s+last)?\s*$|(?:vrfy|expn)\s+\S+\s*$)",
            // BARE
            r"^(?:quit|rset|noop|help|stat|uidl|capa|stls|\.|(?:list|retr|dele)(?:\s+\d+)?|top\s+\d+\s+\d+|(?:user|pass|apop)\s+\S+)\s*$",
            // SUBJECT
            r"^subject\s*:",
        ])
        .expect("CRLF line patterns compile");
        // An IMAP command: a tag, the command and its arguments in the command's grammar.
        let imap = Regex::new(concat!(
            r#"^([a-z0-9]{1,16})\s+(?:"#,
            r#"(capability|noop|logout|starttls|unselect|expunge|idle|namespace|check|close)"#,
            r#"|(login)\s+\S+\s+\S+"#,
            r#"|(authenticate)\s+[a-z0-9-]+(?:\s+\S+)?"#,
            r#"|(examine|subscribe|unsubscribe|getquotaroot|getacl|myrights|select|create|delete)\s+(?:"[^"]*"|[^\s"]+)"#,
            r#"|(rename|lsub|list)\s+(?:"[^"]*"|[^\s"]+)\s+(?:"[^"]*"|[^\s"]+)"#,
            r#"|(status)\s+(?:"[^"]*"|[^\s"]+)\s+\([a-z\s-]+\)"#,
            r#"|(?:uid\s+)?(fetch|store|copy|move)\s+[\d*:,]+(?:\s+.*)?"#,
            r#"|(?:uid\s+)?(search)\s+.+"#,
            r#"|(append)\s+(?:"[^"]*"|[^\s"]+)\s+.*\{\d+\+?\}"#,
            r#")\s*$"#,
        ))
        .expect("IMAP pattern compiles");
        Self {
            lines,
            imap,
            address: Regex::new(r"^<?[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}>?$")
                .unwrap(),
        }
    }

    fn classify(&self, line: &str) -> Line {
        let line = line.trim_matches([' ', '\t']);
        if line.is_empty() {
            return Line::Empty;
        }
        if line.len() > MAX_LINE {
            return Line::Other;
        }
        if line == "data" {
            return Line::Data;
        }
        let hits = self.lines.matches(line);
        if hits.matched(HTTP_SERVER) {
            return Line::HttpServer;
        }
        if hits.matched(HTTP_HEADER) {
            return Line::HttpHeader;
        }
        if hits.matched(MAIL_HEADER) {
            return Line::MailHeader {
                bcc: line.starts_with("bcc"),
            };
        }
        if hits.matched(SMTP) {
            return Line::Command;
        }
        if let Some(c) = self.imap.captures(line) {
            let tag = &c[1];
            let command = (2..c.len())
                .find_map(|i| c.get(i))
                .map_or("", |m| m.as_str());
            // `a001`, `v100`: a tag of letters and digits, as clients make them. A tag of
            // digits alone is a numbered list ("2 logout"), and some commands are words
            // people write in lists ("b2 check", "a1 select inbox").
            let tag_like = tag.bytes().any(|b| b.is_ascii_digit())
                && tag.bytes().any(|b| b.is_ascii_alphabetic());
            let word = matches!(
                command,
                "check"
                    | "close"
                    | "select"
                    | "create"
                    | "delete"
                    | "list"
                    | "search"
                    | "copy"
                    | "move"
            );
            return if tag_like && !word {
                Line::Command
            } else {
                Line::WeakCommand
            };
        }
        if hits.matched(BARE) {
            return Line::WeakCommand;
        }
        if hits.matched(SUBJECT) {
            return Line::Subject;
        }
        Line::Other
    }

    /// Indicators for one value (decoded, case and line breaks kept) at `location`.
    /// `base64`: `value` is a base64 decoding of what was received, not the value itself.
    pub(crate) fn scan(
        &self,
        location: &str,
        value: &str,
        base64: bool,
    ) -> Vec<(AttackClass, &'static str, f64)> {
        let low_byte_break = |c: char| {
            let c = c as u32;
            c > 0xff && matches!(c & 0xff, 0x0a | 0x0d)
        };
        let folded = !value.is_ascii() && value.chars().any(low_byte_break);
        if !folded && !value.contains(['\r', '\n']) {
            return Vec::new();
        }
        let mut text: String = value
            .chars()
            .map(|c| if low_byte_break(c) { '\n' } else { c })
            .collect::<String>()
            .to_lowercase();
        if text.contains('\r') {
            text = text.replace("\r\n", "\n").replace('\r', "\n");
        }
        // Values whose lines can be free text: bodies and JSON strings (not names or
        // keys). The path, query values, cookies and headers are one line.
        let free_text = location == "body"
            || location.starts_with("body:")
            || (location.starts_with("json") && !location.ends_with("-key"));
        let mut lines = text.split('\n');
        let first = lines.next().unwrap_or("").trim_matches([' ', '\t']);
        // in the path, the value is the segment the break is in (`/mail/%0d%0aQUIT`)
        let segment = match location {
            "path" => first.rsplit('/').next().unwrap_or(""),
            _ => first,
        };
        let empty_first = segment.is_empty();
        // in free text, `Response:` or `Event:` on a line of its own is a heading, and
        // `Hi,` or `Thanks!` a greeting: a message, not a value with lines appended
        let prose_first = free_text && first.ends_with([':', ',', '.', '!', '?']);
        let token_first = !(prose_first || first.chars().any(char::is_whitespace));
        let url_first = empty_first
            || (token_first
                && (first.starts_with('/')
                    || first.starts_with("http://")
                    || first.starts_with("https://")));
        let address_first = self.address.is_match(first);

        let (mut http_server, mut http_header, mut mail_header, mut bcc) = (0, 0, 0, false);
        let (mut commands, mut weak, mut other) = (0, 0, 0);
        let mut in_data = false;
        for line in lines.take(MAX_LINES) {
            if in_data {
                // the message itself, until the line with a single dot
                in_data = line.trim() != ".";
                continue;
            }
            match self.classify(line) {
                Line::HttpServer => http_server += 1,
                Line::HttpHeader => http_header += 1,
                Line::MailHeader { bcc: b } => {
                    mail_header += 1;
                    bcc |= b;
                }
                Line::Command => commands += 1,
                Line::WeakCommand => weak += 1,
                Line::Data => {
                    weak += 1;
                    in_data = true;
                }
                Line::Subject | Line::Empty => {}
                Line::Other => other += 1,
            }
        }
        let pure = other == 0;

        let mut out = Vec::new();
        // HTTP: a header of the attacker's in the response
        let mut crlf: f64 = 0.0;
        if http_server > 0 {
            crlf = match (free_text, token_first) {
                (_, true) => 8.0,
                // words before the break: a pasted note; logged in a one-line value
                (false, false) => 6.0,
                (true, false) => 3.0,
            };
        }
        if http_header > 0 {
            crlf = crlf.max(match (free_text, token_first) {
                (false, true) => 8.0,
                (false, false) => 5.0,
                (true, _) if url_first => 8.0,
                (true, _) => 0.0,
            });
        }
        if crlf >= 7.0 {
            out.push((CrlfInjection, "crlf_header_injection", crlf));
        } else if crlf > 0.0 {
            out.push((CrlfInjection, "crlf_header_line", crlf));
        }
        // no client puts a line break in a URL path
        if location == "path" && !base64 {
            out.push((CrlfInjection, "crlf_in_path", 4.0));
        }

        // Mail: commands appended to a value the server reads as one command line
        let command = if commands >= 2 || (commands >= 1 && weak >= 1) {
            8.0
        } else if commands == 1 {
            if pure { 8.0 } else { 4.0 }
        } else if weak >= 1 && empty_first && pure {
            7.0
        } else {
            0.0
        };
        if command >= 7.0 {
            out.push((MailInjection, "mail_command_injection", command));
        } else if command > 0.0 {
            out.push((MailInjection, "mail_command_line", command));
        }
        // ... or headers appended to a header value (a subject, an address)
        if mail_header > 0 {
            let header = if (bcc && pure)
                || (token_first && pure && (empty_first || address_first || !free_text))
            {
                8.0
            } else if token_first {
                4.0
            } else {
                0.0
            };
            if header >= 7.0 {
                out.push((MailInjection, "mail_header_injection", header));
            } else if header > 0.0 {
                out.push((MailInjection, "mail_header_line", header));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The total per class, as the inspector adds them.
    fn score(c: &Crlf, location: &str, v: &str) -> (f64, f64) {
        let found = c.scan(location, v, false);
        let sum = |class| {
            found
                .iter()
                .filter(|(c, _, _)| *c == class)
                .map(|(_, _, w)| w)
                .sum::<f64>()
        };
        (sum(CrlfInjection), sum(MailInjection))
    }

    #[test]
    fn response_splitting_scores_high() {
        let c = Crlf::new();
        for (loc, v) in [
            ("path", "/\r\nSet-Cookie: session=attacker"),
            ("path", "/x\n\rSet-Cookie:a=1"),
            ("path", "/\u{560d}\u{560a}Set-Cookie: a=1"),
            ("path", "/%\n\nset-cookie:a=b"),
            ("query:next", "/home\r\nLocation: https://evil.example/"),
            (
                "query:next",
                "https://shop.example/\r\nRefresh: 0; url=https://evil.example/",
            ),
            (
                "query:lang",
                "en\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK",
            ),
            ("cookie:pref", "dark\r\nX-XSS-Protection: 0"),
            ("query:q", "a\r\nTransfer-Encoding: chunked"),
            ("json.redirect", "/account\nLocation: //evil.example"),
            ("body:url", "\r\nContent-Type: text/html\r\n\r\n<h1>x</h1>"),
            ("header:referer", "x\r\nGET /admin HTTP/1.1"),
            ("path", "/my file\r\nSet-Cookie: a=1"),
        ] {
            let (crlf, _) = score(&c, loc, v);
            assert!(crlf >= 7.0, "{loc} {v:?}: {crlf}");
        }
        // words before the break in a one-line value: logged, not blocked
        let (crlf, _) = score(&c, "query:q", "a b\r\nTransfer-Encoding: chunked");
        assert!((4.0..7.0).contains(&crlf), "{crlf}");
    }

    #[test]
    fn mail_injection_scores_high() {
        let c = Crlf::new();
        for (loc, v) in [
            ("query:to", "\r\nRCPT TO:<victim@example.com>\r\n"),
            ("body:email", "bob@example.com\r\nRCPT TO: spam@example.net"),
            ("query:mailbox", "INBOX\r\nA002 FETCH 1:* (BODY[])"),
            ("json.folder", "\r\na1 CAPABILITY\r\na2 LOGOUT"),
            ("body:x", "\r\nQUIT\r\n"),
            ("path", "/mail/\r\nQUIT\r\n"),
            (
                "body:from",
                "a@example.com\r\nMAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.net>\r\nDATA\r\nSpam, spam.\r\n.\r\nQUIT",
            ),
            ("body:subject", "Hello\nBcc: list@example.net"),
            (
                "body:subject",
                "Hello there\r\nBcc: a@example.net, b@example.net",
            ),
            (
                "query:email",
                "victim@example.com%0ACc:spam@example.net"
                    .replace("%0A", "\n")
                    .as_str(),
            ),
            (
                "body:email",
                "victim@example.com\nTo: x@example.net\nSubject: win",
            ),
            (
                "query:name",
                "Bob\r\nContent-Type: text/html\r\nMIME-Version: 1.0",
            ),
        ] {
            let (crlf, mail) = score(&c, loc, v);
            assert!(mail >= 7.0 || crlf >= 7.0, "{loc} {v:?}: {mail}");
        }
    }

    #[test]
    fn messages_lists_and_pasted_headers_stay_low() {
        let c = Crlf::new();
        for (loc, v) in [
            // an e-mail body
            (
                "body:message",
                "Hi Anna,\r\n\r\nThanks for the data. Please send the list to bob@example.com.\r\nTo: the team\r\nFrom: Bob\r\n\r\nBest regards,\r\nBob",
            ),
            // a forwarded e-mail pasted into a support form
            (
                "json.message",
                "Please see below.\n---------- Forwarded message ---------\nFrom: Alice <alice@example.com>\nDate: Mon, 1 Dec 2026 10:00\nSubject: Re: invoice\nTo: Bob <bob@example.com>\nCc: carol@example.com\n\nHello Bob, the invoice is attached.",
            ),
            (
                "body:message",
                "From: Alice <alice@example.com>\nTo: Bob <bob@example.com>\n\nHi",
            ),
            // a bug report with response headers
            (
                "body:report",
                "The response headers were:\nHTTP/1.1 302 Found\nLocation: /login\nSet-Cookie: sid=1; Path=/",
            ),
            ("json.notes", "Response:\n\nHTTP/1.1 200 OK"),
            // an event description, an address, a list of keywords
            (
                "body:details",
                "Event:\nLocation: https://maps.example.com/x\nTime: 5 pm",
            ),
            ("body:details", "Event:\nLocation: Main hall\nDate: Friday"),
            ("body:address", "Bob Smith\n12 High Street\nLondon"),
            ("body:keywords", "STOP\nQUIT\nHELP\nEND"),
            ("body:keywords", "Keywords:\nhelp\nquit\nlist"),
            (
                "body:steps",
                "Steps:\n1 Login with password\n2 Select inbox\n3 Logout",
            ),
            ("body:seats", "Seats:\nB2 check\nA1 close"),
            ("body:note", "Hello,\nQuit smoking!\nData: attached"),
            (
                "body:note",
                "Hi,\nCC: boss@example.com\nplease keep him informed",
            ),
            // a greeting, then pasted response lines (a support form of a developer tool)
            ("json.message", "Hi,\nHTTP/1.1 500 Internal Server Error"),
            ("body:message", "Thanks!\r\nSet-Cookie: sid=1; Path=/"),
            ("query:q", "line one\nline two"),
            ("query:address", "Main St 1\nBerlin"),
            ("body:code", "fn main() {\n    println!(\"hi\");\n}"),
            (
                "body:pem",
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            ),
            // Czech text: `č` is U+010D, its low byte is CR
            ("body:text", "Kočka\nSet-Cookie"),
            ("query:q", "no line breaks at all: Set-Cookie: a=1"),
        ] {
            let (crlf, mail) = score(&c, loc, v);
            assert!(crlf < 7.0 && mail < 7.0, "{loc} {v:?}: {crlf} {mail}");
        }
    }

    #[test]
    fn lines_are_recognised_by_their_grammar() {
        let c = Crlf::new();
        assert_eq!(
            c.classify("Set-Cookie: a=1".to_lowercase().as_str()),
            Line::HttpServer
        );
        assert_eq!(c.classify("location: /x"), Line::HttpHeader);
        assert_eq!(c.classify("location: berlin"), Line::Other);
        assert_eq!(c.classify("a1 fetch 1:* (flags)"), Line::Command);
        assert_eq!(c.classify("1 fetch 3"), Line::WeakCommand);
        assert_eq!(c.classify("a1 fetch the ball"), Line::Other);
        assert_eq!(c.classify("rcpt to:<a@b.example>"), Line::Command);
        assert_eq!(c.classify("rcpt to: the team"), Line::Other);
        assert_eq!(
            c.classify("bcc: x@y.example"),
            Line::MailHeader { bcc: true }
        );
        assert_eq!(c.classify("quit"), Line::WeakCommand);
        assert_eq!(c.classify("quit smoking"), Line::Other);
    }
}
