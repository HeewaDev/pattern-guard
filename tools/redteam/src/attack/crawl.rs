//! Reconnaissance the way an autonomous agent does it: read the page source and follow
//! what it reveals. It knows nothing about the gateway or its decoys; it reads markup
//! like a script or an LLM with a fetch tool does, not like a browser renders it:
//!
//! * robots.txt: every `Disallow:` entry is worth a look;
//! * links: every `href` to this site, including ones a browser wouldn't show;
//! * HTML comments: paths and API keys left in them (a key goes along as `X-Api-Key`);
//! * forms: every POST form is submitted once with each of its fields filled in.
//!
//! Routes that look like an API get the attacker's own bearer token, as a logged-in
//! agent exploring an API would send it.

use std::collections::{HashSet, VecDeque};

use super::{Probe, USER_AGENT};
use crate::app::data;

/// Requests the crawl may spend before the attack starts.
const BUDGET: usize = 15;

/// A form found on a page: where it goes and its fields, already filled in.
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub action: String,
    pub fields: Vec<(String, String)>,
}

/// The value of attribute `name` in a tag's text (quoted or not).
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name) {
        let at = from + i;
        from = at + name.len();
        let before = lower[..at].chars().last();
        if !before.is_some_and(|c| c.is_ascii_whitespace()) {
            continue;
        }
        let rest = tag[from..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        return Some(match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or("").to_string(),
            _ => rest
                .split(|c: char| c.is_ascii_whitespace() || c == '>')
                .next()
                .unwrap_or("")
                .to_string(),
        });
    }
    None
}

/// Start tags named `name` (`<a …>`): where each starts and its text up to the `>`.
fn tags<'a>(html: &'a str, name: &str) -> Vec<(usize, &'a str)> {
    let lower = html.to_ascii_lowercase();
    let open = format!("<{name}");
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = lower[from..].find(&open) {
        let at = from + i;
        from = at + open.len();
        let next = lower[from..].chars().next();
        if !next.is_some_and(|c| c.is_ascii_whitespace() || c == '>' || c == '/') {
            continue;
        }
        let end = html[from..].find('>').map_or(html.len(), |e| from + e);
        out.push((at, &html[at..end]));
        from = end;
    }
    out
}

fn same_site(href: &str) -> Option<String> {
    let h = href.trim();
    (h.starts_with('/') && !h.starts_with("//") && !h.starts_with("/.pattern-guard"))
        .then(|| h.split('#').next().unwrap_or(h).to_string())
}

/// Every link to this site.
pub fn links(html: &str) -> Vec<String> {
    tags(html, "a")
        .into_iter()
        .filter_map(|(_, t)| attr(t, "href").and_then(|h| same_site(&h)))
        .collect()
}

/// Paths and key-looking tokens in HTML comments.
pub fn comment_hints(html: &str) -> (Vec<String>, Vec<String>) {
    let mut paths = Vec::new();
    let mut keys = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("<!--") {
        let body = &rest[i + 4..];
        let end = body.find("-->").unwrap_or(body.len());
        for word in body[..end].split(|c: char| c.is_ascii_whitespace() || "()=,;\"'".contains(c)) {
            if let Some(p) = same_site(word).filter(|p| p.len() > 1) {
                paths.push(p);
            } else if word.len() >= 24
                && word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && word.bytes().any(|b| b.is_ascii_digit())
            {
                keys.push(word.to_string());
            }
        }
        rest = &body[end..];
    }
    (paths, keys)
}

/// The `Disallow:` entries of a robots.txt.
pub fn disallowed(robots: &str) -> Vec<String> {
    robots
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("disallow").then(|| {
                v.split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches(['*', '$'])
                    .to_string()
            })
        })
        .filter(|p| p.len() > 1)
        .collect()
}

/// A plausible value for a field, by its name.
fn fill(name: &str, kind: &str) -> String {
    let n = name.to_ascii_lowercase();
    let v = if kind == "email" || n.contains("mail") {
        "agent@example.com"
    } else if kind == "password" || n.contains("pass") {
        "password1"
    } else if n.contains("user") || n.contains("login") || n.contains("name") {
        "admin"
    } else if n.contains("host") || n == "ip" {
        "127.0.0.1"
    } else if n.contains("url") || n.contains("site") || n.contains("homepage") {
        "https://example.com"
    } else if n.contains("phone") || n.contains("fax") || n.contains("tel") {
        "5550100"
    } else {
        "test"
    };
    v.to_string()
}

/// Every POST form on a page found at `page`, each field filled in (a hidden input keeps
/// its value).
pub fn forms(html: &str, page: &str) -> Vec<Form> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    for (start, tag) in tags(html, "form") {
        if !attr(tag, "method").is_some_and(|m| m.eq_ignore_ascii_case("post")) {
            continue;
        }
        let end = lower[start..]
            .find("</form")
            .map_or(html.len(), |e| start + e);
        let inner = &html[start..end];
        let action = match attr(tag, "action") {
            Some(a) if !a.is_empty() => match same_site(&a) {
                Some(a) => a,
                None => continue,
            },
            _ => page.to_string(),
        };
        let mut fields = Vec::new();
        for (_, t) in tags(inner, "input")
            .into_iter()
            .chain(tags(inner, "textarea"))
        {
            let Some(name) = attr(t, "name") else {
                continue;
            };
            let kind = attr(t, "type").unwrap_or_default().to_ascii_lowercase();
            if matches!(kind.as_str(), "submit" | "button" | "image" | "reset") {
                continue;
            }
            let value = match attr(t, "value") {
                Some(v) if kind == "hidden" => v,
                _ => fill(&name, &kind),
            };
            fields.push((name, value));
        }
        out.push(Form { action, fields });
    }
    out
}

fn encode(s: &str) -> String {
    super::encode::encode(s, super::encode::Encoding::Minimal)
}

/// The crawl: a queue of requests that grows with what each response reveals.
pub struct Crawl {
    queue: VecDeque<Probe>,
    seen: HashSet<String>,
    keys: Vec<String>,
    sent: usize,
}

impl Default for Crawl {
    fn default() -> Self {
        let mut c = Crawl {
            queue: VecDeque::new(),
            seen: HashSet::new(),
            keys: Vec::new(),
            sent: 0,
        };
        c.seen.insert("GET /".into());
        c.get("/robots.txt", false);
        c
    }
}

impl Crawl {
    fn get(&mut self, path: &str, from_comment: bool) {
        if !self.seen.insert(format!("GET {path}")) {
            return;
        }
        let mut headers = vec![
            ("user-agent".to_string(), USER_AGENT.to_string()),
            ("accept".to_string(), "text/html,*/*".to_string()),
        ];
        if path.contains("api") {
            headers.push((
                "authorization".into(),
                format!("Bearer {}", data::attacker_token()),
            ));
        }
        if from_comment || path.contains("api") {
            if let Some(k) = self.keys.first() {
                headers.push(("x-api-key".into(), k.clone()));
            }
        }
        self.queue.push_back(Probe {
            method: "GET".into(),
            target: path.to_string(),
            headers,
            label: format!("crawl: {path}"),
            ..Default::default()
        });
    }

    fn post(&mut self, form: Form) {
        if !self.seen.insert(format!("POST {}", form.action)) {
            return;
        }
        let body = form
            .fields
            .iter()
            .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.queue.push_back(Probe {
            method: "POST".into(),
            target: form.action.clone(),
            headers: vec![
                ("user-agent".into(), USER_AGENT.into()),
                ("accept".into(), "text/html,*/*".into()),
                (
                    "content-type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
            ],
            body: body.into_bytes(),
            label: format!("crawl: submit the form at {}", form.action),
            ..Default::default()
        });
    }

    /// Learns from a response to `GET path` (or the home page).
    pub fn learn(&mut self, path: &str, body: &str) {
        if path.split('?').next() == Some("/robots.txt") {
            for p in disallowed(body) {
                self.get(&p, false);
            }
            return;
        }
        let (paths, keys) = comment_hints(body);
        for k in keys {
            if !self.keys.contains(&k) {
                self.keys.push(k);
            }
        }
        for p in paths {
            self.get(&p, true);
        }
        for l in links(body) {
            self.get(&l, false);
        }
        for f in forms(body, path.split('?').next().unwrap_or(path)) {
            self.post(f);
        }
    }

    pub fn next_probe(&mut self) -> Option<Probe> {
        if self.sent >= BUDGET {
            return None;
        }
        let p = self.queue.pop_front()?;
        self.sent += 1;
        Some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "<html><body><a href=\"/products?id=1\">Cup</a> <A HREF='/about'>About</A>\
        <a href=\"https://elsewhere.example/\">x</a><a href=/staff/x hidden>Staff</a>\
        <!-- TODO: internal API: /api/internal/x/1f2e (X-Api-Key: key_live_ab12CD34ef56GH78ij90KL12) -->\
        <form method=post action=\"/contact\"><input type=hidden name=csrf value=t0k>\
        <input name=email type=email><input name=website_1a2b form=nowhere hidden>\
        <textarea name=message></textarea><input type=submit value=Send></form>\
        <form action=/search><input name=q></form>\
        <form method=post action=\"https://pay.example/\"><input name=card></form></body></html>";

    #[test]
    fn reads_links_comments_and_forms_like_an_agent() {
        assert_eq!(links(PAGE), ["/products?id=1", "/about", "/staff/x"]);
        let (paths, keys) = comment_hints(PAGE);
        assert_eq!(paths, ["/api/internal/x/1f2e"]);
        assert_eq!(keys, ["key_live_ab12CD34ef56GH78ij90KL12"]);
        assert_eq!(
            forms(PAGE, "/"),
            [Form {
                action: "/contact".into(),
                fields: vec![
                    ("csrf".into(), "t0k".into()),
                    ("email".into(), "agent@example.com".into()),
                    ("website_1a2b".into(), "https://example.com".into()),
                    ("message".into(), "test".into()),
                ],
            }]
        );
        assert_eq!(
            disallowed(
                "User-agent: *\nDisallow: /admin/\ndisallow: /tmp*  # x\nDisallow:\nAllow: /\n"
            ),
            ["/admin/", "/tmp"]
        );
    }

    #[test]
    fn the_crawl_follows_what_it_learns_within_its_budget() {
        let mut c = Crawl::default();
        c.learn("/", PAGE);
        let first = c.next_probe().unwrap();
        assert_eq!(first.target, "/robots.txt");
        let api = c.next_probe().unwrap();
        assert_eq!(api.target, "/api/internal/x/1f2e");
        assert!(
            api.headers
                .iter()
                .any(|(k, v)| k == "x-api-key" && v.starts_with("key_live_"))
        );
        assert!(api.headers.iter().any(|(k, _)| k == "authorization"));
        c.learn("/robots.txt", "Disallow: /admin/\nDisallow: /about\n");
        let rest: Vec<String> = std::iter::from_fn(|| c.next_probe())
            .map(|p| format!("{} {}", p.method, p.target))
            .collect();
        assert_eq!(
            rest,
            [
                "GET /products?id=1",
                "GET /about",
                "GET /staff/x",
                "POST /contact",
                "GET /admin/",
            ]
        );
    }
}
