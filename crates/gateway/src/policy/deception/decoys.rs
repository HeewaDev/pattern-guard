//! The decoys of one deployment, derived from one key, and their markup.

use hmac::{Hmac, Mac};
use regex::bytes::Regex;
use sha2::Sha256;

use super::words::{
    APIS, AREAS, BASE62, COMMENT_ENDPOINTS, COMMENT_KEYS, COMMENT_LEADS, DIRS, FIELDS, FORM_IDS,
    KEY_ENVS, KEY_SERVICES, WORDS,
};
use crate::challenge::hex;

/// Which decoy a request touched (the reason is `trap:decoy:<kind>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyKind {
    /// The hidden link.
    Link,
    /// The internal endpoint in the comment.
    Endpoint,
    /// A route only robots.txt names.
    Robots,
    /// The API key from the comment.
    Key,
    /// A filled honeypot form field.
    Field,
}

impl DecoyKind {
    pub const ALL: [DecoyKind; 5] = [
        DecoyKind::Link,
        DecoyKind::Endpoint,
        DecoyKind::Robots,
        DecoyKind::Key,
        DecoyKind::Field,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DecoyKind::Link => "link",
            DecoyKind::Endpoint => "endpoint",
            DecoyKind::Robots => "robots",
            DecoyKind::Key => "key",
            DecoyKind::Field => "field",
        }
    }
}

/// Where the comment goes in a page (per deployment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentAt {
    /// Right after the hidden link.
    Link,
    /// Before `</head>`.
    Head,
    /// Right after the `<body>` start tag.
    BodyStart,
}

/// The decoys of one deployment.
pub struct Decoys {
    /// Hidden link target, e.g. `/staff/reports/4f1c2a9e`.
    pub link: String,
    pub link_text: String,
    /// The internal endpoint in the comment, e.g. `/api/internal/billing/7e3f01ab`.
    pub endpoint: String,
    /// Two more routes, named only in robots.txt (without the trailing `/`).
    pub robots: [String; 2],
    /// The fake API key.
    pub key: String,
    /// The comment's text (without `<!--` and `-->`).
    pub comment: String,
    /// Where the comment goes.
    pub comment_at: CommentAt,
    /// The honeypot field's name and the (missing) form it names.
    pub field: String,
    pub form_id: String,
    /// The link's attributes and the field's whole tag, in this deployment's order.
    link_attrs: String,
    field_tag: String,
    pub(super) key_re: Regex,
    pub(super) field_re: Regex,
}

fn pick(b: u8, list: &[&'static str]) -> &'static str {
    list[b as usize % list.len()]
}

/// `n` hex digits from `bytes` (which must hold at least `n / 2 + 1` bytes).
fn hex_digits(bytes: &[u8], n: usize) -> String {
    let mut s = hex(&bytes[..n.div_ceil(2)]);
    s.truncate(n);
    s
}

/// Shuffles `v` with the bytes of `seed` (Fisher-Yates).
fn shuffle<T>(v: &mut [T], seed: &[u8]) {
    for i in (1..v.len()).rev() {
        v.swap(i, seed[i % seed.len()] as usize % (i + 1));
    }
}

impl Decoys {
    /// Everything from one key: HMAC-SHA-256(key, label) per decoy.
    pub(crate) fn derive(key: &[u8]) -> Self {
        let h = |label: &str| -> [u8; 32] {
            let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
            m.update(b"pattern-guard deception v1|");
            m.update(label.as_bytes());
            m.finalize().into_bytes().into()
        };
        let l = h("link");
        let (area, word) = (pick(l[0], AREAS), pick(l[1], WORDS));
        let id = hex_digits(&l[2..8], 8 + l[8] as usize % 5);
        let link = match l[9] % 3 {
            0 => format!("/{area}/{word}/{id}"),
            1 => format!("/{area}/{word}-{id}"),
            _ => format!("/{area}/{id}/{word}"),
        };
        let mut link_text = word.to_string();
        link_text[..1].make_ascii_uppercase();
        let e = h("endpoint");
        let endpoint = format!(
            "{}{}/{}",
            pick(e[0], APIS),
            pick(e[1], WORDS),
            hex_digits(&e[2..8], 8 + e[8] as usize % 5)
        );
        let robots = ["robots-1", "robots-2"].map(|label| {
            let r = h(label);
            let sep = if r[8] % 2 == 0 { '-' } else { '_' };
            format!(
                "/{}{sep}{}",
                pick(r[0], DIRS),
                hex_digits(&r[1..7], 8 + r[7] as usize % 5)
            )
        });
        let k = h("key");
        let sep = if k[2] % 2 == 0 { '_' } else { '-' };
        let mut key = format!(
            "{}{sep}{}{sep}",
            pick(k[0], KEY_SERVICES),
            pick(k[1], KEY_ENVS)
        );
        let len = 24 + k[3] as usize % 17;
        key.extend(
            k[4..4 + len.min(28)]
                .iter()
                .map(|b| BASE62[*b as usize % 62] as char),
        );
        let k2 = h("key-2");
        key.extend(
            (k2.iter().take(len.saturating_sub(28))).map(|b| BASE62[*b as usize % 62] as char),
        );
        let c = h("comment");
        let comment = format!(
            "{} {}{}{}",
            pick(c[0], COMMENT_LEADS),
            pick(c[1], COMMENT_ENDPOINTS).replace("{e}", &endpoint),
            if c[2] % 2 == 0 { " " } else { ", " },
            pick(c[3], COMMENT_KEYS).replace("{k}", &key),
        );
        let comment_at = match c[4] % 3 {
            0 => CommentAt::Link,
            1 => CommentAt::Head,
            _ => CommentAt::BodyStart,
        };
        let f = h("field");
        let field = format!(
            "{}_{}",
            pick(f[0], FIELDS),
            hex_digits(&f[1..5], 3 + f[5] as usize % 4)
        );
        let form_id = format!(
            "{}{}",
            pick(f[6], FORM_IDS),
            hex_digits(&f[7..12], 6 + f[12] as usize % 3)
        );
        // the same attributes everywhere, in an order of this deployment's
        let m = h("markup");
        let href = format!("href=\"{link}\"");
        let mut attrs = [
            href.as_str(),
            "hidden",
            "aria-hidden=\"true\"",
            "tabindex=\"-1\"",
            "rel=\"nofollow\"",
        ];
        shuffle(&mut attrs, &m[..8]);
        let link_attrs = attrs.join(" ");
        let (name, form) = (format!("name=\"{field}\""), format!("form=\"{form_id}\""));
        let mut attrs = [
            "type=\"text\"",
            name.as_str(),
            form.as_str(),
            "value=\"\"",
            "hidden",
            "aria-hidden=\"true\"",
            "tabindex=\"-1\"",
            "autocomplete=\"off\"",
        ];
        shuffle(&mut attrs, &m[8..16]);
        let field_tag = format!("<input {}>", attrs.join(" "));
        let literal = |s: &str| Regex::new(&regex::escape(s)).expect("a literal");
        Decoys {
            key_re: literal(&key),
            field_re: literal(&field),
            link,
            link_text,
            endpoint,
            robots,
            key,
            comment,
            comment_at,
            field,
            form_id,
            link_attrs,
            field_tag,
        }
    }

    /// The hidden link (`astro`: also `data-astro-prefetch="false"`, which Astro's
    /// `prefetchAll` honours).
    pub fn link_html(&self, astro: bool) -> String {
        let extra = if astro {
            " data-astro-prefetch=\"false\""
        } else {
            ""
        };
        format!("<a {}{extra}>{}</a>", self.link_attrs, self.link_text)
    }

    /// The honeypot field.
    pub fn field_html(&self) -> &str {
        &self.field_tag
    }

    /// The decoy routes, as robots.txt lists them.
    pub fn disallowed(&self) -> [String; 4] {
        [
            self.link.clone(),
            self.endpoint.clone(),
            format!("{}/", self.robots[0]),
            format!("{}/", self.robots[1]),
        ]
    }
}
