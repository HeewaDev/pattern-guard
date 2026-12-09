//! Reading a page: where its forms, `</head>`, `<body>` and `</body>` are, outside
//! comments, tags, attribute values and raw-text elements; and what marks a page that
//! must be left alone.

/// The honeypot forms that get a field, at most.
pub(super) const MAX_FORMS: usize = 16;

/// Markers of server-rendered markup that a framework hydrates in the browser.
pub(super) const HYDRATION_MARKERS: &[&str] = &[
    "__NEXT_DATA__",
    "self.__next_f",
    "id=\"__next\"",
    "data-reactroot",
    "<!--$-->",
    "<!--$?-->",
    "id=\"__nuxt\"",
    "__NUXT__",
    "data-server-rendered",
    "data-v-app",
    "data-sveltekit",
    "__sveltekit",
    "ng-version",
    "ng-server-context",
    "__remixContext",
    "__reactRouterContext",
    "id=\"___gatsby\"",
    "q:container",
    "_$HY",
    "data-page=",
];

/// Raw-text elements: their content is not markup.
const RAW_TEXT: &[&str] = &[
    "script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript",
];

/// Headers that carry a digest of the body, which a changed body would contradict.
pub(super) const DIGESTS: &[&str] = &["content-md5", "digest", "content-digest", "repr-digest"];

/// Markers of Astro pages (their scripts and styles live under `/_astro/`).
pub(super) const ASTRO_MARKERS: &[&str] = &["/_astro/", "<astro-island", "data-astro-"];

/// Where decoys go in an HTML page.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Spots {
    /// The last `</body>` in markup.
    pub(super) body_close: Option<usize>,
    /// The first `</head>` in markup.
    pub(super) head_close: Option<usize>,
    /// Right after the first `<body …>` start tag in markup.
    pub(super) body_open: Option<usize>,
    /// The `</form>` of each same-origin POST form.
    pub(super) forms: Vec<usize>,
    /// The scan ended in markup (not inside a tag, comment or raw-text element).
    pub(super) clean_end: bool,
}

fn find(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let hay = b.get(from..)?;
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|i| from + i)
}

pub(super) fn find_ci(b: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let hay = b.get(from..)?;
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
        .map(|i| from + i)
}

/// The `>` that ends the tag whose attributes start at `i`, skipping quoted values.
fn tag_end(b: &[u8], mut i: usize) -> Option<usize> {
    while i < b.len() {
        match b[i] {
            b'>' => return Some(i),
            b'=' => {
                i += 1;
                while i < b.len() && b[i].is_ascii_whitespace() {
                    i += 1;
                }
                // a quoted value is skipped whole; an unquoted one ends at a space or `>`
                // (whatever it contains, `="` included, as browsers read it)
                if let Some(&q @ (b'"' | b'\'')) = b.get(i) {
                    i = i + 2 + b[i + 1..].iter().position(|&c| c == q)?;
                } else {
                    while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                        i += 1;
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// The value of attribute `name` in the attribute text of a start tag.
fn attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let b = attrs.as_bytes();
    let mut i = 0;
    loop {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        if i >= b.len() || b[i] == b'>' {
            return None;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'>' | b'/') {
            i += 1;
        }
        let key = &attrs[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = "";
        if b.get(i) == Some(&b'=') {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some(&q @ (b'"' | b'\'')) = b.get(i) {
                let end = i + 1 + b[i + 1..].iter().position(|&c| c == q)?;
                value = &attrs[i + 1..end];
                i = end + 1;
            } else {
                let s = i;
                while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'>' {
                    i += 1;
                }
                value = &attrs[s..i];
            }
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }
}

/// A POST form that submits to this site (no `action`, or a relative one): only those
/// get a field, so a form posting to a payment provider or another site is never changed.
fn wants_field(attrs: &str) -> bool {
    let post = attr(attrs, "method").is_some_and(|m| m.trim().eq_ignore_ascii_case("post"));
    let same_origin = attr(attrs, "action").is_none_or(|a| {
        let a = a.trim();
        let scheme = a
            .find(':')
            .is_some_and(|c| !a[..c].contains(['/', '?', '#']));
        !scheme && !a.starts_with("//") && !a.starts_with("\\\\")
    });
    post && same_origin
}

/// Finds where decoys can go: a small HTML tokenizer that knows comments, quoted
/// attribute values and raw-text elements, enough to never insert inside them.
pub(super) fn scan(html: &str) -> Spots {
    let b = html.as_bytes();
    let mut out = Spots::default();
    let mut forms: Vec<bool> = Vec::new();
    let mut i = 0;
    while let Some(off) = b[i..].iter().position(|&c| c == b'<') {
        let lt = i + off;
        let rest = &b[lt..];
        if rest.starts_with(b"<!--") {
            match find(b, lt + 4, b"-->") {
                Some(e) => i = e + 3,
                None => return out,
            }
            continue;
        }
        if matches!(rest.get(1), Some(b'!' | b'?')) {
            // doctype, CDATA, processing instruction: up to the next `>`
            match b[lt..].iter().position(|&c| c == b'>') {
                Some(e) => i = lt + e + 1,
                None => return out,
            }
            continue;
        }
        let closing = rest.get(1) == Some(&b'/');
        let name_start = lt + 1 + closing as usize;
        if !b.get(name_start).is_some_and(u8::is_ascii_alphabetic) {
            i = lt + 1; // a `<` in text
            continue;
        }
        let name_end = (name_start..b.len())
            .find(|&k| !b[k].is_ascii_alphanumeric())
            .unwrap_or(b.len());
        let name = html[name_start..name_end].to_ascii_lowercase();
        let Some(gt) = tag_end(b, name_end) else {
            return out;
        };
        i = gt + 1;
        if closing {
            match name.as_str() {
                "form" => {
                    if forms.pop() == Some(true) && out.forms.len() < MAX_FORMS {
                        out.forms.push(lt);
                    }
                }
                "body" => out.body_close = Some(lt),
                "head" => {
                    out.head_close.get_or_insert(lt);
                }
                _ => {}
            }
            continue;
        }
        if name == "body" {
            out.body_open.get_or_insert(i);
        }
        if name == "form" {
            forms.push(wants_field(&html[name_end..gt]));
        } else if name == "plaintext" {
            return out; // the rest of the document is text
        } else if RAW_TEXT.contains(&name.as_str()) {
            // up to the matching end tag (`</script` followed by a delimiter)
            let end = format!("</{name}");
            let mut from = i;
            loop {
                let Some(e) = find_ci(b, from, end.as_bytes()) else {
                    return out;
                };
                if matches!(b.get(e + end.len()), Some(b'>' | b'/') | None)
                    || b.get(e + end.len()).is_some_and(u8::is_ascii_whitespace)
                {
                    i = e;
                    break;
                }
                from = e + 1;
            }
        }
    }
    out.clean_end = true;
    out
}
