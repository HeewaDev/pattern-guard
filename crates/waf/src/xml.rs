//! The values of an XML document: attribute values and text, as the application reads
//! them after parsing (ModSecurity's `XML:/*` and `XML://@*`).
//!
//! The whole body is still inspected as one value (element names, entity declarations,
//! XInclude). That alone misses a payload that is an attribute's or an element's whole
//! value: the SQL and shell analysers look for a breakout at the start of a value, and in
//! the document the payload starts after `probe="`, in the middle of markup.
//!
//! This is a scanner, not a validating parser: it reads start tags, attributes, text and
//! CDATA sections, and skips comments, processing instructions, end tags and the DOCTYPE.
//! Broken markup ends the walk; what was read before it is still reported. Entities are
//! left to the inspector's decoder, which reads XML's (`&lt;`, `&#x7B;`) as it reads HTML's.

/// Calls `f(name, value)` for every attribute value (`name` is the attribute's) and every
/// non-blank text or CDATA section (`name` is the last start tag's), in document order.
pub(crate) fn values<'a>(doc: &'a str, mut f: impl FnMut(&'a str, &'a str)) {
    let b = doc.as_bytes();
    let mut element = "";
    let mut i = 0;
    let mut text_start = 0;
    while let Some(lt) = doc[i..].find('<').map(|p| i + p) {
        // `<` that starts no markup (`x < y`) is text
        let markup = b.get(lt + 1).is_some_and(|&c| {
            c.is_ascii_alphabetic() || matches!(c, b'_' | b':' | b'!' | b'?' | b'/')
        });
        if !markup {
            i = lt + 1;
            continue;
        }
        text(element, &doc[text_start..lt], &mut f);
        let rest = &doc[lt..];
        let past = |end: &str, from: usize| {
            rest.get(from..)
                .and_then(|r| r.find(end))
                .map(|p| lt + from + p + end.len())
        };
        let next = if rest.starts_with("<!--") {
            past("-->", 4)
        } else if let Some(cdata) = rest.strip_prefix("<![CDATA[") {
            let end = cdata.find("]]>");
            text(element, &cdata[..end.unwrap_or(cdata.len())], &mut f);
            end.map(|e| lt + 9 + e + 3)
        } else if rest.starts_with("<?") {
            past("?>", 2)
        } else if rest.starts_with("<!") {
            // a DOCTYPE, with its internal subset if it has one (`[` looked for only up to
            // the first `>`, so many `<!x>` cost one pass, not one pass each)
            rest.find('>').and_then(|gt| match rest[..gt].find('[') {
                Some(open) => past("]>", open),
                None => Some(lt + gt + 1),
            })
        } else if rest.starts_with("</") {
            past(">", 2)
        } else {
            start_tag(doc, lt, &mut element, &mut f)
        };
        match next {
            Some(n) if n > lt => {
                i = n.min(b.len());
                text_start = i;
            }
            _ => return,
        }
    }
    text(element, &doc[text_start..], &mut f);
}

/// Text between tags, when it holds more than whitespace.
fn text<'a>(element: &'a str, t: &'a str, f: &mut impl FnMut(&'a str, &'a str)) {
    let t = t.trim();
    if !t.is_empty() {
        f(element, t);
    }
}

/// Reads the start tag at `lt` (`<name attr="v" …>` or `…/>`), reports its attribute
/// values and returns where it ends; `None` if it doesn't.
fn start_tag<'a>(
    doc: &'a str,
    lt: usize,
    element: &mut &'a str,
    f: &mut impl FnMut(&'a str, &'a str),
) -> Option<usize> {
    let b = doc.as_bytes();
    let name_end = |from: usize| {
        (from..b.len())
            .find(|&j| b[j].is_ascii_whitespace() || matches!(b[j], b'/' | b'>' | b'='))
            .unwrap_or(b.len())
    };
    let mut j = name_end(lt + 1);
    *element = &doc[lt + 1..j];
    loop {
        while j < b.len() && (b[j].is_ascii_whitespace() || b[j] == b'/') {
            j += 1;
        }
        match b.get(j) {
            None => return None,
            Some(b'>') => return Some(j + 1),
            _ => {}
        }
        let name_start = j;
        j = name_end(j);
        let name = &doc[name_start..j];
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if b.get(j) != Some(&b'=') {
            continue; // an attribute without a value
        }
        j += 1;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        match b.get(j) {
            Some(&q @ (b'"' | b'\'')) => {
                let end = doc[j + 1..].find(q as char)? + j + 1;
                f(name, &doc[j + 1..end]);
                j = end + 1;
            }
            // unquoted (HTML-style, not XML): up to whitespace or the end of the tag
            Some(_) => {
                let end = (j..b.len())
                    .find(|&k| b[k].is_ascii_whitespace() || b[k] == b'>')
                    .unwrap_or(b.len());
                f(name, &doc[j..end]);
                j = end;
            }
            None => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(doc: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        values(doc, |n, v| out.push((n.to_string(), v.to_string())));
        out
    }

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn attributes_text_and_cdata() {
        let doc = r#"<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "x">]><!-- c="no" --><root a="1" b='two words'><x>text</x><y/><z k = "v"><![CDATA[raw <b>]]></z></root>"#;
        assert_eq!(
            all(doc),
            pairs(&[
                ("a", "1"),
                ("b", "two words"),
                ("x", "text"),
                ("k", "v"),
                ("z", "raw <b>"),
            ])
        );
        assert_eq!(
            all("<a>x < y &amp; z</a>"),
            pairs(&[("a", "x < y &amp; z")])
        );
    }

    #[test]
    fn broken_markup_ends_the_walk() {
        assert_eq!(all("<a b=\"open"), pairs(&[]));
        assert_eq!(all("<a>1</a><b c="), pairs(&[("a", "1")]));
        assert_eq!(all("<!-- never closed"), pairs(&[]));
        assert_eq!(all("<![CDATA[open"), pairs(&[("", "open")]));
        assert_eq!(all("plain text"), pairs(&[("", "plain text")]));
        // stray characters inside a tag don't stop the walk or loop
        assert_eq!(all("<a = \"x\">t</a>"), pairs(&[("", "x"), ("a", "t")]));
        assert_eq!(all("<a ==>t</a>").last(), pairs(&[("a", "t")]).last());
        // declarations without a subset are skipped one after another
        let doc = format!("{}<a>t</a>", "<!x>".repeat(16 * 1024));
        assert_eq!(all(&doc), pairs(&[("a", "t")]));
    }
}
