//! Putting the decoys into a page: the hidden link, the comment and the honeypot field.

use super::scan::{ASTRO_MARKERS, HYDRATION_MARKERS, find_ci, scan};
use crate::policy::deception::{CommentAt, Decoys};

fn comment_html(d: &Decoys) -> String {
    format!("<!-- {} -->", d.comment)
}

/// Whether `html` starts like a whole document (not a fragment for a script to insert).
fn is_document(html: &str) -> bool {
    let t = html.trim_start_matches('\u{feff}').trim_start().as_bytes();
    let starts = |p: &[u8]| t.len() >= p.len() && t[..p.len()].eq_ignore_ascii_case(p);
    starts(b"<!doctype html") || starts(b"<html")
}

/// The page with the decoys in it, or `None` when it gets none.
pub fn inject_html(html: &str, d: &Decoys) -> Option<String> {
    inject_page(html, d, false)
}

/// [`inject_html`]; `speculation`: the response declares speculation rules in a header.
pub(super) fn inject_page(html: &str, d: &Decoys, speculation: bool) -> Option<String> {
    if html.contains('\0') || HYDRATION_MARKERS.iter().any(|m| html.contains(m)) {
        return None;
    }
    // the browser may prefetch every link of such a page: no link, only the comment
    let speculation = speculation || find_ci(html.as_bytes(), 0, b"speculationrules").is_some();
    let spots = scan(html);
    let link = match spots.body_close {
        Some(at) => Some(at),
        // `</body>` is optional: a document that ends cleanly gets the link at its end
        None if spots.clean_end && is_document(html) => Some(html.len()),
        None => None,
    };
    let field = d.field_html();
    let mut at: Vec<(usize, String)> = (spots.forms.iter())
        .map(|&p| (p, field.to_string()))
        .collect();
    if let Some(p) = link {
        // the comment where this deployment puts it, when the page has that place
        let comment_at = match d.comment_at {
            CommentAt::Link => None,
            CommentAt::Head => spots.head_close,
            CommentAt::BodyStart => spots.body_open,
        }
        .filter(|&c| c <= p);
        let astro = ASTRO_MARKERS.iter().any(|m| html.contains(m));
        let mut here = if speculation {
            String::new()
        } else {
            d.link_html(astro)
        };
        match comment_at {
            Some(c) => at.push((c, comment_html(d))),
            None => here.push_str(&comment_html(d)),
        }
        if !here.is_empty() {
            at.push((p, here));
        }
    }
    if at.is_empty() {
        return None;
    }
    // stable: a comment and a field at the same place keep the order they were added in
    at.sort_by_key(|(p, _)| *p);
    let mut out =
        String::with_capacity(html.len() + at.iter().map(|(_, s)| s.len()).sum::<usize>());
    let mut last = 0;
    for (p, s) in at {
        out.push_str(&html[last..p]);
        out.push_str(&s);
        last = p;
    }
    out.push_str(&html[last..]);
    Some(out)
}
