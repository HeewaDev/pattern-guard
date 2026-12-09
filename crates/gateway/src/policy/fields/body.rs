//! A request body read the way applications read it, whatever its declared type.

use std::cell::OnceCell;

use hyper::http::request::Parts;
use pattern_guard::waf::{body_text, form_fields};

use super::json::json_fields;
use super::params::form_key_is;
use crate::util::form_decode;

/// A request body as the matching operations and logins read it.
///
/// Applications parse bodies whatever the declared type: many parse JSON from any
/// body, PHP, Django and Rails read multipart forms into the same parameters as
/// URL-encoded ones, and Laravel, Rails and Express merge JSON and form fields. So:
///
/// * the text comes from [`body_text`] (byte-order mark, charset, UTF-16 / UTF-32);
/// * `multipart/*` is read as form fields ([`form_fields`]);
/// * `application/x-www-form-urlencoded` is read as form fields first, then as JSON
///   if it looks like JSON;
/// * anything else is read as JSON first when the content type says JSON or the text
///   starts with `{` / `[`, then as form fields;
/// * `form:name` also matches a top-level JSON field `name`, and a one-segment
///   `json:name` a form field `name`.
///
/// The body is parsed at most once per request (lazily, only if a matching entry has
/// a body field), in one pass for the fields of all matching entries, and never into
/// a tree: JSON values off the wanted paths are skipped, and form pairs are compared
/// as they are read. Memory stays at one decoded copy of the text whatever the body's
/// shape, so the whole body is read and padding cannot push an identifier out of
/// view. Form fields keep their first value and JSON fields their last, like most
/// frameworks.
pub(in crate::policy) struct Body<'a> {
    raw: &'a [u8],
    content_type: &'a str,
    multipart: bool,
    urlencoded: bool,
    declared_json: bool,
    /// The distinct body paths of the matching entries.
    wanted: Vec<&'a [String]>,
    text: OnceCell<String>,
    /// Per wanted path; `None` when the body isn't read as JSON.
    json: OnceCell<Option<Vec<Option<String>>>>,
    /// Per wanted path.
    form: OnceCell<Vec<Option<String>>>,
}

impl<'a> Body<'a> {
    pub(in crate::policy) fn new(
        raw: &'a [u8],
        parts: &'a Parts,
        wanted: Vec<&'a [String]>,
    ) -> Self {
        let content_type = parts
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ct = content_type.trim_start().to_ascii_lowercase();
        Self {
            raw,
            content_type,
            multipart: ct.starts_with("multipart/"),
            urlencoded: ct.starts_with("application/x-www-form-urlencoded"),
            declared_json: ct.contains("json"),
            wanted,
            text: OnceCell::new(),
            json: OnceCell::new(),
            form: OnceCell::new(),
        }
    }

    /// The value at a wanted `path`: from the body's main reading, else the other one.
    pub(super) fn get(&self, path: &[String]) -> Option<&str> {
        let i = self.wanted.iter().position(|w| *w == path)?;
        let json = || self.json().and_then(|v| v[i].as_deref());
        let form = || self.form()[i].as_deref();
        if self.multipart {
            form()
        } else if !self.urlencoded && self.json().is_some() {
            json().or_else(form)
        } else {
            form().or_else(json)
        }
    }

    fn text(&self) -> &str {
        self.text
            .get_or_init(|| body_text(self.raw, self.content_type))
    }

    fn json(&self) -> Option<&Vec<Option<String>>> {
        self.json
            .get_or_init(|| {
                if self.multipart {
                    return None;
                }
                let text = self.text();
                let t = text.trim_start();
                (self.declared_json || t.starts_with('{') || t.starts_with('['))
                    .then(|| json_fields(text, &self.wanted))
            })
            .as_ref()
    }

    fn form(&self) -> &Vec<Option<String>> {
        self.form.get_or_init(|| {
            let mut out = vec![None; self.wanted.len()];
            let names: Vec<(usize, &str)> = self
                .wanted
                .iter()
                .enumerate()
                .filter_map(|(i, p)| match p {
                    [name] => Some((i, name.as_str())),
                    _ => None,
                })
                .collect();
            if names.is_empty() {
                return out;
            }
            if self.multipart {
                for (k, v) in form_fields(self.raw, self.content_type) {
                    for &(i, name) in &names {
                        if out[i].is_none() && k == name {
                            out[i] = Some(v.clone());
                        }
                    }
                }
                return out;
            }
            let mut left = names.len();
            for pair in self.text().split('&').filter(|p| !p.is_empty()) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                for &(i, name) in &names {
                    if out[i].is_none() && form_key_is(k, name) {
                        out[i] = Some(form_decode(v));
                        left -= 1;
                    }
                }
                if left == 0 {
                    break;
                }
            }
            out
        })
    }
}
