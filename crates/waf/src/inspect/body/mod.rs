//! A request body, read by its shape. mod.rs tells parameters from a file in a body that
//! is not multipart (`inspect_body`); each shape has its file: `form.rs`, `json.rs`,
//! `xml.rs`, `multipart.rs` (a multipart body, part by part) and `files.rs` (file names
//! and text file content).

use std::borrow::Cow;

use super::limits::SAMPLE_BYTES;
use super::scan::Scan;
use super::text::truncate;
use super::{Finding, Inspector};
use crate::body;
use crate::indicators::AttackClass::*;
use form::form_like;

mod files;
mod form;
mod json;
mod multipart;
mod xml;

pub(super) use form::{decode_name, form_pairs};

impl Inspector {
    /// A body that is not multipart: decoded to text the way the application reads it
    /// (byte-order mark, declared charset, UTF-16 / UTF-32), then parsed by its shape as
    /// well as its declared type. The client picks the type, and many frameworks parse
    /// JSON or form bodies whatever it says (Go's `json.NewDecoder(r.Body)`, PHP's
    /// `json_decode(file_get_contents('php://input'))` or `parse_str` and Flask's
    /// `get_json(force=True)` don't look at it), so an attacker sends JSON as `text/plain`
    /// or a form as `application/json` to get past a WAF that trusts the header. So:
    /// - a body that starts like a JSON object or array and parses is walked as JSON,
    ///   whatever its type (a declared JSON body is always tried as JSON);
    /// - a text body that starts like a form (`name=…`) is read as form fields too, in
    ///   addition to the whole body as one value;
    /// - binary content under a type that isn't text (a raw upload) is only searched for
    ///   server code.
    ///
    /// Returns whether the body is parameters rather than a file (see [`is_parameters`]),
    /// read from its first `max_body_len` bytes, and how many bytes were inspected:
    /// parameters up to `max_body_len`, a file up to `max_file_len` (and no further than a
    /// value, `max_value_len`).
    pub(super) fn inspect_body(
        &self,
        scan: &Scan,
        whole: &[u8],
        ct: &str,
        names: &mut Vec<String>,
        out: &mut Vec<Finding>,
    ) -> (bool, usize) {
        let limits = scan.limits;
        let mut raw = &whole[..whole.len().min(limits.max_body_len)];
        let mut body = body::decode(raw, ct);
        let parameters = is_parameters(ct, &body, raw);
        if !parameters {
            // file content has a budget of its own
            let file = &whole[..whole
                .len()
                .min(limits.max_file_len.min(limits.max_value_len))];
            if file.len() != raw.len() {
                raw = file;
                body = body::decode(raw, ct);
            }
        }
        if let Some((indicator, score)) = body.anomaly {
            let charset = body::charset(ct).unwrap_or_default();
            out.push(Finding {
                class: ProtocolViolation,
                score,
                location: "body".to_string(),
                indicators: vec![indicator],
                sample: truncate(&charset, SAMPLE_BYTES).to_string(),
            });
        }
        // value limits apply to the bytes received, not to their (longer) decoded text
        scan.expansion.set(match body.text {
            Cow::Borrowed(_) => 1,
            Cow::Owned(_) => 3,
        });
        let text = body.text.as_ref();
        let lead = text.trim_start();
        let json_like = lead.starts_with('{') || lead.starts_with('[');
        if ct.starts_with("application/x-www-form-urlencoded") {
            self.inspect_form(scan, text, names, out);
            if json_like {
                // JSON sent as a form: an application that parses the body as JSON reads it so
                self.inspect_json(scan, text, names, out);
            }
        } else if ct.contains("json") {
            if !self.inspect_json(scan, text, names, out) {
                out.extend(self.scan_value(scan, "body", text, false));
                if form_like(lead) {
                    self.inspect_form(scan, text, names, out);
                }
            }
        } else if ct.contains("xml") || ct.starts_with("multipart/") || ct.starts_with("text/") {
            if !(json_like && self.inspect_json(scan, text, names, out)) {
                out.extend(self.scan_value(scan, "body", text, false));
                if form_like(lead) {
                    self.inspect_form(scan, text, names, out);
                }
            }
        } else if !body.transcoded && !json_like && crate::multipart::is_binary(raw) {
            // a raw file upload (`PUT /shell.php`): only server code hidden in it
            if let Some(indicator) = crate::multipart::embedded_code(raw) {
                out.push(Finding {
                    class: MaliciousUpload,
                    score: 8.0,
                    location: "body".to_string(),
                    indicators: vec![indicator],
                    sample: String::new(),
                });
            }
        } else if json_like {
            if !self.inspect_json(scan, text, names, out) {
                out.extend(self.scan_value(scan, "body", text, false));
            }
        } else if form_like(lead) {
            // a form under another type: inspected as one, as `parse_str` reads it
            self.inspect_form(scan, text, names, out);
        } else {
            out.extend(self.scan_value(scan, "body", text, false));
        }
        // An XML document's attribute values and text, each as the value the application
        // reads after parsing it (the whole document was inspected above as well).
        if lead.starts_with('<') && (ct.contains("xml") || lead.starts_with("<?xml")) {
            self.inspect_xml(scan, text, out);
        }
        scan.expansion.set(1);
        (parameters, raw.len())
    }
}

/// Whether a body that is not multipart is parameters rather than a file, as
/// [`Inspector::inspect_body`] reads it (`body` decoded from `raw`): a form, JSON, XML or
/// multipart body by its declared type, or any body whose content reads as JSON or as a
/// form. Binary content, plain text and CSV under any other type are files.
fn is_parameters(ct: &str, body: &body::BodyText, raw: &[u8]) -> bool {
    let lead = body.text.trim_start();
    let json_like = lead.starts_with('{') || lead.starts_with('[');
    if ct.starts_with("application/x-www-form-urlencoded") || ct.contains("json") {
        true
    } else if ct.contains("xml") || ct.starts_with("multipart/") || ct.starts_with("text/") {
        !ct.starts_with("text/") || json_like || form_like(lead)
    } else if !body.transcoded && !json_like && crate::multipart::is_binary(raw) {
        false
    } else {
        json_like || form_like(lead)
    }
}
