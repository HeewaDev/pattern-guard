//! Multipart bodies, part by part: field and file names, field text (JSON parts walked),
//! text files within their budget, binary files searched for server code.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::indicators::AttackClass::*;
use crate::inspect::limits::{BodyLimit, SAMPLE_BYTES};
use crate::inspect::scan::Scan;
use crate::inspect::text::truncate;
use crate::inspect::{Finding, Inspector};
use crate::multipart;

impl Inspector {
    /// Inspects a multipart body part by part: field names, file names (upload checks),
    /// text content per field (JSON parts walked), binary files only for embedded
    /// server code, plus structural evasions. `None` if the body doesn't parse.
    pub(in crate::inspect) fn inspect_multipart(
        &self,
        scan: &Scan,
        body: &[u8],
        boundary: &str,
        names: &mut Vec<String>,
    ) -> Option<Vec<Finding>> {
        let mut parts = multipart::parse(body, boundary)?;
        let mut out = Vec::new();
        let finding = |class, location: String, inds: Vec<(&'static str, f64)>, sample: &str| {
            let score: f64 = inds.iter().map(|(_, w)| w).sum::<f64>().min(10.0);
            (score >= self.min_score).then(|| Finding {
                class,
                score,
                location,
                indicators: inds.into_iter().map(|(n, _)| n).collect(),
                sample: truncate(sample, SAMPLE_BYTES).to_string(),
            })
        };
        let mut field_bytes = 0usize;
        // names inspected clean: an upload of many files repeats one (`photos[]`)
        let mut clean_names: HashSet<String> = HashSet::new();
        for p in parts.by_ref() {
            let is_file = p.is_file();
            // Fields count against the body budget, and so do every part's name and file
            // names (header data the application reads; they cost as much to inspect as
            // field content). File content doesn't. Past the budget, the remaining parts
            // are not inspected and the request is oversize.
            field_bytes += p.name.len()
                + p.filename.as_ref().map_or(0, String::len)
                + p.alt_filename.as_ref().map_or(0, String::len);
            if !is_file {
                field_bytes += p.body.len();
            }
            if field_bytes > scan.limits.max_body_len {
                scan.body_limit(BodyLimit::Fields);
                break;
            }
            let field = truncate(&p.name, 64);
            names.push(field.to_ascii_lowercase());
            if !clean_names.contains(&p.name) {
                match self.scan_value(scan, "body-name", &p.name, false) {
                    Some(f) => out.push(f),
                    None => {
                        clean_names.insert(p.name.clone());
                    }
                }
            }
            // `filename*` is preferred, but a server may store `filename`: check both (an
            // empty one makes the part a field, but the other may still name a file)
            let file_names: Vec<&String> = p
                .filename
                .iter()
                .chain(p.alt_filename.iter())
                .filter(|f| !f.is_empty())
                .collect();
            let mut inds: Vec<(&'static str, f64)> = Vec::new();
            for name in &file_names {
                out.extend(self.scan_value(scan, &format!("filename:{field}"), name, false));
                for f in self.file_name_indicators(name) {
                    if !inds.iter().any(|(n, _)| *n == f.0) {
                        inds.push(f);
                    }
                }
            }
            if is_file {
                if multipart::is_binary(p.body) {
                    if let Some(n) = multipart::embedded_code(p.body) {
                        inds.push((n, 8.0));
                    }
                } else {
                    out.extend(self.scan_file_text(scan, &format!("body:{field}"), p.body));
                }
            } else {
                // a field: its text as the application reads it (the bytes, so limits are
                // on raw bytes even when invalid UTF-8 makes the text longer)
                let text = String::from_utf8_lossy(p.body);
                scan.expansion.set(match text {
                    Cow::Borrowed(_) => 1,
                    Cow::Owned(_) => 3,
                });
                let json = p
                    .content_type
                    .as_deref()
                    .is_some_and(|c| c.contains("json"))
                    .then(|| serde_json::from_slice::<serde_json::Value>(p.body).ok())
                    .flatten();
                match json {
                    Some(v) => self.walk_json(scan, &v, &format!("json.{field}"), &mut out, 0),
                    None => {
                        out.extend(self.scan_value(scan, &format!("body:{field}"), &text, false))
                    }
                }
                scan.expansion.set(1);
            }
            if !file_names.is_empty() {
                let shown = file_names
                    .iter()
                    .map(|f| f.as_str())
                    .collect::<Vec<_>>()
                    .join(" / ");
                out.extend(finding(
                    MaliciousUpload,
                    format!("filename:{field}"),
                    inds,
                    &shown,
                ));
            }
        }
        if parts.truncated {
            scan.body_limit(BodyLimit::Parts);
        }
        if parts.headers_cut {
            scan.body_limit(BodyLimit::PartHeaders);
        }
        let mut found: Vec<Finding> = finding(
            ProtocolViolation,
            "multipart".to_string(),
            parts.anomalies.clone(),
            "",
        )
        .into_iter()
        .collect();
        found.extend(out);
        Some(found)
    }
}
