//! One request: its path, query, headers, cookies and body walked value by value, then
//! the findings that are no single value's (a limit reached, JSON nested too deep).

use super::body::{decode_name, form_pairs};
use super::limits::{BodyLimit, MAX_JSON_DEPTH, MAX_VALUES, SAMPLE_BYTES};
use super::reports::is_csp_report;
use super::scan::Scan;
use super::text::truncate;
use super::{Finding, HttpRequest, Inspection, Inspector};
use crate::indicators::AttackClass::*;
use crate::multipart;

impl Inspector {
    pub(super) fn inspect_scan(&self, req: &HttpRequest, scan: Scan) -> Inspection {
        let mut out = self.inspect_scan_inner(req, &scan);
        if !scan.exclusions.is_empty() {
            // findings that aren't a value's: dropped when everything in them is excluded
            out.findings.retain(|f| {
                f.indicators.is_empty()
                    || !f
                        .indicators
                        .iter()
                        .all(|i| scan.excluded(&f.location, i, f.class))
            });
            out.excluded = (scan.exclusions_used.borrow().iter().enumerate())
                .filter(|(_, u)| **u)
                .map(|(i, _)| i)
                .collect();
        }
        out
    }

    fn inspect_scan_inner(&self, req: &HttpRequest, scan: &Scan) -> Inspection {
        let limits = scan.limits;
        let mut out = Inspection::default();
        let mut push = |f: Option<Finding>| {
            if let Some(f) = f {
                out.findings.push(f);
            }
        };
        let (path, query) = match req.path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.path_and_query, None),
        };
        push(self.scan_value(scan, "path", path, false));
        let mut names: Vec<String> = Vec::new();
        if let Some(q) = query {
            for (k, v) in form_pairs(q) {
                names.push(decode_name(k).to_ascii_lowercase());
                push(self.scan_value(scan, "query-name", k, true));
                push(self.scan_value(scan, &format!("query:{}", decode_name(k)), v, true));
            }
        }
        for (name, value) in req.headers {
            let n = name.to_ascii_lowercase();
            match n.as_str() {
                "user-agent" | "referer" | "x-forwarded-host" | "x-original-url"
                | "x-rewrite-url"
                // applications log and reflect these (second-order SQLi, stored XSS)
                | "x-forwarded-for" | "x-real-ip" | "true-client-ip" | "x-client-ip"
                | "forwarded" | "origin" => {
                    push(self.scan_value(scan, &format!("header:{n}"), value, false))
                }
                "cookie" => {
                    for part in value.split(';') {
                        let (k, v) = part.split_once('=').unwrap_or(("", part));
                        // names too, as for query parameters: `java.lang.Runtime=x`
                        if !k.trim().is_empty() {
                            push(self.scan_value(scan, "cookie-name", k.trim(), true));
                        }
                        push(self.scan_value(scan, &format!("cookie:{}", k.trim()), v.trim(), true));
                    }
                }
                // the file name of a raw upload (XHR uploaders, `PUT` with a name header):
                // the checks of a multipart part's file name
                "x-filename" | "x_filename" | "x.filename" | "x-file-name" => {
                    let location = format!("header:{n}");
                    push(self.scan_value(scan, &location, value, false));
                    let found = self.file_name_indicators(value);
                    let score: f64 = found.iter().map(|(_, w)| w).sum::<f64>().min(10.0);
                    push((score >= self.min_score).then(|| Finding {
                        class: MaliciousUpload,
                        score,
                        location,
                        indicators: found.into_iter().map(|(n, _)| n).collect(),
                        sample: truncate(value, SAMPLE_BYTES).to_string(),
                    }));
                }
                _ => push(self.inspect_value_filtered(scan, &format!("header:{n}"), value, false, true)),
            }
        }
        if !req.body.is_empty() {
            if req.body.len() <= limits.max_body_len {
                scan.csp_report
                    .set(is_csp_report(req.content_type, req.body));
            }
            let ct = req.content_type.unwrap_or("").to_ascii_lowercase();
            let multipart = ct
                .starts_with("multipart/")
                .then(|| req.content_type.and_then(multipart::boundary))
                .flatten()
                .and_then(|b| self.inspect_multipart(scan, req.body, &b, &mut names));
            match multipart {
                Some(found) => out.findings.extend(found),
                None => {
                    let (parameters, inspected) =
                        self.inspect_body(scan, req.body, &ct, &mut names, &mut out.findings);
                    if inspected < req.body.len() {
                        if parameters {
                            // the rest may hold any parameter: flagged, not skipped
                            scan.body_limit(BodyLimit::Body);
                        } else if multipart::is_binary(req.body)
                            && !out.findings.iter().any(|f| f.class == MaliciousUpload)
                        {
                            // a raw file upload (`PUT` of an image, a PDF, an archive):
                            // applications store it rather than parse parameters from it, so
                            // the rest isn't flagged, but it is checked whole for server code
                            if let Some(indicator) = multipart::embedded_code(req.body) {
                                out.findings.push(Finding {
                                    class: MaliciousUpload,
                                    score: 8.0,
                                    location: "body".to_string(),
                                    indicators: vec![indicator],
                                    sample: String::new(),
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Some(f) = self.session_fixation(path, &names, req.headers) {
            out.findings.push(f);
        }
        if scan.too_deep.get() {
            out.findings.push(Finding {
                class: ProtocolViolation,
                score: 7.0,
                location: "body".to_string(),
                indicators: vec!["json_too_deep"],
                sample: format!("JSON nested deeper than {MAX_JSON_DEPTH}"),
            });
        }
        if limits.flag_oversize {
            if let Some(why) = scan.oversize_body.get() {
                let sample = match why {
                    BodyLimit::Body => format!("body longer than {} bytes", limits.max_body_len),
                    BodyLimit::Fields => format!(
                        "multipart fields and names longer than {} bytes",
                        limits.max_body_len
                    ),
                    BodyLimit::Parts => format!(
                        "more than {} multipart fields or {} parts",
                        multipart::MAX_FIELDS,
                        multipart::MAX_PARTS
                    ),
                    BodyLimit::PartHeaders => format!(
                        "multipart part headers longer than {} bytes",
                        multipart::MAX_HEADER_BYTES
                    ),
                };
                out.findings.push(Finding {
                    class: ProtocolViolation,
                    score: 7.0,
                    location: "body".to_string(),
                    indicators: vec!["inspection_limit"],
                    sample,
                });
            }
            if let Some(location) = scan.oversize_value.take() {
                // at the value's location, so `exclude_params` can scope it
                out.findings.push(Finding {
                    class: ProtocolViolation,
                    score: 7.0,
                    location,
                    indicators: vec!["inspection_limit"],
                    sample: format!("value longer than {} bytes", limits.max_value_len),
                });
            }
        }
        if scan.limited.get() {
            out.findings.push(Finding {
                class: ProtocolViolation,
                score: 7.0,
                location: "request".to_string(),
                indicators: vec!["inspection_limit"],
                sample: format!("more than {MAX_VALUES} values"),
            });
        }
        out
    }
}
