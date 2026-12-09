//! JSON bodies: every key and string walked, each inspected once per request.

use std::hash::BuildHasher;

use crate::inspect::limits::MAX_JSON_DEPTH;
use crate::inspect::scan::Scan;
use crate::inspect::{Finding, Inspector};

impl Inspector {
    /// Walks `text` as JSON, collecting top-level keys for session-fixation detection.
    /// `false` if it doesn't parse.
    pub(super) fn inspect_json(
        &self,
        scan: &Scan,
        text: &str,
        names: &mut Vec<String>,
        out: &mut Vec<Finding>,
    ) -> bool {
        match serde_json::from_str::<serde_json::Value>(text) {
            Ok(v) => {
                if let Some(m) = v.as_object() {
                    names.extend(m.keys().take(1000).map(|k| k.to_ascii_lowercase()));
                }
                self.walk_json(scan, &v, "json", out, 0);
                true
            }
            Err(_) => false,
        }
    }

    pub(super) fn walk_json(
        &self,
        scan: &Scan,
        v: &serde_json::Value,
        path: &str,
        out: &mut Vec<Finding>,
        depth: usize,
    ) {
        // Every string and key is walked until the request's value budget (MAX_VALUES)
        // runs out; a per-level cap used to skip item 1 001 onwards silently.
        if depth > MAX_JSON_DEPTH {
            scan.too_deep.set(true);
            return;
        }
        let scalar = |x: &serde_json::Value| {
            matches!(
                x,
                serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null
            )
        };
        match v {
            serde_json::Value::String(s) => self.scan_json_string(scan, path, s, out),
            serde_json::Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    if scan.limited.get() {
                        break;
                    }
                    if !scalar(x) {
                        self.walk_json(scan, x, &format!("{path}[{i}]"), out, depth + 1);
                    }
                }
            }
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    if scan.limited.get() {
                        break;
                    }
                    self.scan_json_string(scan, &format!("{path}-key"), k, out);
                    if !scalar(x) {
                        self.walk_json(scan, x, &format!("{path}.{k}"), out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    /// One JSON key or string value, inspected once per request (see `Scan::clean_values`).
    fn scan_json_string(&self, scan: &Scan, location: &str, s: &str, out: &mut Vec<Finding>) {
        // keys and values are told apart: a line break is read differently in a key
        // (one line) than in a value (free text), see `crlf.rs`
        let h = self.hasher.hash_one((location.ends_with("-key"), s));
        if scan.clean_values.borrow().contains(&h) {
            return;
        }
        match self.scan_value(scan, location, s, false) {
            Some(f) => out.push(f),
            None => {
                scan.clean_values.borrow_mut().insert(h);
            }
        }
    }
}
