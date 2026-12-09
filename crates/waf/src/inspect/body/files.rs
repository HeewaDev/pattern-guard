//! Uploaded files: the checks of a file name, and text file content within the request's
//! file budget.

use crate::inspect::scan::Scan;
use crate::inspect::text::truncate;
use crate::inspect::{Finding, Inspector};
use crate::multipart;

impl Inspector {
    /// The upload checks of a file name (a multipart part's, or an upload header's):
    /// server scripts, double extensions, traversal, NUL, server config and session files,
    /// and files a site never accepts by upload (`wp-config.php`, `.bashrc`, `config.yml`).
    pub(in crate::inspect) fn file_name_indicators(&self, name: &str) -> Vec<(&'static str, f64)> {
        let mut found = multipart::filename_indicators(name);
        let stored = format!("/{}", multipart::normalize_filename(name));
        // the whole name, or up to an extension: `.boto` and `.boto.bak`, not `a.botox.jpg`
        if self.lexicons.restricted_name(&stored) {
            found.push(("upload_restricted_file", 7.0));
        }
        found
    }

    /// Text file content: inspected up to `max_value_len`, while the request's text files
    /// stay within `max_file_len` together. A longer file, or one past that budget, is not
    /// oversize (files are stored, not parsed as parameters, and uploads are often large),
    /// and only its head is copied.
    pub(super) fn scan_file_text(
        &self,
        scan: &Scan,
        location: &str,
        content: &[u8],
    ) -> Option<Finding> {
        let used = scan.file_bytes.get();
        let room = scan.limits.max_file_len.saturating_sub(used);
        let head = &content[..content.len().min(scan.limits.max_value_len).min(room)];
        if head.is_empty() {
            return None;
        }
        scan.file_bytes.set(used + head.len());
        let text = String::from_utf8_lossy(head);
        // a cut through a character, or invalid bytes, may make the text a little longer
        let text = truncate(&text, scan.limits.max_value_len);
        scan.in_file.set(true);
        let found = self.scan_value(scan, location, text, false);
        scan.in_file.set(false);
        found
    }
}
