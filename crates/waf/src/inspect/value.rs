//! One value: cut into overlapping windows when it is long, each window scored within the
//! request's budget, the strongest finding kept.

use super::limits::{OVERLAP, WINDOW, WORD_SLACK};
use super::scan::Scan;
use super::text::{floor_char, truncate};
use super::{Finding, Inspector};
use crate::java_serial::Streams;

impl Inspector {
    /// `inspect_value` within one request's budget.
    pub(super) fn scan_value(
        &self,
        scan: &Scan,
        location: &str,
        raw: &str,
        form: bool,
    ) -> Option<Finding> {
        self.inspect_value_filtered(scan, location, raw, form, false)
    }

    /// Scores a value up to `max_value_len`, in overlapping windows when it is long, and
    /// returns the strongest finding. A longer value marks the request as oversize.
    pub(super) fn inspect_value_filtered(
        &self,
        scan: &Scan,
        location: &str,
        raw: &str,
        form: bool,
        jndi_only: bool,
    ) -> Option<Finding> {
        let max = scan
            .limits
            .max_value_len
            .saturating_mul(scan.expansion.get().max(1));
        let inspected = truncate(raw, max);
        if inspected.len() < raw.len() && scan.oversize_value.borrow().is_none() {
            *scan.oversize_value.borrow_mut() = Some(location.to_string());
        }
        // Java serialized objects are read whole, once, whichever window shows a signature
        let java = Streams::new(inspected, form);
        windows(inspected)
            .into_iter()
            .filter_map(|w| self.score_window(scan, location, w, form, jndi_only, &java))
            .max_by(|a, b| a.score.total_cmp(&b.score))
    }
}

/// `s` cut into windows of at most `WINDOW` bytes. Neighbouring windows share at least
/// `OVERLAP` bytes, so a payload of up to `OVERLAP` bytes is whole in one of them wherever
/// it sits; a later window starts after a whitespace in the `WORD_SLACK` bytes before that
/// when there is one, so it begins at a word rather than in the middle of one.
pub(super) fn windows(s: &str) -> Vec<&str> {
    if s.len() <= WINDOW {
        return vec![s];
    }
    let mut out = Vec::new();
    let mut start = 0;
    loop {
        let end = floor_char(s, (start + WINDOW).min(s.len()));
        out.push(&s[start..end]);
        if end >= s.len() {
            return out;
        }
        // Searched backwards from `end - OVERLAP`, so the overlap can only grow: searched
        // forwards, a whitespace placed at the end of a window made the overlap 0 bytes,
        // and a payload split there was in neither window whole.
        let latest = floor_char(s, end - OVERLAP);
        let earliest = floor_char(s, latest - WORD_SLACK);
        start = s[earliest..latest]
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map_or(latest, |(i, c)| earliest + i + c.len_utf8());
    }
}
