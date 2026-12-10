//! One request's inspection state: its budget, exclusions and observer, and what it has
//! seen so far.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::time::Duration;

use super::ValueView;
use super::limits::{BodyLimit, InspectLimits};
use crate::exclusion::Exclusion;
use crate::indicators::AttackClass;

/// A caller's closure that sees every inspected value (see [`Inspector::inspect_observed`]).
///
/// [`Inspector::inspect_observed`]: super::Inspector::inspect_observed
type Observer<'o> = RefCell<&'o mut dyn FnMut(&ValueView<'_>)>;

/// Per-request inspection state.
#[derive(Default)]
pub(super) struct Scan<'o> {
    pub(super) limits: InspectLimits,
    /// Indicators left out at some locations ([`Inspector::inspect_excluding`]), and
    /// which of them left something out.
    ///
    /// [`Inspector::inspect_excluding`]: super::Inspector::inspect_excluding
    pub(super) exclusions: &'o [&'o Exclusion],
    pub(super) exclusions_used: RefCell<Vec<bool>>,
    pub(super) observer: Option<Observer<'o>>,
    pub(super) values: Cell<usize>,
    pub(super) set_time: Cell<Duration>,
    pub(super) limited: Cell<bool>,
    pub(super) too_deep: Cell<bool>,
    /// The body was not inspected whole.
    pub(super) oversize_body: Cell<Option<BodyLimit>>,
    /// Location of the first value longer than `max_value_len`: the rest of it was not
    /// inspected.
    pub(super) oversize_value: RefCell<Option<String>>,
    /// The text being inspected may be up to this many times longer than the bytes it was
    /// decoded from (invalid UTF-8 becomes U+FFFD, 3 bytes; UTF-16 CJK text grows by
    /// half): `max_value_len` applies to the bytes received, not to their decoded text.
    pub(super) expansion: Cell<usize>,
    /// Inspecting a text file upload's content: files may hold NUL bytes, fields can't.
    pub(super) in_file: Cell<bool>,
    /// The body is a browser's CSP violation report and nothing else (`reports.rs`): the
    /// addresses in it are where the browser was stopped from going, not where the server
    /// is asked to go.
    pub(super) csp_report: Cell<bool>,
    /// Bytes of text file uploads inspected so far. They share a budget of
    /// `max_file_len`, so a body of many large text files costs no more than one file.
    pub(super) file_bytes: Cell<usize>,
    /// Keyed hashes of JSON strings and XML values already inspected clean in this
    /// request: bulk JSON and XML repeat their keys (and many values) thousands of times,
    /// and a JSON string's result doesn't depend on where it appears, so each is inspected
    /// once (an XML value once per attribute or element name, which is its location). The
    /// hash key is random per process, so a collision can't be forged to skip a payload.
    pub(super) clean_values: RefCell<HashSet<u64>>,
}

impl Scan<'_> {
    pub(super) fn new(limits: InspectLimits) -> Self {
        Self {
            limits,
            expansion: Cell::new(1),
            ..Self::default()
        }
    }

    /// Whether an exclusion leaves out `indicator` (of `class`) at `location` (and
    /// notes which).
    pub(super) fn excluded(&self, location: &str, indicator: &str, class: AttackClass) -> bool {
        let Some(i) = (self.exclusions.iter()).position(|e| e.excludes(location, indicator, class))
        else {
            return false;
        };
        let mut used = self.exclusions_used.borrow_mut();
        if used.len() < self.exclusions.len() {
            used.resize(self.exclusions.len(), false);
        }
        used[i] = true;
        true
    }

    /// Whether `location` is a field of a browser's CSP violation report, at paranoia 1,
    /// where an internal address is logged rather than blocked (see `score/analysers.rs`).
    pub(super) fn in_csp_report(&self, location: &str) -> bool {
        self.csp_report.get() && self.limits.paranoia < 2 && location.starts_with("json")
    }

    pub(super) fn body_limit(&self, why: BodyLimit) {
        if self.oversize_body.get().is_none() {
            self.oversize_body.set(Some(why));
        }
    }
}
