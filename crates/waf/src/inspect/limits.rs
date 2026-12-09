//! A request's budgets: the caps a caller sets ([`InspectLimits`]) and the bounds the
//! inspector keeps to whatever they are.

use std::time::Duration;

/// Values inspected per request at most (JSON strings inspected clean once are not
/// counted again). Past this the request gets an
/// `inspection_limit` finding (7), so padding can't push a payload past an uninspected
/// limit, and an attacker can't buy unbounded work with one request.
pub(super) const MAX_VALUES: usize = 8192;

/// Values longer than this are inspected in overlapping windows of this size (up to
/// `Inspector::max_value_len`): decoding and the analysers stay as fast per byte as on
/// short values, and a payload behind padding is still inspected.
pub(super) const WINDOW: usize = 8 * 1024;

/// Bytes neighbouring windows share at least, so a payload of up to this many bytes that
/// straddles a window boundary is whole in the next window.
pub(super) const OVERLAP: usize = 1024;

/// How much further back a window may start so that it starts at a word: neighbouring
/// windows share between `OVERLAP` and about `OVERLAP + WORD_SLACK` bytes.
pub(super) const WORD_SLACK: usize = 256;

/// Time a request may spend in the combined indicator automaton before its remaining
/// values are matched one regex at a time (see [`Inspector::indicator_matches`]).
///
/// [`Inspector::indicator_matches`]: super::Inspector::indicator_matches
pub(super) const SET_BUDGET: Duration = Duration::from_millis(2);

/// JSON nested deeper than this is not walked; the request gets a `json_too_deep`
/// finding (7) instead of being skipped silently.
pub(super) const MAX_JSON_DEPTH: usize = 64;

/// Input caps for one request. [`Inspector::inspect`] takes them from the inspector's
/// fields; [`Inspector::inspect_with`] takes them from the caller, so one inspector (which
/// is expensive to build) can serve callers whose caps differ or change at run time.
///
/// Start from [`InspectLimits::default`] and change what differs, with the `with_*`
/// methods or by assigning a field: more caps may be added.
///
/// [`Inspector::inspect`]: super::Inspector::inspect
/// [`Inspector::inspect_with`]: super::Inspector::inspect_with
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InspectLimits {
    /// See [`Inspector::max_value_len`](super::Inspector::max_value_len).
    pub max_value_len: usize,
    /// See [`Inspector::max_body_len`](super::Inspector::max_body_len).
    pub max_body_len: usize,
    /// See [`Inspector::max_file_len`](super::Inspector::max_file_len).
    pub max_file_len: usize,
    /// See [`Inspector::flag_oversize`](super::Inspector::flag_oversize).
    pub flag_oversize: bool,
    /// Paranoia level, 1 (default) to 4: from 2, the strict indicators count too (what
    /// CRS flags at its default level but real users also send: `$a(1)`, `~+`, `${x}`,
    /// `onabc=`, bare SQL function calls, a command line as a whole value).
    pub paranoia: u8,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_value_len: 64 * 1024,
            max_body_len: 64 * 1024,
            max_file_len: 64 * 1024,
            flag_oversize: true,
            paranoia: 1,
        }
    }
}

impl InspectLimits {
    /// These limits with `max_value_len` = `n`.
    #[must_use]
    pub fn with_max_value_len(mut self, n: usize) -> Self {
        self.max_value_len = n;
        self
    }

    /// These limits with `max_body_len` = `n`.
    #[must_use]
    pub fn with_max_body_len(mut self, n: usize) -> Self {
        self.max_body_len = n;
        self
    }

    /// These limits with `max_file_len` = `n`.
    #[must_use]
    pub fn with_max_file_len(mut self, n: usize) -> Self {
        self.max_file_len = n;
        self
    }

    /// These limits with `flag_oversize` = `on`.
    #[must_use]
    pub fn with_flag_oversize(mut self, on: bool) -> Self {
        self.flag_oversize = on;
        self
    }

    /// These limits at paranoia level `level` (clamped to 1–4).
    #[must_use]
    pub fn with_paranoia(mut self, level: u8) -> Self {
        self.paranoia = level.clamp(1, 4);
        self
    }
}

/// Why a body was not inspected whole (the `inspection_limit` finding's sample).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyLimit {
    /// A body of parameters longer than `max_body_len`.
    Body,
    /// Multipart fields, part names and file names longer than `max_body_len` together.
    Fields,
    /// More multipart fields or parts than the parser reads.
    Parts,
    /// A multipart part's header block longer than the parser reads.
    PartHeaders,
}

/// Longest [`Finding::sample`]: the decoded value is cut to this many bytes (on a character
/// boundary, without a marker), so a sample of nearly this length may end mid-value.
///
/// [`Finding::sample`]: super::Finding::sample
pub const SAMPLE_BYTES: usize = 160;
