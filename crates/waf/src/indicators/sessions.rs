//! Session fixation: setting the victim's cookie.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn session_fixation() -> Vec<Indicator> {
    vec![
        // ---- session fixation: setting the victim's cookie (CRS 943100) ----
        i(
            SessionFixation,
            "cookie_setting",
            7.0,
            r"\.cookie\b.*?;\W*?(expires|domain)\W*?=|\bhttp-equiv\W+set-cookie\b",
        ),
    ]
}
