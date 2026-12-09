//! XML external entities.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn xxe() -> Vec<Indicator> {
    vec![
        // ---- XML external entities ----
        i(Xxe, "entity_declaration", 6.0, r"<!entity\b"),
        i(
            Xxe,
            "external_entity",
            4.0,
            r"<!entity[^>]*\b(system|public)\b",
        ),
        i(Xxe, "doctype_subset", 3.0, r"<!doctype[^>]*\["),
        i(Xxe, "xinclude", 5.0, r"xi:include|xmlns:xi\s*="),
        // an XInclude element that fetches a document: the parser reads it in
        i(
            Xxe,
            "xinclude_href",
            3.0,
            r"<\s*xi:include\b[^>]*\bhref\s*=",
        ),
    ]
}
