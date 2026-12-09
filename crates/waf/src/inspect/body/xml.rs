//! XML bodies: every attribute value and text, as the value the application reads.

use std::hash::BuildHasher;

use crate::inspect::scan::Scan;
use crate::inspect::text::truncate;
use crate::inspect::{Finding, Inspector};

impl Inspector {
    /// Every attribute value of an XML document at `body:<attribute name>`, and every
    /// text at `body:<element name>` (as a form field is at `body:<field>`), each inspected
    /// once per name and value in a request.
    pub(super) fn inspect_xml(&self, scan: &Scan, text: &str, out: &mut Vec<Finding>) {
        crate::xml::values(text, |name, value| {
            if scan.limited.get() {
                return;
            }
            let location = match truncate(name, 64) {
                "" => "body".to_string(),
                n => format!("body:{n}"),
            };
            let h = self.hasher.hash_one((2u8, &location, value));
            if scan.clean_values.borrow().contains(&h) {
                return;
            }
            match self.scan_value(scan, &location, value, false) {
                Some(f) => out.push(f),
                None => {
                    scan.clean_values.borrow_mut().insert(h);
                }
            }
        });
    }
}
