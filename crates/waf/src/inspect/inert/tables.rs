//! Markdown table rows: their pipes separate cells, they pipe nothing into a command.

/// A Markdown table row: starts and ends with `|`, with at least two cells and no other
/// shell separator.
pub(in crate::inspect) fn is_table_row(v: &str) -> bool {
    let t = v.trim();
    t.len() >= 3
        && t.starts_with('|')
        && t.ends_with('|')
        && t.matches('|').count() >= 3
        && !t.contains([';', '&', '`', '$', '\n'])
}
