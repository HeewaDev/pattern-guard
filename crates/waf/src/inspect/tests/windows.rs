//! Long values cut into windows: every byte covered, neighbours overlapping.

use crate::inspect::limits::{OVERLAP, WINDOW, WORD_SLACK};
use crate::inspect::value::windows;

/// Byte offsets of `s`'s windows: (start, end) of each.
fn window_spans(s: &str) -> Vec<(usize, usize)> {
    windows(s)
        .iter()
        .map(|w| {
            let start = w.as_ptr() as usize - s.as_ptr() as usize;
            (start, start + w.len())
        })
        .collect()
}

/// Checks that the windows of `s` cover every byte, and that neighbours share at
/// least `OVERLAP` bytes (and not much more).
fn assert_windows_overlap(s: &str) {
    let spans = window_spans(s);
    assert!(spans.len() > 1);
    assert_eq!(spans[0].0, 0);
    assert_eq!(spans.last().unwrap().1, s.len());
    for (a, b) in spans.iter().zip(&spans[1..]) {
        assert!(b.1 - b.0 <= WINDOW && b.1 > b.0);
        assert!(b.0 > a.0, "no progress");
        let shared = a.1.saturating_sub(b.0);
        assert!(
            (OVERLAP..=OVERLAP + WORD_SLACK + 6).contains(&shared),
            "windows {a:?} and {b:?} share {shared} bytes"
        );
    }
}

#[test]
fn windows_cover_every_byte_with_overlap() {
    let ascii = "word ".repeat(10_000);
    let dense = "x".repeat(50_000);
    let multibyte = "Grüße, 日本語のテキスト。".repeat(2_000);
    for s in [ascii.as_str(), dense.as_str(), multibyte.as_str()] {
        assert_windows_overlap(s);
    }
    assert_eq!(windows("short"), vec!["short"]);
}

/// The overlap used to shrink to 0 bytes when the only whitespace near a boundary was
/// the last byte of a window (`admin' --` with its space at byte 8191 was in neither
/// window whole). Whitespace at every offset around the boundary keeps the overlap at
/// `OVERLAP` bytes or more, and a payload of up to `OVERLAP` bytes at every offset
/// around it is whole in a window.
#[test]
fn overlap_has_a_lower_bound_wherever_the_whitespace_is() {
    let boundary = WINDOW;
    let worst = boundary - OVERLAP - WORD_SLACK - 8..boundary + 8;
    for ws in worst.clone() {
        for c in [" ", "\t", "\u{3000}"] {
            let mut s = "a".repeat(3 * WINDOW);
            s.replace_range(ws..ws + 1, c);
            assert_windows_overlap(&s);
        }
    }
    // several whitespaces, one of them at the end of the first window
    let mut s = "a".repeat(3 * WINDOW);
    for ws in [
        boundary - 1,
        boundary - OVERLAP + 1,
        boundary - OVERLAP - WORD_SLACK,
    ] {
        s.replace_range(ws..ws + 1, " ");
    }
    assert_windows_overlap(&s);
    for len in [9, OVERLAP] {
        for at in boundary - OVERLAP - 16..boundary + 16 {
            let mut s = "a".repeat(3 * WINDOW);
            s.replace_range(at..at + len, &"b".repeat(len));
            // the payload's own whitespace where the old search would have cut
            s.replace_range(at + 1..at + 2, " ");
            let whole = window_spans(&s)
                .iter()
                .any(|&(start, end)| start <= at && at + len <= end);
            assert!(whole, "a {len}-byte payload at {at} is split");
        }
    }
}
