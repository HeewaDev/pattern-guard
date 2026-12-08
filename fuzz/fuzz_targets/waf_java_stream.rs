//! The Java serialized-object reader: the input is a stream after its magic and version
//! (`AC ED 00 05`), encoded as the first byte picks (base64 at each of the signature's three
//! alignments, URL-safe base64, a form value whose `+` became a space, hex), then inspected
//! as a cookie or a body field. Must never panic; scores stay in 0–10.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use pattern_guard_waf::Inspector;

static WAF: LazyLock<Inspector> = LazyLock::new(Inspector::new);

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(b: &[u8], abc: &[u8; 64]) -> String {
    let mut s = String::with_capacity(b.len() / 3 * 4 + 4);
    for chunk in b.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0u32, |n, (i, &x)| n | (u32::from(x) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            s.push(abc[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let stream = [&[0xAC, 0xED, 0x00, 0x05][..], rest].concat();
    let (value, form) = match pick % 6 {
        0 => (base64(&stream, STD), false),
        // one byte before the stream: `+KztAA…` (the `+` keeps a word boundary)
        1 => (base64(&[&[0xF8][..], &stream].concat(), STD), false),
        // two bytes before it: `A/Cs7QAF…`
        2 => (base64(&[&[0x03, 0xF0][..], &stream].concat(), STD), false),
        3 => (base64(&stream, URL), false),
        4 => (base64(&stream, STD).replace('+', " "), true),
        _ => (stream.iter().map(|b| format!("{b:02x}")).collect(), false),
    };
    let location = if pick & 0x80 != 0 {
        "cookie:state"
    } else {
        "body:state"
    };
    if let Some(f) = WAF.inspect_value(location, &value, form) {
        assert!(
            (0.0..=10.0).contains(&f.score),
            "score {} out of range",
            f.score
        );
    }
});
