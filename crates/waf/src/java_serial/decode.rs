//! A stream's signature in text, and decoding its run of base64 or hex.

use super::MAX_STREAM_BYTES;

/// How a stream is written in text.
#[derive(Debug, Clone, Copy)]
pub(super) enum Encoding {
    /// Base64, the signature's first character holding this many bits of the byte before
    /// the stream (0 for `rO0AB`, 2 for `KztAA`, 4 for `Cs7QAF`).
    Base64(u32),
    Hex,
}

/// The encoding of a stream whose signature starts `s` (the signatures of the
/// `java_serialized_object` indicator).
pub(super) fn signature(s: &[u8]) -> Option<Encoding> {
    if s.starts_with(b"rO0AB") {
        Some(Encoding::Base64(0))
    } else if s.starts_with(b"KztAA") {
        Some(Encoding::Base64(2))
    } else if s.starts_with(b"Cs7QAF") {
        Some(Encoding::Base64(4))
    } else if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"aced0005") {
        Some(Encoding::Hex)
    } else {
        None
    }
}

/// The bytes of the base64 run at `start`, the first `skip` bits dropped: the bytes, the
/// run's end, and whether it was decoded whole (not cut at `MAX_STREAM_BYTES`). Standard
/// and URL-safe alphabets, line breaks skipped (MIME, `sun.misc.BASE64Encoder`); in a form
/// value a space is a `+` the form decoding turned into one.
pub(super) fn decode_base64(
    b: &[u8],
    start: usize,
    skip: u32,
    form: bool,
) -> (Vec<u8>, usize, bool) {
    const LINE: u8 = 64;
    const SPACE: u8 = 65;
    const END: u8 = 66;
    static VALUES: [u8; 256] = {
        let mut t = [END; 256];
        let mut c = 0;
        while c < 26 {
            t[b'A' as usize + c] = c as u8;
            t[b'a' as usize + c] = c as u8 + 26;
            if c < 10 {
                t[b'0' as usize + c] = c as u8 + 52;
            }
            c += 1;
        }
        t[b'+' as usize] = 62;
        t[b'-' as usize] = 62;
        t[b'/' as usize] = 63;
        t[b'_' as usize] = 63;
        t[b'\r' as usize] = LINE;
        t[b'\n' as usize] = LINE;
        t[b' ' as usize] = SPACE;
        t
    };
    let mut out = Vec::with_capacity((b.len().saturating_sub(start) * 3 / 4).min(MAX_STREAM_BYTES));
    let (mut acc, mut bits, mut skip) = (0u32, 0u32, skip);
    let mut i = start;
    while i < b.len() {
        let v = match VALUES[b[i] as usize] {
            LINE => {
                i += 1;
                continue;
            }
            SPACE if form => 62,
            v if v < 64 => v,
            _ => break,
        };
        i += 1;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if skip > 0 {
            let d = skip.min(bits);
            bits -= d;
            skip -= d;
        }
        acc &= (1 << bits) - 1;
        if bits >= 8 {
            if out.len() == MAX_STREAM_BYTES {
                return (out, i, false);
            }
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (out, i, true)
}

/// The bytes of the hex run at `start` (see [`decode_base64`]).
pub(super) fn decode_hex(b: &[u8], start: usize) -> (Vec<u8>, usize, bool) {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::new();
    let mut i = start;
    while let (Some(h), Some(l)) = (
        b.get(i).copied().and_then(digit),
        b.get(i + 1).copied().and_then(digit),
    ) {
        if out.len() == MAX_STREAM_BYTES {
            return (out, i, false);
        }
        out.push((h << 4) | l);
        i += 2;
    }
    // an odd digit left over ends the run too
    if b.get(i).copied().and_then(digit).is_some() {
        i += 1;
    }
    (out, i, true)
}
