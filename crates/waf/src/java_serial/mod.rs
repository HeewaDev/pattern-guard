//! Java serialized objects (`rO0AB…`, `aced0005…`), read by the grammar of the Java Object
//! Serialization Stream Protocol to tell an application's own objects from deserialization
//! attacks.
//!
//! The signature alone is no attack: sites keep their own objects in cookies and hidden
//! fields. An attack is an object graph whose classes act while `ObjectInputStream` reads
//! them: a gadget chain (Commons Collections transformers, `TemplatesImpl`,
//! `AnnotationInvocationHandler`, JNDI and RMI lookups, script closures...). So each stream a
//! value holds is decoded (base64 at each of the signature's three alignments, URL-safe
//! base64, hex) and parsed, and every class and proxy interface it names is checked against
//! the classes of known gadget chains:
//!
//! - a dangerous class, or any dynamic proxy (its invocation handler runs on every call:
//!   the trampoline of most chains), is a [`Verdict::Gadget`];
//! - a stream that parses to its end and names only ordinary classes is
//!   [`Verdict::Ordinary`];
//! - anything else (truncated, malformed, past the parser's limits, a signature the decoder
//!   cannot place) is [`Verdict::Unreadable`].
//!
//! The dangerous names are also searched for in every stream's decoded bytes, over-long
//! UTF-8 forms folded to ASCII (Java's `readUTF` takes `C1 81` for `A`). That covers a
//! stream that breaks after naming a gadget (Java has resolved the class by then), and bytes
//! this parser skips as field data that an application's own `readObject` may read as
//! objects.
//!
//! Bounded: the decoded stream, the nesting depth, class descriptors, handles, the length of
//! a class hierarchy and the parsing steps are capped; no allocation follows a length field.
//!
//! `decode.rs` finds the streams in a value and decodes them, `stream.rs` parses one by
//! the grammar (its terminal symbols in `symbols.rs`), `gadgets.rs` holds the classes of
//! known gadget chains and `names.rs` searches a stream's bytes for them.

use std::cell::Cell;

use crate::decode::decode_keep_case;

mod decode;
mod gadgets;
mod names;
mod stream;
mod symbols;
#[cfg(test)]
mod tests;

use decode::{Encoding, decode_base64, decode_hex, signature};
use names::names_a_gadget;
use stream::Parser;
use symbols::MAGIC;

/// What a value's serialized objects hold. Ordered: the worst of several streams wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Verdict {
    /// Every stream parsed to its end and names only ordinary classes.
    Ordinary,
    /// A stream that could not be read whole, and names no dangerous class.
    Unreadable,
    /// A stream names a class of a gadget chain, or holds a dynamic proxy.
    Gadget,
}

/// The verdict on one inspected value, worked out once (and only when asked) for all the
/// windows the value is inspected in.
pub(crate) struct Streams<'a> {
    value: &'a str,
    form: bool,
    verdict: Cell<Option<Verdict>>,
}

impl<'a> Streams<'a> {
    /// `value` as received (it is decoded like the inspected value: `form` = `+` is a space).
    pub(crate) fn new(value: &'a str, form: bool) -> Self {
        Self {
            value,
            form,
            verdict: Cell::new(None),
        }
    }

    pub(crate) fn verdict(&self) -> Verdict {
        if let Some(v) = self.verdict.get() {
            return v;
        }
        let v = assess(&decode_keep_case(self.value, self.form), self.form);
        self.verdict.set(Some(v));
        v
    }
}

/// Streams read per value at most; a value with more is unreadable.
const MAX_STREAMS: usize = 16;
/// Decoded bytes read per stream at most (a 64 KiB value of base64 is 48 KiB).
const MAX_STREAM_BYTES: usize = 128 * 1024;
/// Nested objects and class descriptors.
const MAX_DEPTH: usize = 100;
/// Class descriptors per stream.
const MAX_DESCS: usize = 4096;
/// Handles (objects, strings, classes, descriptors) per stream.
const MAX_HANDLES: usize = 1 << 16;
/// Classes in one object's hierarchy (it and its serializable superclasses).
const MAX_HIERARCHY: usize = 64;

/// The verdict on the streams in `text` (a value decoded, case kept). Every signature
/// counts, wherever it is (also inside a word); one inside the text of a stream already
/// read is that stream's data. No signature: unreadable.
pub(crate) fn assess(text: &str, form: bool) -> Verdict {
    let b = text.as_bytes();
    let mut worst: Option<Verdict> = None;
    let mut streams = 0;
    let mut i = 0;
    while i < b.len() {
        let Some(encoding) = signature(&b[i..]) else {
            i += 1;
            continue;
        };
        streams += 1;
        if streams > MAX_STREAMS {
            return Verdict::Unreadable;
        }
        let (bytes, end, whole) = match encoding {
            Encoding::Base64(skip) => decode_base64(b, i, skip, form),
            Encoding::Hex => decode_hex(b, i),
        };
        let v = match read(&bytes) {
            Verdict::Ordinary if !whole => Verdict::Unreadable,
            v => v,
        };
        if v == Verdict::Gadget {
            return v;
        }
        worst = Some(worst.map_or(v, |w| w.max(v)));
        i = end.max(i + 1);
    }
    worst.unwrap_or(Verdict::Unreadable)
}

/// The verdict on one stream's bytes (magic and version first).
fn read(bytes: &[u8]) -> Verdict {
    if !bytes.starts_with(&MAGIC) {
        return Verdict::Unreadable;
    }
    let mut p = Parser::new(bytes);
    let parsed = p.stream();
    if p.gadget || names_a_gadget(bytes) {
        Verdict::Gadget
    } else if parsed.is_ok() {
        Verdict::Ordinary
    } else {
        Verdict::Unreadable
    }
}
