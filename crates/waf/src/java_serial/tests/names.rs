//! Gadget names found by the byte search: named before a stream breaks, written in
//! over-long UTF-8, in bytes the parse skips.

use super::*;
use crate::java_serial::names::modified_utf8_lower;

#[test]
fn a_gadget_named_before_the_stream_breaks_still_counts() {
    let chain = commons_collections_proxy();
    let name = b"InvokerTransformer";
    let at = chain.windows(name.len()).position(|w| w == name).unwrap();
    // cut right after the class name, or garbage instead of the rest
    let cut = &chain[..at + name.len()];
    assert_eq!(verdict(cut), Verdict::Gadget);
    assert_eq!(verdict(&[cut, &[0x42; 9]].concat()), Verdict::Gadget);
    // cut inside the name: classes named before it count
    assert_eq!(verdict(&chain[..at + 5]), Verdict::Gadget);
}

#[test]
fn over_long_utf8_names_are_read_as_java_reads_them() {
    // `InvokerTransformer` with every letter in a two-byte (C1 xx) or three-byte
    // (E0 81 xx) over-long form: Java's readUTF accepts both
    for three in [false, true] {
        let mut name = b"org.apache.commons.collections.functors.".to_vec();
        for c in "InvokerTransformer".bytes() {
            if three {
                name.extend([0xE0, 0x80 | (c >> 6), 0x80 | (c & 0x3F)]);
            } else {
                name.extend([0xC0 | (c >> 6), 0x80 | (c & 0x3F)]);
            }
        }
        let decoded = modified_utf8_lower(&name).unwrap();
        assert!(decoded.ends_with("invokertransformer"), "{decoded}");
        let mut o = Out::new();
        o.u8(TC_OBJECT).u8(TC_CLASSDESC);
        o.u16(name.len() as u16).raw(&name).raw(&[0; 8]);
        o.handle();
        o.u8(SER).u16(0).end().null();
        o.handle();
        assert!(!names_a_gadget(&o.b[..20]), "no name before folding");
        let mut p = Parser::new(&o.b);
        assert_eq!(p.stream(), Ok(()));
        assert!(p.gadget, "the parse decodes the name");
        assert!(names_a_gadget(&o.b), "the byte search folds it");
        assert_eq!(read(&o.b), Verdict::Gadget);
    }
}

#[test]
fn a_gadget_in_bytes_the_parse_skips_is_found() {
    // A class that declares 40 long fields and has a writeObject: the parse skips 320
    // bytes as their values. An application class whose readObject doesn't call
    // defaultReadObject reads those bytes as objects instead: here a TemplatesImpl.
    let mut hidden = Out::new();
    hidden.b.clear();
    hidden.object(
        "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
        SER,
        &[],
    );
    let names: Vec<String> = (0..40).map(|i| format!("f{i}")).collect();
    let fields: Vec<Field> = names.iter().map(|n| (b'J', n.as_str(), "")).collect();
    let mut o = Out::new();
    o.object("com.example.Holder", SER_WRITE, &fields);
    let mut values = hidden.b.clone();
    values.resize(320, 0);
    o.raw(&values).end();
    let mut p = Parser::new(&o.b);
    assert_eq!(p.stream(), Ok(()));
    assert!(!p.gadget, "the parse sees primitive data");
    assert_eq!(
        read(&o.b),
        Verdict::Gadget,
        "the byte search sees the class"
    );
}
