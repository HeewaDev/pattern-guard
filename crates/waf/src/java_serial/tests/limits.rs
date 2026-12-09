//! The caps on hostile streams, a small stack, and the time a 64 KiB value takes.

use super::*;
use crate::java_serial::stream::Stop;

#[test]
fn limits_hold_on_hostile_streams() {
    // nesting far past the depth limit: arrays of Object in arrays of Object
    let mut o = Out::new();
    o.u8(TC_ARRAY);
    let d = o.class("[Ljava.lang.Object;", SER, &[]);
    o.null();
    o.handle();
    o.i32(1);
    for _ in 0..20_000 {
        o.u8(TC_ARRAY).reference(d).i32(1);
    }
    o.null();
    assert_eq!(Parser::new(&o.b).stream(), Err(Stop::Limit));
    assert_eq!(read(&o.b), Verdict::Unreadable);
    // superclass descriptors nested past the limit
    let mut o = Out::new();
    o.u8(TC_OBJECT);
    for i in 0..20_000 {
        o.class(&format!("c{i}"), SER, &[]);
    }
    assert_eq!(Parser::new(&o.b).stream(), Err(Stop::Limit));
    // a class that is its own superclass
    let mut o = Out::new();
    o.u8(TC_OBJECT);
    let d = o.class("com.example.Loop", SER, &[]);
    o.reference(d);
    o.handle();
    assert_eq!(Parser::new(&o.b).stream(), Err(Stop::Limit));
    // huge declared lengths: nothing is allocated for them, the bytes run out
    let huge: [&[u8]; 7] = [
        &[
            TC_LONGSTRING,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
        ],
        &[TC_BLOCKDATALONG, 0x7F, 0xFF, 0xFF, 0xFF],
        &[TC_STRING, 0xFF, 0xFF],
        &[TC_PROXYCLASSDESC, 0x00, 0x00, 0xFF, 0xFF],
        &[
            TC_OBJECT,
            TC_CLASSDESC,
            0,
            1,
            b'a',
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            SER,
            0xFF,
            0xFF,
        ],
        &[
            TC_ARRAY,
            TC_CLASSDESC,
            0,
            2,
            b'[',
            b'J',
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            SER,
            0,
            0,
            TC_ENDBLOCKDATA,
            TC_NULL,
            0x7F,
            0xFF,
            0xFF,
            0xFF,
        ],
        &[
            TC_ARRAY,
            TC_CLASSDESC,
            0,
            2,
            b'[',
            b'L',
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            SER,
            0,
            0,
            TC_ENDBLOCKDATA,
            TC_NULL,
            0x7F,
            0xFF,
            0xFF,
            0xFF,
        ],
    ];
    for tail in huge {
        let s = [&MAGIC[..], tail].concat();
        assert_eq!(Parser::new(&s).stream(), Err(Stop::Truncated), "{tail:x?}");
    }
    // negative lengths
    let negative: [&[u8]; 2] = [
        &[TC_BLOCKDATALONG, 0xFF, 0xFF, 0xFF, 0xFF],
        &[TC_PROXYCLASSDESC, 0xFF, 0, 0, 0],
    ];
    for tail in negative {
        let s = [&MAGIC[..], tail].concat();
        assert_eq!(Parser::new(&s).stream(), Err(Stop::Malformed), "{tail:x?}");
    }
    // many objects of a deep hierarchy: the steps run out before the bytes
    let mut o = Out::new();
    o.u8(TC_OBJECT);
    for i in 0..MAX_HIERARCHY - 1 {
        o.class(&format!("c{i}"), SER, &[]);
    }
    o.null();
    o.handle();
    for _ in 0..20_000 {
        o.u8(TC_OBJECT).reference(BASE_WIRE_HANDLE);
    }
    let mut p = Parser::new(&o.b);
    assert_eq!(p.stream(), Err(Stop::Limit));
    assert!(p.pos < o.b.len());
    // a decoded stream past the cap is not read as a whole one
    let mut o = Out::new();
    o.u8(TC_BLOCKDATALONG).i32(MAX_STREAM_BYTES as i32);
    o.raw(&vec![0; MAX_STREAM_BYTES]);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
}

#[test]
fn deep_nesting_fits_a_small_stack() {
    // just under the depth limit, on a thread with a quarter of a Tokio worker's stack
    let mut o = Out::new();
    o.u8(TC_ARRAY);
    let d = o.class("[Ljava.lang.Object;", SER, &[]);
    o.null();
    o.handle();
    o.i32(1);
    for _ in 0..MAX_DEPTH - 2 {
        o.u8(TC_ARRAY).reference(d).i32(1);
    }
    o.null();
    let s = o.b;
    let r = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || Parser::new(&s).stream())
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(r, Ok(()));
}

/// Time to read a 64 KiB value of base64 (the default `max_value_len`): an ordinary
/// object, and the costliest shape per byte (objects of a 63-class hierarchy, which
/// spend parsing steps without consuming bytes).
/// `cargo test --release -p pattern-guard-waf --lib -- --ignored measure_64_kib --nocapture`
#[test]
#[ignore]
fn measure_64_kib_stream() {
    let mut o = Out::new();
    let entries: Vec<(String, String)> = (0..1700)
        .map(|i| (format!("key{i}"), format!("value number {i}")))
        .collect();
    let entries: Vec<(&str, &str)> = (entries.iter())
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    o.hash_map(&entries);
    let ordinary = base64(&o.b, false);
    let mut o = Out::new();
    o.u8(TC_OBJECT);
    for i in 0..MAX_HIERARCHY - 1 {
        o.class(&format!("c{i}"), SER, &[]);
    }
    o.null();
    o.handle();
    while o.b.len() + 6 <= 48 * 1024 {
        o.u8(TC_OBJECT).reference(BASE_WIRE_HANDLE);
    }
    let deep = base64(&o.b, false);
    let n = 200;
    let time = |f: &dyn Fn()| {
        let t = std::time::Instant::now();
        for _ in 0..n {
            f();
        }
        t.elapsed() / n
    };
    for (name, value, want) in [
        ("ordinary HashMap", &ordinary, Verdict::Ordinary),
        ("deep hierarchy", &deep, Verdict::Unreadable),
    ] {
        assert!(
            (56 * 1024..=64 * 1024).contains(&value.len()),
            "{}",
            value.len()
        );
        assert_eq!(assess(value, false), want);
        let (bytes, _, _) = decode_base64(value.as_bytes(), 0, 0, false);
        let all = time(&|| {
            std::hint::black_box(assess(value, false));
        });
        let decode = time(&|| {
            std::hint::black_box(decode_base64(value.as_bytes(), 0, 0, false));
        });
        let parse = time(&|| {
            let _ = std::hint::black_box(Parser::new(&bytes).stream());
        });
        let search = time(&|| {
            std::hint::black_box(names_a_gadget(&bytes));
        });
        println!(
            "{name}, {} B: {all:?} (decode {decode:?}, parse {parse:?}, name search {search:?})",
            value.len()
        );
    }
}
