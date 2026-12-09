//! The serialized-object reader's unit tests. Here: a writer of streams by the grammar
//! and the streams the tests share; beside it, the tests by subject.

use super::symbols::*;
use super::*;

mod inspector;
mod limits;
mod names;
mod verdicts;

/// Writes streams by the grammar, numbering handles as Java does.
struct Out {
    b: Vec<u8>,
    next: u32,
}

/// A field: type code, name, and for an object field its type (`Ljava/lang/String;`).
type Field<'a> = (u8, &'a str, &'a str);

impl Out {
    fn new() -> Self {
        Self {
            b: MAGIC.to_vec(),
            next: 0,
        }
    }
    fn u8(&mut self, x: u8) -> &mut Self {
        self.b.push(x);
        self
    }
    fn u16(&mut self, x: u16) -> &mut Self {
        self.b.extend(x.to_be_bytes());
        self
    }
    fn i32(&mut self, x: i32) -> &mut Self {
        self.b.extend(x.to_be_bytes());
        self
    }
    fn raw(&mut self, x: &[u8]) -> &mut Self {
        self.b.extend(x);
        self
    }
    fn utf(&mut self, s: &str) -> &mut Self {
        self.u16(s.len() as u16).raw(s.as_bytes())
    }
    fn handle(&mut self) -> u32 {
        self.next += 1;
        BASE_WIRE_HANDLE + self.next - 1
    }
    fn null(&mut self) -> &mut Self {
        self.u8(TC_NULL)
    }
    fn reference(&mut self, h: u32) -> &mut Self {
        self.u8(TC_REFERENCE).i32(h as i32)
    }
    fn end(&mut self) -> &mut Self {
        self.u8(TC_ENDBLOCKDATA)
    }
    fn string(&mut self, s: &str) -> u32 {
        self.u8(TC_STRING);
        let h = self.handle();
        self.utf(s);
        h
    }
    /// A class descriptor with an empty annotation; its superclass comes next.
    fn class(&mut self, name: &str, flags: u8, fields: &[Field]) -> u32 {
        self.u8(TC_CLASSDESC).utf(name).raw(&[0x5E; 8]);
        let h = self.handle();
        self.u8(flags).u16(fields.len() as u16);
        for &(code, field, ty) in fields {
            self.u8(code).utf(field);
            if matches!(code, b'L' | b'[') {
                self.string(ty);
            }
        }
        self.end();
        h
    }
    /// `TC_OBJECT` of a new class without a superclass; the object's data comes next.
    fn object(&mut self, name: &str, flags: u8, fields: &[Field]) -> u32 {
        self.u8(TC_OBJECT);
        let d = self.class(name, flags, fields);
        self.null();
        self.handle();
        d
    }
    /// A `HashMap` of strings (its `writeObject`: its fields, capacity and size as
    /// block data, then the keys and values).
    fn hash_map(&mut self, entries: &[(&str, &str)]) -> &mut Self {
        let f: &[Field] = &[(b'F', "loadFactor", ""), (b'I', "threshold", "")];
        self.object("java.util.HashMap", SER_WRITE, f);
        self.raw(&0.75f32.to_be_bytes()).i32(12);
        self.u8(TC_BLOCKDATA)
            .u8(8)
            .i32(16)
            .i32(entries.len() as i32);
        for (k, v) in entries {
            self.string(k);
            self.string(v);
        }
        self.end()
    }
}

const SER: u8 = SC_SERIALIZABLE;
const SER_WRITE: u8 = SC_SERIALIZABLE | SC_WRITE_METHOD;

fn base64(b: &[u8], url_safe: bool) -> String {
    let abc: &[u8] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut s = String::new();
    for chunk in b.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0u32, |n, (i, &x)| n | (u32::from(x) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            s.push(abc[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    while s.len() % 4 != 0 {
        s.push('=');
    }
    s
}

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    b.iter()
        .flat_map(|&x| {
            [
                D[usize::from(x >> 4)] as char,
                D[usize::from(x & 15)] as char,
            ]
        })
        .collect()
}

fn verdict(stream: &[u8]) -> Verdict {
    assess(&base64(stream, false), false)
}

fn map_of_strings() -> Vec<u8> {
    let mut o = Out::new();
    o.hash_map(&[("lang", "en"), ("theme", "dark")]);
    o.b
}

/// A site's own object, in the shape of the serialization proxies sites keep in a
/// cookie: a superclass with a field of its own, primitives, a UUID, a string, an
/// unmodifiable map of strings, an array of strings with a back-reference, an array of
/// ints, an enum and a class object; then a reset and a second top-level object.
fn site_object() -> Vec<u8> {
    let mut o = Out::new();
    o.u8(TC_OBJECT);
    o.class(
        "com.example.shop.Preferences$SerializedForm",
        SER,
        &[
            (b'I', "version", ""),
            (b'Z', "consent", ""),
            (b'L', "id", "Ljava/util/UUID;"),
            (b'L', "locale", "Ljava/lang/String;"),
            (b'L', "settings", "Ljava/util/Map;"),
            (b'[', "tags", "[Ljava/lang/String;"),
            (b'[', "scores", "[I"),
            (b'L', "theme", "Lcom/example/shop/Theme;"),
            (b'L', "kind", "Ljava/lang/Class;"),
        ],
    );
    o.class("com.example.shop.Base", SER, &[(b'J', "created", "")]);
    o.null();
    o.handle();
    // the superclass's data first, then the class's own
    o.raw(&[0, 0, 1, 0x8C, 0, 0, 0, 0]);
    o.i32(3).u8(1);
    let uuid: &[Field] = &[(b'J', "leastSigBits", ""), (b'J', "mostSigBits", "")];
    o.object("java.util.UUID", SER, uuid);
    o.raw(&[7; 16]);
    let locale = o.string("en-GB");
    let map: &[Field] = &[(b'L', "m", "Ljava/util/Map;")];
    o.object("java.util.Collections$UnmodifiableMap", SER, map);
    o.hash_map(&[("market", "GB"), ("channel", "web")]);
    o.u8(TC_ARRAY);
    o.class("[Ljava.lang.String;", SER, &[]);
    o.null();
    o.handle();
    o.i32(2);
    o.string("new");
    o.reference(locale);
    o.u8(TC_ARRAY);
    o.class("[I", SER, &[]);
    o.null();
    o.handle();
    o.i32(3).raw(&[0; 12]);
    o.u8(TC_ENUM);
    o.class("com.example.shop.Theme", SER | 0x10, &[]);
    o.class("java.lang.Enum", SER | 0x10, &[]);
    o.null();
    o.handle();
    o.string("DARK");
    o.u8(TC_CLASS);
    o.class("com.example.shop.Basket", SER, &[]);
    o.null();
    o.handle();
    o.u8(TC_RESET);
    o.next = 0;
    o.u8(TC_LONGSTRING).raw(&5u64.to_be_bytes()).raw(b"hello");
    o.b
}

/// A gadget chain's shape: an object of class `gadget` (one object field, null) as a
/// value of a HashMap.
fn holding(gadget: &str) -> Vec<u8> {
    let mut o = Out::new();
    let f: &[Field] = &[(b'F', "loadFactor", ""), (b'I', "threshold", "")];
    o.object("java.util.HashMap", SER_WRITE, f);
    o.raw(&0.75f32.to_be_bytes()).i32(12);
    o.u8(TC_BLOCKDATA).u8(8).i32(16).i32(1);
    o.string("k");
    o.object(gadget, SER, &[(b'L', "target", "Ljava/lang/Object;")]);
    o.null();
    o.end();
    o.b
}

/// Commons Collections through a proxied `Map`, the shape of the first published
/// chain: AnnotationInvocationHandler → Proxy(Map) → AnnotationInvocationHandler →
/// LazyMap → ChainedTransformer [ConstantTransformer(Runtime.class),
/// InvokerTransformer].
fn commons_collections_proxy() -> Vec<u8> {
    let handler: &[Field] = &[
        (b'L', "memberValues", "Ljava/util/Map;"),
        (b'L', "type", "Ljava/lang/Class;"),
    ];
    let mut o = Out::new();
    o.u8(TC_OBJECT);
    let aih = o.class(
        "sun.reflect.annotation.AnnotationInvocationHandler",
        SER_WRITE,
        handler,
    );
    o.null();
    o.handle();
    // memberValues: a proxy implementing Map
    o.u8(TC_OBJECT).u8(TC_PROXYCLASSDESC);
    o.handle();
    o.i32(1).utf("java.util.Map").end();
    let h: &[Field] = &[(b'L', "h", "Ljava/lang/reflect/InvocationHandler;")];
    o.class("java.lang.reflect.Proxy", SER, h);
    o.null();
    o.handle();
    // Proxy.h
    o.u8(TC_OBJECT).reference(aih);
    o.handle();
    let factory: &[Field] = &[(
        b'L',
        "factory",
        "Lorg/apache/commons/collections/Transformer;",
    )];
    o.object(
        "org.apache.commons.collections.map.LazyMap",
        SER_WRITE,
        factory,
    );
    let chain: &[Field] = &[(
        b'[',
        "iTransformers",
        "[Lorg/apache/commons/collections/Transformer;",
    )];
    o.object(
        "org.apache.commons.collections.functors.ChainedTransformer",
        SER,
        chain,
    );
    o.u8(TC_ARRAY);
    o.class("[Lorg.apache.commons.collections.Transformer;", SER, &[]);
    o.null();
    o.handle();
    o.i32(2);
    let constant: &[Field] = &[(b'L', "iConstant", "Ljava/lang/Object;")];
    o.object(
        "org.apache.commons.collections.functors.ConstantTransformer",
        SER,
        constant,
    );
    o.u8(TC_CLASS);
    o.class("java.lang.Runtime", 0, &[]);
    o.null();
    o.handle();
    let invoker: &[Field] = &[
        (b'[', "iArgs", "[Ljava/lang/Object;"),
        (b'L', "iMethodName", "Ljava/lang/String;"),
        (b'[', "iParamTypes", "[Ljava/lang/Class;"),
    ];
    o.object(
        "org.apache.commons.collections.functors.InvokerTransformer",
        SER,
        invoker,
    );
    o.null();
    o.string("getRuntime");
    o.null();
    // LazyMap.writeObject: the decorated map
    o.hash_map(&[]);
    o.end();
    // the inner handler's type and its writeObject's end, then the outer's
    o.u8(TC_CLASS);
    o.class("java.lang.annotation.Retention", 0, &[]);
    o.null();
    o.handle();
    o.end();
    o.u8(TC_CLASS);
    o.class("java.lang.Override", 0, &[]);
    o.null();
    o.handle();
    o.end();
    o.b
}

/// A dynamic proxy of an ordinary interface, its handler a class unknown here.
fn unknown_proxy() -> Vec<u8> {
    let mut o = Out::new();
    o.u8(TC_OBJECT).u8(TC_PROXYCLASSDESC);
    o.handle();
    o.i32(1).utf("java.lang.Comparable").end();
    let h: &[Field] = &[(b'L', "h", "Ljava/lang/reflect/InvocationHandler;")];
    o.class("java.lang.reflect.Proxy", SER, h);
    o.null();
    o.handle();
    o.object("com.example.Handler", SER, &[]);
    o.b
}
