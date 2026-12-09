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

use std::cell::Cell;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

use crate::decode::decode_keep_case;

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

// Terminal symbols and constants (Java Object Serialization Specification, 6.4.2).
const MAGIC: [u8; 4] = [0xAC, 0xED, 0x00, 0x05];
const TC_NULL: u8 = 0x70;
const TC_REFERENCE: u8 = 0x71;
const TC_CLASSDESC: u8 = 0x72;
const TC_OBJECT: u8 = 0x73;
const TC_STRING: u8 = 0x74;
const TC_ARRAY: u8 = 0x75;
const TC_CLASS: u8 = 0x76;
const TC_BLOCKDATA: u8 = 0x77;
const TC_ENDBLOCKDATA: u8 = 0x78;
const TC_RESET: u8 = 0x79;
const TC_BLOCKDATALONG: u8 = 0x7A;
const TC_EXCEPTION: u8 = 0x7B;
const TC_LONGSTRING: u8 = 0x7C;
const TC_PROXYCLASSDESC: u8 = 0x7D;
const TC_ENUM: u8 = 0x7E;
const BASE_WIRE_HANDLE: u32 = 0x7E_0000;
const SC_WRITE_METHOD: u8 = 0x01;
const SC_SERIALIZABLE: u8 = 0x02;
const SC_EXTERNALIZABLE: u8 = 0x04;
const SC_BLOCK_DATA: u8 = 0x08;

/// Classes that act while being deserialized, or lead to classes that do: the classes of
/// known gadget chains, lower-cased. An entry ending in `.` or `$` is a package or an outer
/// class (every class in it); any other is one class and its nested classes (`name$…`).
const DANGEROUS: &[&str] = &[
    // Commons Collections 3 and 4: transformers, factories and closures that call any
    // method, and the maps, entries and comparators that call them
    "org.apache.commons.collections.functors.",
    "org.apache.commons.collections4.functors.",
    "org.apache.commons.collections.keyvalue.tiedmapentry",
    "org.apache.commons.collections4.keyvalue.tiedmapentry",
    "org.apache.commons.collections.map.lazymap",
    "org.apache.commons.collections4.map.lazymap",
    "org.apache.commons.collections.map.transformedmap",
    "org.apache.commons.collections4.map.transformedmap",
    "org.apache.commons.collections.map.defaultedmap",
    "org.apache.commons.collections4.map.defaultedmap",
    "org.apache.commons.collections.comparators.transformingcomparator",
    "org.apache.commons.collections4.comparators.transformingcomparator",
    // Commons BeanUtils: a comparator that calls any getter (`getOutputProperties`)
    "org.apache.commons.beanutils.beancomparator",
    // XSLT templates that define a class from bytecode in the stream
    "com.sun.org.apache.xalan.internal.xsltc.trax.templatesimpl",
    "com.sun.org.apache.xalan.internal.xsltc.trax.traxfilter",
    "org.apache.xalan.xsltc.trax.templatesimpl",
    "org.apache.xalan.xsltc.trax.traxfilter",
    "com.sun.org.apache.bcel.internal.util.classloader",
    "org.apache.bcel.util.classloader",
    // JDK invocation handlers and the classes that start a chain from `readObject`
    "sun.reflect.annotation.annotationinvocationhandler",
    "javax.management.badattributevalueexpexception",
    "javax.management.openmbean.compositedatainvocationhandler",
    "java.beans.eventhandler",
    "java.beans.beancontext.beancontextsupport",
    "javax.swing.event.eventlistenerlist",
    "javax.swing.uidefaults",
    "sun.swing.swinglazyvalue",
    "com.sun.org.apache.xpath.internal.objects.xstring",
    "java.security.signedobject",
    "java.rmi.marshalledobject",
    // a Class object for the classes the chains call
    "java.lang.runtime",
    "java.lang.processbuilder",
    "java.net.urlclassloader",
    "javax.script.",
    // `URL.hashCode` resolves the host: the blind probe for this vulnerability (URLDNS)
    "java.net.url",
    // JNDI lookups
    "com.sun.rowset.jdbcrowsetimpl",
    "com.sun.jndi.",
    "javax.naming.",
    "org.apache.naming.resourceref",
    "org.apache.naming.factory.",
    "org.apache.xbean.naming.",
    "org.springframework.jndi.",
    "org.springframework.transaction.jta.jtatransactionmanager",
    // RMI: remote references that connect out (JRMP)
    "sun.rmi.",
    "java.rmi.server.remoteobjectinvocationhandler",
    "java.rmi.server.unicastremoteobject",
    "java.rmi.activation.",
    "javax.management.remote.rmi.",
    // Groovy
    "org.codehaus.groovy.runtime.methodclosure",
    "org.codehaus.groovy.runtime.convertedclosure",
    "org.codehaus.groovy.runtime.conversionhandler",
    // Spring
    "org.springframework.core.serializabletypewrapper$",
    "org.springframework.beans.factory.objectfactory",
    "org.springframework.beans.factory.support.autowireutils$",
    "org.springframework.beans.factory.config.propertypathfactorybean",
    "org.springframework.aop.framework.jdkdynamicaopproxy",
    "org.springframework.aop.support.defaultbeanfactorypointcutadvisor",
    // C3P0: a data source that loads a class from a URL
    "com.mchange.v2.c3p0.",
    "com.mchange.v2.naming.",
    // ROME: beans whose `toString` / `hashCode` call every getter
    "com.sun.syndication.feed.impl.",
    "com.rometools.rome.feed.impl.",
    // Hibernate: getters called through component types
    "org.hibernate.tuple.component.",
    "org.hibernate.engine.spi.typedvalue",
    "org.hibernate.type.componenttype",
    "org.hibernate.property.basicpropertyaccessor$",
    "org.hibernate.property.access.spi.gettermethodimpl",
    // script engines: Jython, BeanShell, Clojure, Mozilla Rhino
    "org.python.core.",
    "bsh.xthis",
    "bsh.namespace",
    "bsh.interpreter",
    "bsh.bshmethod",
    "clojure.core$",
    "clojure.main$",
    "clojure.inspector.",
    "org.mozilla.javascript.",
    // Vaadin, Wicket and Commons FileUpload (file writes), MyFaces (EL), JBoss / Weld
    // interceptors, AspectJ (file writes), Click
    "com.vaadin.data.util.nestedmethodproperty",
    "com.vaadin.data.util.propertysetitem",
    "org.apache.wicket.util.upload.diskfileitem",
    "org.apache.commons.fileupload.disk.diskfileitem",
    "org.apache.myfaces.view.facelets.el.valueexpressionmethodexpression",
    "org.jboss.interceptor.",
    "org.jboss.weld.interceptor.",
    "org.aspectj.weaver.tools.cache.simplecache$",
    "org.apache.click.control.column$columncomparator",
    // JSON libraries whose `toString` calls every getter
    "com.fasterxml.jackson.databind.node.pojonode",
    "com.alibaba.fastjson.jsonarray",
    "com.alibaba.fastjson.jsonobject",
    "com.alibaba.fastjson2.jsonarray",
    "com.alibaba.fastjson2.jsonobject",
];

/// Whether `name` (lower-cased; an array class's element class counts) is dangerous.
fn dangerous(name: &str) -> bool {
    let mut n = name;
    if n.starts_with('[') {
        n = n.trim_start_matches('[');
        n = n
            .strip_prefix('l')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(n);
    }
    DANGEROUS.iter().any(|e| {
        if e.ends_with('.') || e.ends_with('$') {
            n.starts_with(e)
        } else {
            n.starts_with(e) && matches!(n.as_bytes().get(e.len()), None | Some(b'$'))
        }
    })
}

/// Whether `bytes` hold a dangerous name anywhere (a class name ending there or at a `$`),
/// over-long UTF-8 forms of ASCII folded.
fn names_a_gadget(bytes: &[u8]) -> bool {
    static NAMES: OnceLock<AhoCorasick> = OnceLock::new();
    let ac = NAMES.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(DANGEROUS)
            .expect("gadget class names compile")
    });
    let folded;
    let bytes = if bytes.iter().any(|&b| matches!(b, 0xC0 | 0xC1 | 0xE0)) {
        folded = fold_overlong(bytes);
        &folded
    } else {
        bytes
    };
    ac.find_overlapping_iter(bytes).any(|m| {
        let e = DANGEROUS[m.pattern().as_usize()];
        e.ends_with('.')
            || e.ends_with('$')
            || !bytes
                .get(m.end())
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    })
}

/// `bytes` with every over-long two- or three-byte UTF-8 form of an ASCII character
/// (`C1 81`, `E0 81 81` for `A`) replaced by that character.
fn fold_overlong(bytes: &[u8]) -> Vec<u8> {
    let cont = |i: usize| bytes.get(i).filter(|b| *b & 0xC0 == 0x80).map(|b| b & 0x3F);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, 0xC0 | 0xC1) {
            if let Some(c) = cont(i + 1) {
                out.push(((b & 0x1F) << 6) | c);
                i += 2;
                continue;
            }
        } else if b == 0xE0 {
            if let (Some(c1 @ 0..=1), Some(c2)) = (cont(i + 1), cont(i + 2)) {
                out.push((c1 << 6) | c2);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

/// How a stream is written in text.
#[derive(Debug, Clone, Copy)]
enum Encoding {
    /// Base64, the signature's first character holding this many bits of the byte before
    /// the stream (0 for `rO0AB`, 2 for `KztAA`, 4 for `Cs7QAF`).
    Base64(u32),
    Hex,
}

/// The encoding of a stream whose signature starts `s` (the signatures of the
/// `java_serialized_object` indicator).
fn signature(s: &[u8]) -> Option<Encoding> {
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

/// The bytes of the base64 run at `start`, the first `skip` bits dropped: the bytes, the
/// run's end, and whether it was decoded whole (not cut at `MAX_STREAM_BYTES`). Standard
/// and URL-safe alphabets, line breaks skipped (MIME, `sun.misc.BASE64Encoder`); in a form
/// value a space is a `+` the form decoding turned into one.
fn decode_base64(b: &[u8], start: usize, skip: u32, form: bool) -> (Vec<u8>, usize, bool) {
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
fn decode_hex(b: &[u8], start: usize) -> (Vec<u8>, usize, bool) {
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

/// Why a stream was not read to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// The bytes ended first.
    Truncated,
    /// Bytes the grammar doesn't allow (or Java refuses).
    Malformed,
    /// Past one of the parser's caps.
    Limit,
}

type Parsed<T> = Result<T, Stop>;

/// What a handle stands for: a class descriptor (its index), a string, or anything else.
const HANDLE_STRING: u32 = u32::MAX - 1;
const HANDLE_OTHER: u32 = u32::MAX;

/// What an array holds.
#[derive(Debug, Clone, Copy)]
enum Element {
    /// Primitives of this many bytes.
    Primitive(u8),
    Object,
}

/// A class descriptor, as much of it as reading objects of the class needs.
#[derive(Debug, Clone, Copy)]
struct Desc {
    flags: u8,
    /// Bytes of the primitive fields' values.
    primitive_bytes: u32,
    /// Object (and array) fields.
    object_fields: u32,
    /// The superclass's descriptor.
    superclass: Option<u32>,
    /// For an array class, what it holds.
    array: Option<Element>,
    /// Read whole: its fields and superclass are known.
    complete: bool,
}

/// Bytes of a primitive field's value by its type code.
fn primitive_size(code: u8) -> Option<u8> {
    match code {
        b'B' | b'Z' => Some(1),
        b'C' | b'S' => Some(2),
        b'I' | b'F' => Some(4),
        b'J' | b'D' => Some(8),
        _ => None,
    }
}

/// Recursive descent over the stream grammar, collecting whether a dangerous class or a
/// proxy was named.
struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
    steps: usize,
    max_steps: usize,
    handles: Vec<u32>,
    descs: Vec<Desc>,
    gadget: bool,
}

impl<'a> Parser<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self {
            b,
            pos: 0,
            depth: 0,
            steps: 0,
            // linear in the input: every token takes a step and a byte at least, but an
            // object of a deep hierarchy takes two steps per class without consuming bytes
            max_steps: 2 * b.len() + 4096,
            handles: Vec::new(),
            descs: Vec::new(),
            gadget: false,
        }
    }

    fn step(&mut self) -> Parsed<()> {
        self.steps += 1;
        if self.steps > self.max_steps {
            return Err(Stop::Limit);
        }
        Ok(())
    }

    fn take(&mut self, n: u64) -> Parsed<&'a [u8]> {
        let left = (self.b.len() - self.pos) as u64;
        if n > left {
            self.pos = self.b.len();
            return Err(Stop::Truncated);
        }
        let s = &self.b[self.pos..self.pos + n as usize];
        self.pos += n as usize;
        Ok(s)
    }

    fn u8(&mut self) -> Parsed<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Parsed<u16> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn i32(&mut self) -> Parsed<i32> {
        let s = self.take(4)?;
        Ok(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Parsed<u64> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }

    /// `(utf)`: a modified UTF-8 string of up to 65 535 bytes, skipped.
    fn skip_utf(&mut self) -> Parsed<()> {
        let n = self.u16()?;
        self.take(u64::from(n)).map(drop)
    }

    /// A class or interface name, lower-cased; a dangerous one is noted.
    fn class_name(&mut self) -> Parsed<()> {
        let n = self.u16()?;
        let bytes = self.take(u64::from(n))?;
        let name = modified_utf8_lower(bytes).ok_or(Stop::Malformed)?;
        if dangerous(&name) {
            self.gadget = true;
        }
        Ok(())
    }

    /// `newHandle`: the next handle stands for `what`.
    fn assign(&mut self, what: u32) -> Parsed<()> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(Stop::Limit);
        }
        self.handles.push(what);
        Ok(())
    }

    /// `prevObject`: what the handle after `TC_REFERENCE` stands for.
    fn reference(&mut self) -> Parsed<u32> {
        let h = self.i32()? as u32;
        let i = h.wrapping_sub(BASE_WIRE_HANDLE) as usize;
        self.handles.get(i).copied().ok_or(Stop::Malformed)
    }

    /// `f` one level deeper.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Parsed<T>) -> Parsed<T> {
        if self.depth >= MAX_DEPTH {
            return Err(Stop::Limit);
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    /// `stream: magic version contents`, every byte of it. A stream without contents is
    /// not a whole one.
    fn stream(&mut self) -> Parsed<()> {
        self.pos = MAGIC.len();
        if self.pos == self.b.len() {
            return Err(Stop::Truncated);
        }
        while self.pos < self.b.len() {
            self.step()?;
            match self.u8()? {
                tc @ (TC_BLOCKDATA | TC_BLOCKDATALONG) => self.block_data(tc)?,
                // (Java resets only between top-level objects)
                TC_RESET => self.handles.clear(),
                tc => self.object(tc)?,
            }
        }
        Ok(())
    }

    /// `blockdata` after its type code: primitive data, skipped.
    fn block_data(&mut self, tc: u8) -> Parsed<()> {
        let n = if tc == TC_BLOCKDATA {
            u64::from(self.u8()?)
        } else {
            u64::try_from(self.i32()?).map_err(|_| Stop::Malformed)?
        };
        self.take(n).map(drop)
    }

    /// `classAnnotation` / `objectAnnotation`: contents up to `TC_ENDBLOCKDATA`.
    fn annotation(&mut self) -> Parsed<()> {
        loop {
            self.step()?;
            match self.u8()? {
                TC_ENDBLOCKDATA => return Ok(()),
                tc @ (TC_BLOCKDATA | TC_BLOCKDATALONG) => self.block_data(tc)?,
                tc => self.object(tc)?,
            }
        }
    }

    /// `object` after its type code.
    fn object(&mut self, tc: u8) -> Parsed<()> {
        self.nested(|p| match tc {
            TC_NULL => Ok(()),
            TC_REFERENCE => p.reference().map(drop),
            TC_CLASSDESC => p.class_desc().map(drop),
            TC_PROXYCLASSDESC => p.proxy_desc().map(drop),
            TC_STRING | TC_LONGSTRING => p.string(tc),
            TC_OBJECT => {
                let d = p.desc()?.ok_or(Stop::Malformed)?;
                p.assign(HANDLE_OTHER)?;
                p.class_data(d)
            }
            TC_ARRAY => {
                let d = p.desc()?.ok_or(Stop::Malformed)?;
                p.assign(HANDLE_OTHER)?;
                p.array(d)
            }
            TC_CLASS => {
                p.desc()?.ok_or(Stop::Malformed)?;
                p.assign(HANDLE_OTHER)
            }
            TC_ENUM => {
                p.desc()?.ok_or(Stop::Malformed)?;
                p.assign(HANDLE_OTHER)?;
                p.type_string()
            }
            // `TC_EXCEPTION reset (Throwable)object reset`: the writer failed, but the
            // exception object is read (and its classes resolved) all the same
            TC_EXCEPTION => {
                p.handles.clear();
                let tc = p.u8()?;
                p.object(tc)?;
                p.handles.clear();
                Ok(())
            }
            _ => Err(Stop::Malformed),
        })
    }

    /// `newString` after its type code, skipped.
    fn string(&mut self, tc: u8) -> Parsed<()> {
        self.assign(HANDLE_STRING)?;
        if tc == TC_STRING {
            self.skip_utf()
        } else {
            let n = self.u64()?;
            self.take(n).map(drop)
        }
    }

    /// A field's type (`className1`) or an enum constant's name: a string, a reference to
    /// one, or null.
    fn type_string(&mut self) -> Parsed<()> {
        match self.u8()? {
            TC_NULL => Ok(()),
            TC_REFERENCE if self.reference()? == HANDLE_STRING => Ok(()),
            tc @ (TC_STRING | TC_LONGSTRING) => self.string(tc),
            _ => Err(Stop::Malformed),
        }
    }

    /// `classDesc`: a new class descriptor, a reference to one, or null.
    fn desc(&mut self) -> Parsed<Option<u32>> {
        match self.u8()? {
            TC_NULL => Ok(None),
            TC_CLASSDESC => self.nested(Self::class_desc).map(Some),
            TC_PROXYCLASSDESC => self.nested(Self::proxy_desc).map(Some),
            TC_REFERENCE => match self.reference()? {
                h if (h as usize) < self.descs.len() => Ok(Some(h)),
                _ => Err(Stop::Malformed),
            },
            _ => Err(Stop::Malformed),
        }
    }

    fn new_desc(&mut self, d: Desc) -> Parsed<u32> {
        if self.descs.len() >= MAX_DESCS {
            return Err(Stop::Limit);
        }
        self.descs.push(d);
        let i = (self.descs.len() - 1) as u32;
        self.assign(i)?;
        Ok(i)
    }

    /// `TC_CLASSDESC className serialVersionUID newHandle classDescInfo`.
    fn class_desc(&mut self) -> Parsed<u32> {
        let (b, start) = (self.b, self.pos);
        self.class_name()?;
        let name = &b[start + 2..self.pos];
        let array = match name {
            [b'[', b'L' | b'[', ..] => Some(Element::Object),
            [b'[', code, ..] => primitive_size(*code).map(Element::Primitive),
            _ => None,
        };
        self.take(8)?;
        let i = self.new_desc(Desc {
            flags: 0,
            primitive_bytes: 0,
            object_fields: 0,
            superclass: None,
            array,
            complete: false,
        })?;
        let flags = self.u8()?;
        let (mut primitive_bytes, mut object_fields) = (0u32, 0u32);
        for _ in 0..self.u16()? {
            self.step()?;
            let code = self.u8()?;
            self.skip_utf()?;
            if matches!(code, b'L' | b'[') {
                self.type_string()?;
                object_fields += 1;
            } else {
                let size = primitive_size(code).ok_or(Stop::Malformed)?;
                // Java refuses a primitive field after an object field ("illegal field order")
                if object_fields > 0 {
                    return Err(Stop::Malformed);
                }
                primitive_bytes += u32::from(size);
            }
        }
        self.annotation()?;
        let superclass = self.desc()?;
        self.descs[i as usize] = Desc {
            flags,
            primitive_bytes,
            object_fields,
            superclass,
            array,
            complete: true,
        };
        Ok(i)
    }

    /// `TC_PROXYCLASSDESC newHandle proxyClassDescInfo`: a dynamic proxy class.
    fn proxy_desc(&mut self) -> Parsed<u32> {
        self.gadget = true;
        let i = self.new_desc(Desc {
            flags: SC_SERIALIZABLE,
            primitive_bytes: 0,
            object_fields: 0,
            superclass: None,
            array: None,
            complete: false,
        })?;
        let n = self.i32()?;
        if !(0..=65_535).contains(&n) {
            return Err(Stop::Malformed);
        }
        for _ in 0..n {
            self.step()?;
            self.class_name()?;
        }
        self.annotation()?;
        let superclass = self.desc()?;
        let d = &mut self.descs[i as usize];
        d.superclass = superclass;
        d.complete = true;
        Ok(i)
    }

    /// `classdata[]` of an object of class `d`: for each class of its hierarchy, top-most
    /// first, its fields' values and what its `writeObject` wrote; or what an
    /// externalizable class's `writeExternal` wrote.
    fn class_data(&mut self, d: u32) -> Parsed<()> {
        let mut chain = [0u32; MAX_HIERARCHY];
        let mut n = 0;
        let mut next = Some(d);
        while let Some(c) = next {
            self.step()?;
            let desc = &self.descs[c as usize];
            if !desc.complete {
                return Err(Stop::Malformed);
            }
            if n == MAX_HIERARCHY {
                // (also a hierarchy that loops)
                return Err(Stop::Limit);
            }
            chain[n] = c;
            n += 1;
            next = desc.superclass;
        }
        let flags = self.descs[d as usize].flags;
        if flags & SC_EXTERNALIZABLE != 0 {
            // without block data (protocol version 1) only the class's `readExternal`
            // knows where its data ends
            if flags & SC_BLOCK_DATA == 0 {
                return Err(Stop::Malformed);
            }
            return self.annotation();
        }
        for &c in chain[..n].iter().rev() {
            self.step()?;
            let desc = self.descs[c as usize];
            if desc.flags & SC_SERIALIZABLE == 0 {
                continue;
            }
            self.take(u64::from(desc.primitive_bytes))?;
            for _ in 0..desc.object_fields {
                self.step()?;
                let tc = self.u8()?;
                self.object(tc)?;
            }
            if desc.flags & SC_WRITE_METHOD != 0 {
                self.annotation()?;
            }
        }
        Ok(())
    }

    /// `(int)<size> values[size]` of an array of class `d`.
    fn array(&mut self, d: u32) -> Parsed<()> {
        let size = u64::try_from(self.i32()?).map_err(|_| Stop::Malformed)?;
        match self.descs[d as usize].array {
            Some(Element::Primitive(bytes)) => self.take(size * u64::from(bytes)).map(drop),
            Some(Element::Object) => {
                for _ in 0..size {
                    self.step()?;
                    let tc = self.u8()?;
                    self.object(tc)?;
                }
                Ok(())
            }
            None => Err(Stop::Malformed),
        }
    }
}

/// Modified UTF-8 as Java's `readUTF` reads it (over-long forms accepted), ASCII lower-cased;
/// `None` where Java refuses it.
fn modified_utf8_lower(b: &[u8]) -> Option<String> {
    let mut s = String::with_capacity(b.len());
    let cont = |i: usize| {
        b.get(i)
            .filter(|c| *c & 0xC0 == 0x80)
            .map(|c| u32::from(c & 0x3F))
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (code, len) = match c >> 4 {
            0..=7 => (u32::from(c), 1),
            12 | 13 => ((u32::from(c & 0x1F) << 6) | cont(i + 1)?, 2),
            14 => (
                (u32::from(c & 0x0F) << 12) | (cont(i + 1)? << 6) | cont(i + 2)?,
                3,
            ),
            _ => return None,
        };
        s.push(char::from_u32(code).map_or('\u{FFFD}', |ch| ch.to_ascii_lowercase()));
        i += len;
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Inspector;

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
            let n = (chunk.iter().enumerate())
                .fold(0u32, |n, (i, &x)| n | (u32::from(x) << (16 - 8 * i)));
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

    #[test]
    fn ordinary_objects_parse_whole() {
        for stream in [map_of_strings(), site_object()] {
            let mut p = Parser::new(&stream);
            assert_eq!(p.stream(), Ok(()));
            assert!(!p.gadget);
            assert_eq!(read(&stream), Verdict::Ordinary);
        }
    }

    #[test]
    fn gadget_chains_are_named() {
        let chain = commons_collections_proxy();
        let mut p = Parser::new(&chain);
        // read to its end, not only searched for a name
        assert_eq!(p.stream(), Ok(()));
        assert!(p.gadget);
        assert_eq!(read(&chain), Verdict::Gadget);
        assert_eq!(read(&unknown_proxy()), Verdict::Gadget, "any dynamic proxy");
        // a class of each family, as the chains name them
        for gadget in [
            "org.apache.commons.collections.functors.InvokerTransformer",
            "org.apache.commons.collections4.functors.InstantiateTransformer",
            "org.apache.commons.collections.keyvalue.TiedMapEntry",
            "org.apache.commons.collections4.comparators.TransformingComparator",
            "org.apache.commons.beanutils.BeanComparator",
            "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
            "sun.reflect.annotation.AnnotationInvocationHandler",
            "javax.management.BadAttributeValueExpException",
            "com.sun.rowset.JdbcRowSetImpl",
            "com.sun.jndi.rmi.registry.ReferenceWrapper",
            "java.rmi.server.RemoteObjectInvocationHandler",
            "sun.rmi.server.UnicastRef",
            "org.codehaus.groovy.runtime.MethodClosure",
            "org.codehaus.groovy.runtime.ConvertedClosure",
            "org.springframework.core.SerializableTypeWrapper$MethodInvokeTypeProvider",
            "org.springframework.aop.framework.JdkDynamicAopProxy",
            "com.mchange.v2.c3p0.PoolBackedDataSource",
            "com.sun.syndication.feed.impl.ObjectBean",
            "com.rometools.rome.feed.impl.ToStringBean",
            "org.hibernate.engine.spi.TypedValue",
            "org.python.core.PyFunction",
            "bsh.XThis$Handler",
            "clojure.core$comp$fn__4727",
            "com.vaadin.data.util.NestedMethodProperty",
            "org.apache.wicket.util.upload.DiskFileItem",
            "org.mozilla.javascript.NativeJavaObject",
            "org.apache.myfaces.view.facelets.el.ValueExpressionMethodExpression",
            "java.net.URL",
            "[Lorg.apache.commons.collections.functors.InvokerTransformer;",
        ] {
            assert_eq!(read(&holding(gadget)), Verdict::Gadget, "{gadget}");
        }
        // names that only start like a dangerous class
        for ordinary in [
            "java.net.URLish",
            "com.example.TemplatesImplementation",
            "org.apache.commons.collections.map.LazyMapper",
        ] {
            assert_eq!(read(&holding(ordinary)), Verdict::Ordinary, "{ordinary}");
        }
    }

    #[test]
    fn every_encoding_is_read() {
        for (stream, want) in [
            (site_object(), Verdict::Ordinary),
            (commons_collections_proxy(), Verdict::Gadget),
        ] {
            let b64 = base64(&stream, false);
            assert!(b64.starts_with("rO0AB"));
            assert_eq!(assess(&b64, false), want, "base64");
            assert_eq!(assess(&base64(&stream, true), false), want, "URL-safe");
            // a form value: `+` arrives as a space
            assert!(b64.contains('+'));
            assert_eq!(assess(&b64.replace('+', " "), true), want, "form");
            let mime: Vec<&str> = (b64.as_bytes().chunks(76))
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            assert_eq!(assess(&mime.join("\r\n"), false), want, "MIME");
            assert_eq!(assess(&hex(&stream), false), want, "hex");
            let upper = hex(&stream).to_uppercase();
            assert_eq!(assess(&upper, false), want, "upper-case hex");
            // the two other alignments: the stream after one or two bytes, the base64 of
            // those cut off (`KztAAV…`, `Cs7QAF…`) or not (`+KztAAV…`, `A/Cs7QAF…`)
            for (prefix, signature) in [(&[0xF8u8][..], "KztAAV"), (&[0x03, 0xF0], "Cs7QAF")] {
                let shifted = base64(&[prefix, &stream].concat(), false);
                let at = shifted.find(signature).unwrap();
                assert!(at > 0);
                assert_eq!(assess(&shifted, false), want, "{signature} inside");
                assert_eq!(assess(&shifted[at..], false), want, "{signature}");
            }
            let json = format!("{{\"note\":\"x\",\"state\":\"{b64}\"}}");
            assert_eq!(assess(&json, false), want, "in JSON");
        }
    }

    #[test]
    fn what_cannot_be_read_whole_is_unreadable() {
        // the signature alone (the CRS regression tests), or with nothing after it
        for v in [
            "rO0ABQ",
            "rO0ABQ==",
            "KztAAU",
            "Cs7QAF",
            "aced0005",
            "x rO0AB y",
        ] {
            assert_eq!(assess(v, false), Verdict::Unreadable, "{v}");
        }
        // no signature here (a decoding showed it to the caller)
        assert_eq!(assess("r%4F0AB", false), Verdict::Unreadable);
        let site = site_object();
        for cut in [5, 20, site.len() / 2, site.len() - 1] {
            assert_eq!(verdict(&site[..cut]), Verdict::Unreadable, "cut at {cut}");
        }
        let trailing = [&site[..], &[0x01, 0x02]].concat();
        assert_eq!(verdict(&trailing), Verdict::Unreadable, "bytes after it");
        // an unknown type code, an unknown field type, a reference to nothing
        let mut o = Out::new();
        o.u8(0x42);
        assert_eq!(verdict(&o.b), Verdict::Unreadable);
        let mut o = Out::new();
        o.object("com.example.A", SER, &[(b'Q', "q", "")]);
        assert_eq!(verdict(&o.b), Verdict::Unreadable);
        let mut o = Out::new();
        o.reference(BASE_WIRE_HANDLE + 3);
        assert_eq!(verdict(&o.b), Verdict::Unreadable);
        // a class name Java's readUTF refuses (a lone continuation byte)
        let mut o = Out::new();
        o.u8(TC_OBJECT).u8(TC_CLASSDESC).u16(2).raw(&[b'a', 0x80]);
        assert_eq!(verdict(&o.b), Verdict::Unreadable);
        // externalizable without block data: only the class's readExternal knows more
        let mut o = Out::new();
        o.object("com.example.Ext", SC_EXTERNALIZABLE, &[]);
        o.raw(&[1, 2, 3]);
        assert_eq!(verdict(&o.b), Verdict::Unreadable);
        // ...with block data it reads
        let mut o = Out::new();
        o.object("com.example.Ext", SC_EXTERNALIZABLE | SC_BLOCK_DATA, &[]);
        o.u8(TC_BLOCKDATA).u8(3).raw(&[1, 2, 3]).end();
        assert_eq!(verdict(&o.b), Verdict::Ordinary);
        // a primitive field after an object field: Java refuses the class
        let mut o = Out::new();
        let f: &[Field] = &[(b'L', "o", "Ljava/lang/Object;"), (b'I', "i", "")];
        o.object("com.example.B", SER, f);
        assert_eq!(verdict(&o.b), Verdict::Unreadable);
        // more streams in one value than are read
        let one = base64(&map_of_strings(), false);
        assert_eq!(
            assess(&vec![one.as_str(); MAX_STREAMS].join(" "), false),
            Verdict::Ordinary
        );
        let many = vec![one.as_str(); MAX_STREAMS + 1].join(" ");
        assert_eq!(assess(&many, false), Verdict::Unreadable);
    }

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

    #[test]
    fn the_inspector_blocks_gadgets_and_passes_ordinary_objects() {
        let waf = Inspector::new();
        let java = |f: Option<crate::Finding>| {
            f.filter(|f| f.class == crate::AttackClass::JavaInjection)
                .map(|f| (f.score, f.indicators))
        };
        let site = base64(&site_object(), false);
        // a cookie (form-decoded: `+` is a space) and a form field (`+` escaped)
        let cookie = waf.inspect_value("cookie:prefs", &site, true);
        assert_eq!(java(cookie), None);
        let field = waf.inspect_value("body:state", &site.replace('+', "%2B"), true);
        assert_eq!(java(field), None);
        // paranoia 2 keeps the old rule: any serialized object
        let strict = crate::InspectLimits::default().with_paranoia(2);
        let f = waf.inspect_value_with("cookie:prefs", &site, true, strict);
        assert_eq!(java(f), Some((8.0, vec!["java_serialized_object"])));
        // a gadget chain blocks; a stream that can't be read keeps the old score
        let chain = base64(&commons_collections_proxy(), false);
        let f = waf.inspect_value("cookie:prefs", &chain, true);
        assert_eq!(java(f), Some((9.0, vec!["java_serialized_gadget"])));
        let f = waf.inspect_value("query:test", "rO0ABQ", true);
        assert_eq!(java(f), Some((8.0, vec!["java_serialized_object"])));
        // a signature that only a base64 decoding shows (encoded twice) is not read
        let twice = base64(site.as_bytes(), false);
        let f = waf.inspect_value("body:state", &twice, false);
        assert_eq!(java(f).map(|(s, _)| s), Some(8.0));
        // a value inspected in several windows is read whole: an ordinary object of over
        // 16 KiB passes, a gadget after it is found
        let mut o = Out::new();
        let entries: Vec<(String, String)> = (0..600)
            .map(|i| (format!("key{i}"), format!("value number {i}")))
            .collect();
        let entries: Vec<(&str, &str)> = (entries.iter())
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        o.hash_map(&entries);
        let big = base64(&o.b, false);
        assert!(big.len() > 16 * 1024);
        assert_eq!(java(waf.inspect_value("body:state", &big, false)), None);
        let both = format!("{big} {chain}");
        let f = waf.inspect_value("body:state", &both, false);
        assert_eq!(java(f).map(|(s, _)| s), Some(9.0));
        // the regression tests' shapes: the signature alone, in names and values
        for (location, v) in [
            ("body:test", "KztAAU"),
            ("query-name", "Cs7QAF"),
            ("cookie:test", "rO0ABQ"),
            ("header:x-anything", "rO0ABQ"),
        ] {
            let f = waf.inspect_value(location, v, true);
            assert!(f.is_some_and(|f| f.score >= 8.0), "{location} {v}");
        }
    }
}
