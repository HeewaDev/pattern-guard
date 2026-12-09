//! The stream grammar: a recursive-descent [`Parser`] that reads a stream to its end
//! within the caps, noting whether it names a dangerous class or a proxy.

use super::gadgets::dangerous;
use super::names::modified_utf8_lower;
use super::symbols::*;
use super::{MAX_DEPTH, MAX_DESCS, MAX_HANDLES, MAX_HIERARCHY};

/// Why a stream was not read to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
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
pub(super) struct Parser<'a> {
    b: &'a [u8],
    pub(super) pos: usize,
    depth: usize,
    steps: usize,
    max_steps: usize,
    handles: Vec<u32>,
    descs: Vec<Desc>,
    pub(super) gadget: bool,
}

impl<'a> Parser<'a> {
    pub(super) fn new(b: &'a [u8]) -> Self {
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
    pub(super) fn stream(&mut self) -> Parsed<()> {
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
