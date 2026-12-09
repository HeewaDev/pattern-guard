//! The recorded requests: WCP's JSON files read as Python reads them, one record at a time.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// A JSON string as Python holds it after `json.load`: WTF-8 bytes, so a lone surrogate
/// escape (`"\ud800"`) survives reading and fails only where the client encodes it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Text(pub Vec<u8>);

impl Text {
    /// The string, unless it holds a lone surrogate.
    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
}

impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Text;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Text, E> {
                Ok(Text(v.to_vec()))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Text, E> {
                Ok(Text(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Text, E> {
                Ok(Text(v.as_bytes().to_vec()))
            }
        }
        // serde_json hands a string over as bytes without insisting on paired surrogates
        d.deserialize_bytes(V)
    }
}

/// One recorded request: `method`, `url`, `headers` (in file order; a repeated name keeps
/// its first place and its last value, as a Python dict does), `data` (the body).
#[derive(Debug, Default)]
pub struct Record {
    pub method: Text,
    pub url: Text,
    /// `None`: a JSON `null` value, which requests drops.
    pub headers: Vec<(Text, Option<Text>)>,
    /// `None`: a JSON `null` body (no body).
    pub data: Option<Text>,
}

impl<'de> Deserialize<'de> for Record {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Headers(Vec<(Text, Option<Text>)>);
        impl<'de> Deserialize<'de> for Headers {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = Headers;
                    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                        f.write_str("an object of header names and values")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Headers, A::Error> {
                        let mut out: Vec<(Text, Option<Text>)> = Vec::new();
                        while let Some(k) = m.next_key::<Text>()? {
                            let v: Option<Text> = m.next_value()?;
                            match out.iter_mut().find(|(n, _)| *n == k) {
                                Some(slot) => slot.1 = v,
                                None => out.push((k, v)),
                            }
                        }
                        Ok(Headers(out))
                    }
                }
                d.deserialize_map(V)
            }
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Record;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a recorded request (method, url, headers, data)")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Record, A::Error> {
                let mut r = Record::default();
                let mut have = [false; 4];
                while let Some(k) = m.next_key::<Text>()? {
                    match k.0.as_slice() {
                        b"method" => (r.method, have[0]) = (m.next_value()?, true),
                        b"url" => (r.url, have[1]) = (m.next_value()?, true),
                        b"headers" => (r.headers, have[2]) = (m.next_value::<Headers>()?.0, true),
                        b"data" => (r.data, have[3]) = (m.next_value()?, true),
                        _ => {
                            m.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                // the project's client reads all four (a missing one ends its run)
                if have != [true; 4] {
                    return Err(de::Error::custom(
                        "a recorded request without method, url, headers or data",
                    ));
                }
                Ok(r)
            }
        }
        d.deserialize_map(V)
    }
}

/// Reads a WCP file (a JSON list of records) one record at a time, calling `each` with its
/// index: memory stays at one record however large the file.
pub fn each_record<R: std::io::Read>(
    reader: R,
    each: &mut dyn FnMut(usize, Record),
) -> Result<(), serde_json::Error> {
    struct V<'a>(&'a mut dyn FnMut(usize, Record));
    impl<'de> Visitor<'de> for V<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a list of recorded requests")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            let mut i = 0;
            while let Some(r) = seq.next_element::<Record>()? {
                (self.0)(i, r);
                i += 1;
            }
            Ok(())
        }
    }
    let mut de = serde_json::Deserializer::from_reader(reader);
    de.deserialize_seq(V(each))?;
    de.end()
}
