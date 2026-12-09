//! JSON fields read by path in one pass, without building a tree.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// The scalar (string, number or boolean) at each of `paths` in the JSON `text`. One
/// pass: values off the wanted paths are skipped without being built. A syntax error
/// keeps what was found before it.
pub(super) fn json_fields(text: &str, paths: &[&[String]]) -> Vec<Option<String>> {
    let root = PathNode::build(paths);
    let mut out = vec![None; paths.len()];
    let mut de = serde_json::Deserializer::from_str(text);
    let _ = Seek {
        node: &root,
        out: &mut out,
    }
    .deserialize(&mut de);
    out
}

/// The wanted JSON paths as a tree.
#[derive(Default)]
struct PathNode<'a> {
    /// The path ending here.
    slot: Option<usize>,
    /// Every path ending in this subtree, cleared when a later duplicate key replaces it.
    below: Vec<usize>,
    children: Vec<(&'a str, PathNode<'a>)>,
}

impl<'a> PathNode<'a> {
    fn build(paths: &[&'a [String]]) -> Self {
        let mut root = PathNode::default();
        for (i, path) in paths.iter().enumerate() {
            let mut node = &mut root;
            for seg in path.iter() {
                node.below.push(i);
                let at = match node.children.iter().position(|(k, _)| k == seg) {
                    Some(at) => at,
                    None => {
                        node.children.push((seg.as_str(), PathNode::default()));
                        node.children.len() - 1
                    }
                };
                node = &mut node.children[at].1;
            }
            node.below.push(i);
            node.slot = Some(i);
        }
        root
    }

    fn child(&self, key: &str) -> Option<&PathNode<'a>> {
        self.children
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, n)| n)
    }

    fn element(&self, index: usize) -> Option<&PathNode<'a>> {
        self.children
            .iter()
            .find(|(k, _)| k.parse::<usize>() == Ok(index))
            .map(|(_, n)| n)
    }

    fn last_element(&self) -> Option<usize> {
        self.children
            .iter()
            .filter_map(|(k, _)| k.parse::<usize>().ok())
            .max()
    }

    fn clear(&self, out: &mut [Option<String>]) {
        for &i in &self.below {
            out[i] = None;
        }
    }
}

/// Visits one JSON value at `node`, recording the scalars that end a wanted path.
struct Seek<'n, 'a, 'o> {
    node: &'n PathNode<'a>,
    out: &'o mut [Option<String>],
}

impl Seek<'_, '_, '_> {
    fn scalar(self, value: impl FnOnce() -> String) {
        if let Some(i) = self.node.slot {
            self.out[i] = Some(value());
        }
    }
}

impl<'de> DeserializeSeed<'de> for Seek<'_, '_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seek<'_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<(), E> {
        self.scalar(|| v.to_string());
        Ok(())
    }

    fn visit_i64<E>(self, v: i64) -> Result<(), E> {
        self.scalar(|| v.to_string());
        Ok(())
    }

    fn visit_u64<E>(self, v: u64) -> Result<(), E> {
        self.scalar(|| v.to_string());
        Ok(())
    }

    fn visit_f64<E>(self, v: f64) -> Result<(), E> {
        self.scalar(|| {
            serde_json::Number::from_f64(v)
                .map(|n| n.to_string())
                .unwrap_or_default()
        });
        Ok(())
    }

    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        self.scalar(|| v.to_string());
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Seek { node, out } = self;
        while let Some(child) = map.next_key_seed(Key(node))? {
            match child {
                Some(n) => {
                    n.clear(out);
                    map.next_value_seed(Seek {
                        node: n,
                        out: &mut *out,
                    })?;
                }
                None => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Seek { node, out } = self;
        let last = node.last_element();
        let mut index = 0usize;
        loop {
            let child = last
                .filter(|&l| index <= l)
                .and_then(|_| node.element(index));
            let more = match child {
                Some(n) => {
                    n.clear(out);
                    seq.next_element_seed(Seek {
                        node: n,
                        out: &mut *out,
                    })?
                    .is_some()
                }
                None => seq.next_element::<IgnoredAny>()?.is_some(),
            };
            if !more {
                return Ok(());
            }
            index += 1;
        }
    }
}

/// An object key: the matching child of the node, without copying the key.
struct Key<'n, 'a>(&'n PathNode<'a>);

impl<'de, 'n, 'a> DeserializeSeed<'de> for Key<'n, 'a> {
    type Value = Option<&'n PathNode<'a>>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'n, 'a> Visitor<'_> for Key<'n, 'a> {
    type Value = Option<&'n PathNode<'a>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object key")
    }

    fn visit_str<E>(self, k: &str) -> Result<Self::Value, E> {
        Ok(self.0.child(k))
    }
}
