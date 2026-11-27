//! A bounded JSON walker that tolerates a truncated document: it calls back for every
//! value with its path (`user.email`, `items[].sku`, `[]` for the elements of a root
//! array, `""` for the root) and never builds a tree. A body cut at an inspection cap
//! yields every value before the cut.
//!
//! Used for request-body fields (API discovery) and response classification. Bounded:
//! at most `nodes` values are visited, containers nested deeper than `depth` are skipped
//! without recursion, and each key is cut to `key_bytes` in the path.

use std::borrow::Cow;

/// A value as the walker sees it. Containers are reported before their contents.
#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Object,
    Array,
    Str(Cow<'a, str>),
    /// The number as written (`12`, `-1.5e3`).
    Num(&'a str),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Deepest container whose contents are visited (the root is depth 0).
    pub depth: usize,
    /// Most values visited.
    pub nodes: usize,
    /// Longest key kept in a path (cut at a character boundary).
    pub key_bytes: usize,
    /// How a key appears in the path ([`raw_key`]: as it is).
    pub keys: fn(&str) -> Cow<'_, str>,
}

/// Keys as they are.
pub fn raw_key(k: &str) -> Cow<'_, str> {
    k.into()
}

/// Walks `input`, calling `f(path, value)` for each value in document order until `f`
/// returns `false`, a limit is reached, the input ends or a syntax error is found.
/// Returns `true` when the input was one complete document.
pub fn walk<'a>(input: &'a [u8], limits: Limits, f: impl FnMut(&str, &Value<'a>) -> bool) -> bool {
    let mut w = Walker {
        s: input,
        i: 0,
        path: String::new(),
        nodes: 0,
        limits,
        f,
    };
    if w.value(0).is_err() {
        return false;
    }
    w.ws();
    w.i == w.s.len()
}

/// Why the walk ended early (syntax error, truncation, a limit or the callback).
struct Stop;

struct Walker<'a, F> {
    s: &'a [u8],
    i: usize,
    path: String,
    nodes: usize,
    limits: Limits,
    f: F,
}

impl<'a, F: FnMut(&str, &Value<'a>) -> bool> Walker<'a, F> {
    fn ws(&mut self) {
        while self
            .s
            .get(self.i)
            .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.i += 1;
        }
    }

    fn peek(&self) -> Result<u8, Stop> {
        self.s.get(self.i).copied().ok_or(Stop)
    }

    fn emit(&mut self, v: Value<'a>) -> Result<(), Stop> {
        self.nodes += 1;
        if self.nodes > self.limits.nodes || !(self.f)(&self.path, &v) {
            return Err(Stop);
        }
        Ok(())
    }

    fn value(&mut self, depth: usize) -> Result<(), Stop> {
        self.ws();
        match self.peek()? {
            b'{' => {
                self.emit(Value::Object)?;
                if depth >= self.limits.depth {
                    return self.skip();
                }
                self.i += 1;
                self.ws();
                if self.peek()? == b'}' {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.ws();
                    if self.peek()? != b'"' {
                        return Err(Stop);
                    }
                    let key = self.string()?;
                    self.ws();
                    if self.peek()? != b':' {
                        return Err(Stop);
                    }
                    self.i += 1;
                    let len = self.path.len();
                    if !self.path.is_empty() {
                        self.path.push('.');
                    }
                    let key = (self.limits.keys)(&key);
                    self.path.push_str(cut(&key, self.limits.key_bytes));
                    self.value(depth + 1)?;
                    self.path.truncate(len);
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(Stop),
                    }
                }
            }
            b'[' => {
                self.emit(Value::Array)?;
                if depth >= self.limits.depth {
                    return self.skip();
                }
                self.i += 1;
                self.ws();
                if self.peek()? == b']' {
                    self.i += 1;
                    return Ok(());
                }
                let len = self.path.len();
                self.path.push_str("[]");
                loop {
                    self.value(depth + 1)?;
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            self.path.truncate(len);
                            return Ok(());
                        }
                        _ => return Err(Stop),
                    }
                }
            }
            b'"' => {
                let s = self.string()?;
                self.emit(Value::Str(s))
            }
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => {
                let start = self.i;
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|c| matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    self.i += 1;
                }
                if self.i == self.s.len() {
                    return Err(Stop); // maybe cut in the middle of the number
                }
                let n = std::str::from_utf8(&self.s[start..self.i]).map_err(|_| Stop)?;
                self.emit(Value::Num(n))
            }
            _ => Err(Stop),
        }
    }

    fn literal(&mut self, word: &[u8], v: Value<'a>) -> Result<(), Stop> {
        if !self.s[self.i..].starts_with(word) {
            return Err(Stop);
        }
        self.i += word.len();
        self.emit(v)
    }

    /// A string starting at the opening quote; the input position ends after the closing one.
    fn string(&mut self) -> Result<Cow<'a, str>, Stop> {
        self.i += 1;
        let start = self.i;
        let mut escaped = false;
        loop {
            match self.peek()? {
                b'"' => break,
                b'\\' => {
                    escaped = true;
                    self.i += 2;
                }
                _ => self.i += 1,
            }
        }
        let raw = self.s.get(start..self.i).ok_or(Stop)?;
        self.i += 1;
        if !escaped {
            return Ok(String::from_utf8_lossy(raw));
        }
        Ok(Cow::Owned(unescape(raw)))
    }

    /// Skips the container at the input position without recursion.
    fn skip(&mut self) -> Result<(), Stop> {
        let mut depth = 0usize;
        loop {
            match self.peek()? {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth -= 1;
                    if depth == 0 {
                        self.i += 1;
                        return Ok(());
                    }
                }
                b'"' => {
                    self.string()?;
                    continue;
                }
                _ => {}
            }
            self.i += 1;
        }
    }
}

/// `s` cut to at most `max` bytes at a character boundary.
fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The text of a JSON string body with its escapes resolved (invalid ones are kept,
/// lone surrogates become U+FFFD).
fn unescape(raw: &[u8]) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(raw.len());
    let mut i = 0;
    let hex4 = |b: &[u8]| -> Option<u32> {
        let s = std::str::from_utf8(b.get(..4)?).ok()?;
        u32::from_str_radix(s, 16).ok()
    };
    while i < raw.len() {
        if raw[i] != b'\\' || i + 1 >= raw.len() {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        let c = raw[i + 1];
        i += 2;
        let simple = match c {
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            b'/' => Some(b'/'),
            b'b' => Some(8),
            b'f' => Some(12),
            b'n' => Some(b'\n'),
            b'r' => Some(b'\r'),
            b't' => Some(b'\t'),
            _ => None,
        };
        if let Some(b) = simple {
            out.push(b);
            continue;
        }
        if c != b'u' {
            out.extend_from_slice(&[b'\\', c]);
            continue;
        }
        let Some(hi) = hex4(&raw[i..]) else {
            out.extend_from_slice(b"\\u");
            continue;
        };
        i += 4;
        let mut code = hi;
        if (0xD800..0xDC00).contains(&hi) && raw[i..].starts_with(b"\\u") {
            if let Some(lo) = hex4(&raw[i + 2..]).filter(|lo| (0xDC00..0xE000).contains(lo)) {
                code = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                i += 6;
            }
        }
        let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
        let mut buf = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limits = Limits {
        depth: 8,
        nodes: 1000,
        key_bytes: 64,
        keys: raw_key,
    };

    fn all(input: &str, limits: Limits) -> (Vec<(String, String)>, bool) {
        let mut out = Vec::new();
        let complete = walk(input.as_bytes(), limits, |p, v| {
            let v = match v {
                Value::Object => "{}".to_string(),
                Value::Array => "[]".to_string(),
                Value::Str(s) => format!("{s:?}"),
                Value::Num(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => "null".to_string(),
            };
            out.push((p.to_string(), v));
            true
        });
        (out, complete)
    }

    fn pairs(v: &[(String, String)]) -> Vec<(&str, &str)> {
        v.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
    }

    #[test]
    fn paths_and_values() {
        let (v, complete) = all(
            r#"{"user": {"email": "a@b.c", "age": 31, "tags": ["x", 2]}, "ok": true, "n": null, "items": [{"sku": "A"}, {"sku": "B"}]}"#,
            L,
        );
        assert!(complete);
        assert_eq!(
            pairs(&v),
            vec![
                ("", "{}"),
                ("user", "{}"),
                ("user.email", "\"a@b.c\""),
                ("user.age", "31"),
                ("user.tags", "[]"),
                ("user.tags[]", "\"x\""),
                ("user.tags[]", "2"),
                ("ok", "true"),
                ("n", "null"),
                ("items", "[]"),
                ("items[]", "{}"),
                ("items[].sku", "\"A\""),
                ("items[]", "{}"),
                ("items[].sku", "\"B\""),
            ]
        );
        let (v, _) = all(r#"[{"id": 1}, []]"#, L);
        assert_eq!(
            pairs(&v),
            vec![("", "[]"), ("[]", "{}"), ("[].id", "1"), ("[]", "[]")]
        );
    }

    #[test]
    fn escapes_are_resolved() {
        let (v, _) = all(r#"{"k\"ey": "a\nbé😀\/", "x": "\uZZZZ"}"#, L);
        assert_eq!(v[1], ("k\"ey".into(), format!("{:?}", "a\nbé😀/")));
        assert_eq!(v[2].1, format!("{:?}", "\\uZZZZ"));
    }

    #[test]
    fn a_truncated_document_yields_its_prefix() {
        let doc = r#"{"users": [{"email": "a@x.io", "card": "4111 1111 1111 1111"}, {"email": "b@x.io", "card": "55"#;
        let (v, complete) = all(doc, L);
        assert!(!complete);
        let emails: Vec<_> = v.iter().filter(|(p, _)| p == "users[].email").collect();
        assert_eq!(emails.len(), 2);
        assert_eq!(v.iter().filter(|(p, _)| p == "users[].card").count(), 1);
        // a number cut at the end of the input isn't reported (it may be longer)
        let (v, _) = all("[1, 23", L);
        assert_eq!(pairs(&v), vec![("", "[]"), ("[]", "1")]);
        for bad in ["", "{", "{\"a\" 1}", "[1,,2]", "nul", "{\"a\":1,}", "x"] {
            let (_, complete) = all(bad, L);
            assert!(!complete, "{bad}");
        }
    }

    #[test]
    fn limits_bound_the_work() {
        // nesting deeper than the limit is skipped, without recursion
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let (v, complete) = all(&deep, L);
        assert!(complete);
        assert_eq!(v.len(), L.depth + 1);
        let deep = format!(
            r#"{{"a": {}"x"{}, "b": 1}}"#,
            "[".repeat(50),
            "]".repeat(50)
        );
        let (v, complete) = all(&deep, Limits { depth: 2, ..L });
        assert!(complete);
        assert_eq!(v.last().unwrap(), &("b".to_string(), "1".to_string()));
        // at most `nodes` values
        let many = format!("[{}]", vec!["1"; 5000].join(","));
        let (v, complete) = all(&many, Limits { nodes: 10, ..L });
        assert!(!complete);
        assert_eq!(v.len(), 10);
        // long keys are cut in the path
        let doc = format!(r#"{{"{}é": 1}}"#, "k".repeat(63));
        let (v, _) = all(&doc, L);
        assert_eq!(v[1].0, "k".repeat(63));
        // the callback can stop the walk
        let mut n = 0;
        assert!(!walk(b"[1,2,3]", L, |_, _| {
            n += 1;
            n < 2
        }));
        assert_eq!(n, 2);
    }

    #[test]
    fn invalid_utf8_does_not_panic() {
        let (v, complete) = all("{\"a\": \"\u{0}\"}", L);
        assert!(complete && v.len() == 2);
        let mut bytes = br#"{"a": ""#.to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe, b'"', b'}']);
        assert!(walk(&bytes, L, |_, _| true));
    }
}
