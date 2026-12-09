//! The YAML subset API descriptions are written in, read into JSON values within the
//! caps (an alias bomb is refused).

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::{MAX_NODES, MAX_YAML_BYTES, MAX_YAML_DEPTH};

enum Frame {
    Seq(Vec<Value>, usize),
    Map(Map<String, Value>, Option<String>, usize),
}

/// A YAML document (the first one in the stream) as JSON values. Plain scalars become
/// null, booleans and numbers as YAML 1.2 core reads them; quoted ones stay strings.
/// Anchors and aliases are expanded within `MAX_NODES` values and `MAX_YAML_BYTES` of
/// text (an alias of a long scalar counts its length, not one value); `<<` merge keys
/// apply.
pub(crate) fn yaml_to_json(text: &str) -> Result<Value, String> {
    use yaml_rust2::parser::{Event, Parser};
    use yaml_rust2::scanner::TScalarStyle;

    let mut parser = Parser::new_from_str(text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut anchors: HashMap<usize, Value> = HashMap::new();
    let mut nodes = 0usize;
    let mut bytes = 0usize;
    let too_large =
        || format!("YAML document larger than {MAX_NODES} values or {MAX_YAML_BYTES} bytes");
    let mut root: Option<Value> = None;
    loop {
        let (ev, _) = parser
            .next_token()
            .map_err(|e| format!("invalid YAML ({e})"))?;
        let (value, anchor) = match ev {
            Event::StreamEnd => break,
            Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) => {
                if stack.len() >= MAX_YAML_DEPTH {
                    return Err(format!("YAML nested deeper than {MAX_YAML_DEPTH}"));
                }
                stack.push(match ev {
                    Event::SequenceStart(..) => Frame::Seq(Vec::new(), anchor),
                    _ => Frame::Map(Map::new(), None, anchor),
                });
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match stack.pop() {
                Some(Frame::Seq(v, anchor)) => (Value::Array(v), anchor),
                Some(Frame::Map(m, _, anchor)) => (Value::Object(m), anchor),
                None => return Err("invalid YAML (unbalanced)".into()),
            },
            Event::Scalar(s, style, anchor, tag) => {
                bytes += s.len();
                let quoted = style != TScalarStyle::Plain
                    || tag.is_some_and(|t| t.suffix == "str" || t.suffix.ends_with(":str"));
                (yaml_scalar(s, quoted), anchor)
            }
            Event::Alias(id) => {
                let v = anchors.get(&id).ok_or("invalid YAML (unknown alias)")?;
                // counted before it is copied, so a bomb never gets built
                let (n, b) = size(v, MAX_NODES + 1 - nodes, MAX_YAML_BYTES + 1 - bytes);
                nodes += n;
                bytes += b;
                if nodes > MAX_NODES || bytes > MAX_YAML_BYTES {
                    return Err(too_large());
                }
                (v.clone(), 0)
            }
            _ => continue,
        };
        nodes += 1;
        if nodes > MAX_NODES || bytes > MAX_YAML_BYTES {
            return Err(too_large());
        }
        if anchor > 0 {
            // the anchored copy is memory too: nested anchors around a large value would
            // otherwise keep a copy per level
            let (n, b) = size(&value, MAX_NODES + 1 - nodes, MAX_YAML_BYTES + 1 - bytes);
            nodes += n;
            bytes += b;
            if nodes > MAX_NODES || bytes > MAX_YAML_BYTES {
                return Err(too_large());
            }
            anchors.insert(anchor, value.clone());
        }
        match stack.last_mut() {
            None => {
                root = Some(value);
                break; // the first document only
            }
            Some(Frame::Seq(v, _)) => v.push(value),
            Some(Frame::Map(m, key, _)) => match key.take() {
                None => *key = Some(key_text(&value)),
                Some(k) if k == "<<" => {
                    let merged = match value {
                        Value::Array(list) => list,
                        v => vec![v],
                    };
                    for src in merged {
                        if let Value::Object(src) = src {
                            for (k, v) in src {
                                m.entry(k).or_insert(v);
                            }
                        }
                    }
                }
                Some(k) => {
                    m.insert(k, value);
                }
            },
        }
    }
    root.ok_or_else(|| "empty YAML document".to_string())
}

fn key_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

fn yaml_scalar(s: String, quoted: bool) -> Value {
    if quoted {
        return Value::String(s);
    }
    match s.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    let digits = s.strip_prefix(['-', '+']).unwrap_or(&s);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = s.parse::<i64>() {
            return Value::from(n);
        }
    }
    if s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'))
    {
        if let Some(n) = s.parse::<f64>().ok().and_then(serde_json::Number::from_f64) {
            return Value::Number(n);
        }
    }
    Value::String(s)
}

/// Values in `v`, counting at most to `max`.
/// The values in `v` and the bytes of text (strings and keys) they hold, counted up to
/// `max_nodes` and `max_bytes` (it stops once either is reached).
fn size(v: &Value, max_nodes: usize, max_bytes: usize) -> (usize, usize) {
    let (mut n, mut b) = (0, 0);
    let mut todo = vec![v];
    while let Some(v) = todo.pop() {
        n += 1;
        match v {
            Value::String(s) => b += s.len(),
            Value::Array(a) => todo.extend(a),
            Value::Object(m) => {
                b += m.keys().map(String::len).sum::<usize>();
                todo.extend(m.values());
            }
            _ => {}
        }
        if n >= max_nodes || b >= max_bytes {
            break;
        }
    }
    (n, b)
}
