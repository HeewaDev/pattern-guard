//! Reading a description into an [`ApiSpec`]: the version, the base paths, the operations
//! and the parameters and body fields each declares, local `$ref`s followed.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;

use serde_json::Value;

use super::find::{segment, split};
use super::operation::{Body, Operation, ParamKind};
use super::yaml::yaml_to_json;
use super::{
    ApiSpec, MAX_FILE_BYTES, MAX_OPERATIONS, MAX_REF_HOPS, MAX_SCHEMA_DEPTH, METHODS, NEXT_ID,
};

impl ApiSpec {
    /// Reads and parses `path`: JSON for `.json`, YAML for `.yaml` / `.yml`, otherwise
    /// JSON and then YAML. Errors name the file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let err = |e: String| format!("api.spec: {}: {e}", path.display());
        let meta = std::fs::metadata(path).map_err(|e| err(format!("cannot read it ({e})")))?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(err(format!(
                "larger than {} MiB",
                MAX_FILE_BYTES / 1024 / 1024
            )));
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| err(format!("cannot read it ({e})")))?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let doc = match ext.as_str() {
            "json" => serde_json::from_str(&text).map_err(|e| format!("invalid JSON ({e})")),
            "yaml" | "yml" => yaml_to_json(&text),
            _ => serde_json::from_str(&text).or_else(|_| yaml_to_json(&text)),
        }
        .map_err(err)?;
        Self::from_value(&doc).map_err(err)
    }

    /// Parses a JSON document (used by tests and tools).
    pub fn from_json_str(s: &str) -> Result<Self, String> {
        let doc: Value = serde_json::from_str(s).map_err(|e| format!("invalid JSON ({e})"))?;
        Self::from_value(&doc)
    }

    /// Parses a YAML document.
    pub fn from_yaml_str(s: &str) -> Result<Self, String> {
        Self::from_value(&yaml_to_json(s)?)
    }

    fn from_value(doc: &Value) -> Result<Self, String> {
        let version = match (doc.get("openapi"), doc.get("swagger")) {
            (Some(v), _) if scalar(v).starts_with('3') => scalar(v),
            (_, Some(v)) if scalar(v).starts_with('2') => scalar(v),
            _ => return Err("not an OpenAPI 3.x or Swagger 2.0 document (no `openapi: 3…` or `swagger: \"2.0\"`)".into()),
        };
        let swagger2 = version.starts_with('2');
        let paths = doc
            .get("paths")
            .and_then(Value::as_object)
            .ok_or("the document has no `paths` object")?;
        let mut ops = Vec::new();
        for (path, item) in paths {
            if !path.starts_with('/') {
                continue; // `x-…` extensions
            }
            let Some(item) = resolve(doc, item) else {
                continue;
            };
            let shared = item.get("parameters");
            for method in METHODS {
                let Some(op) = item.get(method).and_then(|o| resolve(doc, o)) else {
                    continue;
                };
                if ops.len() >= MAX_OPERATIONS {
                    return Err(format!("more than {MAX_OPERATIONS} operations"));
                }
                ops.push(operation(doc, method, path, shared, op, swagger2));
            }
        }
        let mut by_method: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, op) in ops.iter().enumerate() {
            by_method.entry(op.method.clone()).or_default().push(i);
        }
        Ok(Self {
            id: NEXT_ID.fetch_add(1, Relaxed),
            version,
            bases: bases(doc, swagger2),
            ops,
            by_method,
        })
    }
}

/// A scalar as text (`3.0.3`, `2.0`, a number written without quotes in YAML).
fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

/// The base paths of the document: the path of each `servers[].url` (3.x, variables
/// replaced by their defaults) or `basePath` (2.0). `[]` (the root) when none is given.
fn bases(doc: &Value, swagger2: bool) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut add = |p: &str| {
        let segs: Vec<String> = split(p).into_iter().map(str::to_string).collect();
        if !out.contains(&segs) && out.len() < 16 {
            out.push(segs);
        }
    };
    if swagger2 {
        if let Some(b) = doc.get("basePath").and_then(Value::as_str) {
            add(b);
        }
    } else if let Some(servers) = doc.get("servers").and_then(Value::as_array) {
        for s in servers {
            let Some(url) = s.get("url").and_then(Value::as_str) else {
                continue;
            };
            let mut url = url.to_string();
            if let Some(vars) = s.get("variables").and_then(Value::as_object) {
                for (name, var) in vars {
                    if let Some(d) = var.get("default") {
                        url = url.replace(&format!("{{{name}}}"), &scalar(d));
                    }
                }
            }
            // the path after `scheme://host`, or the URL itself when it is relative
            let path = match url.split_once("://") {
                Some((_, rest)) => rest.find('/').map(|i| &rest[i..]).unwrap_or(""),
                None => url.as_str(),
            };
            add(path.split(['?', '#']).next().unwrap_or(""));
        }
    }
    if out.is_empty() {
        out.push(Vec::new());
    }
    out
}

/// Follows local `$ref`s; `None` for an external or broken one.
fn resolve<'a>(doc: &'a Value, mut v: &'a Value) -> Option<&'a Value> {
    for _ in 0..MAX_REF_HOPS {
        let Some(r) = v.get("$ref").and_then(Value::as_str) else {
            return Some(v);
        };
        v = doc.pointer(r.strip_prefix('#')?)?;
    }
    None
}

pub(super) fn operation(
    doc: &Value,
    method: &str,
    path: &str,
    shared: Option<&Value>,
    op: &Value,
    swagger2: bool,
) -> Operation {
    // path-level parameters, overridden by the operation's own (same name and `in`)
    let mut params: Vec<&Value> = Vec::new();
    for list in [shared, op.get("parameters")] {
        for p in list.and_then(Value::as_array).into_iter().flatten() {
            let Some(p) = resolve(doc, p) else { continue };
            let id = |p: &Value| (p.get("name").cloned(), p.get("in").cloned());
            params.retain(|q| id(q) != id(p));
            params.push(p);
        }
    }
    let mut query = HashSet::new();
    let mut query_prefixes = Vec::new();
    let mut query_open = false;
    let mut path_kinds: HashMap<String, ParamKind> = HashMap::new();
    let mut body = Body::default();
    for p in &params {
        let name = p.get("name").and_then(Value::as_str).unwrap_or("");
        let schema = if swagger2 {
            Some(*p)
        } else {
            p.get("schema").and_then(|s| resolve(doc, s))
        };
        match p.get("in").and_then(Value::as_str).unwrap_or("") {
            "query" => {
                let object = schema
                    .is_some_and(|s| s.get("properties").is_some() || types(s).contains(&"object"));
                match p.get("style").and_then(Value::as_str) {
                    _ if !object => {
                        query.insert(name.to_string());
                    }
                    Some("deepObject") => query_prefixes.push(format!("{name}[")),
                    _ => query_open = true,
                }
            }
            "path" => {
                let kind = schema.map_or(ParamKind::Any, |s| {
                    let t = types(s);
                    if t.contains(&"integer") && !t.contains(&"string") {
                        ParamKind::Integer
                    } else if s.get("format").and_then(Value::as_str) == Some("uuid") {
                        ParamKind::Uuid
                    } else {
                        ParamKind::Any
                    }
                });
                path_kinds.insert(name.to_string(), kind);
            }
            // Swagger 2.0 bodies
            "formData" => {
                (body.fields.get_or_insert_with(HashSet::new)).insert(name.to_string());
            }
            "body" => {
                let fields = body.fields.get_or_insert_with(HashSet::new);
                match p.get("schema") {
                    Some(s) => schema_fields(doc, s, "", 0, fields, &mut body.open),
                    None => body.open.push(String::new()),
                }
            }
            _ => {}
        }
    }
    if let Some(rb) = op.get("requestBody").and_then(|r| resolve(doc, r)) {
        match rb.get("content").and_then(Value::as_object) {
            Some(content) if !content.is_empty() => {
                let fields = body.fields.get_or_insert_with(HashSet::new);
                for media in content.values() {
                    match media.get("schema") {
                        Some(s) => schema_fields(doc, s, "", 0, fields, &mut body.open),
                        None => body.open.push(String::new()),
                    }
                }
            }
            _ => body = Body::default(),
        }
    }
    Operation {
        method: method.to_ascii_uppercase(),
        path: path.to_string(),
        segs: split(path)
            .into_iter()
            .map(|s| segment(s, &path_kinds))
            .collect(),
        query,
        query_prefixes,
        query_open,
        body,
        redirects: op
            .get("responses")
            .and_then(Value::as_object)
            .is_some_and(|r| r.keys().any(|k| k.starts_with('3'))),
    }
}

/// `type` as a list (OpenAPI 3.1 allows `type: [string, "null"]`).
fn types(s: &Value) -> Vec<&str> {
    match s.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Adds the fields `schema` declares below `prefix` (`user.name`, `items[]`,
/// `items[].sku`) to `out`, and the free-form object paths to `open`.
fn schema_fields(
    doc: &Value,
    schema: &Value,
    prefix: &str,
    depth: usize,
    out: &mut HashSet<String>,
    open: &mut Vec<String>,
) {
    let Some(s) = resolve(doc, schema) else {
        open.push(prefix.to_string()); // external: unknown below here
        return;
    };
    if depth > MAX_SCHEMA_DEPTH {
        open.push(prefix.to_string());
        return;
    }
    let mut combined = false;
    for k in ["allOf", "oneOf", "anyOf"] {
        for sub in s.get(k).and_then(Value::as_array).into_iter().flatten() {
            combined = true;
            schema_fields(doc, sub, prefix, depth + 1, out, open);
        }
    }
    let t = types(s);
    let mut shaped = combined;
    if let Some(items) = s.get("items") {
        shaped = true;
        let p = format!("{prefix}[]");
        out.insert(p.clone());
        schema_fields(doc, items, &p, depth + 1, out, open);
    }
    if let Some(props) = s.get("properties").and_then(Value::as_object) {
        shaped = true;
        for (k, sub) in props {
            let p = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            out.insert(p.clone());
            schema_fields(doc, sub, &p, depth + 1, out, open);
        }
        if matches!(
            s.get("additionalProperties"),
            Some(Value::Bool(true)) | Some(Value::Object(_))
        ) {
            open.push(prefix.to_string());
        }
    }
    let scalar_type = t
        .iter()
        .any(|t| matches!(*t, "string" | "integer" | "number" | "boolean"));
    if !shaped && !scalar_type && !t.contains(&"array") {
        open.push(prefix.to_string()); // `type: object` without properties, or no type
    }
}
