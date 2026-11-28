//! The application's API description (`[api] spec`), read as far as API discovery needs
//! it: the operations (method + path template), the base paths they are served under,
//! and the query parameters and request-body fields each one declares.
//!
//! OpenAPI 3.0 and 3.1 and Swagger 2.0, as JSON or YAML. Only the parts used are read, so
//! a document with keywords this reader doesn't know still loads. Local `$ref`s
//! (`#/components/...`, `#/definitions/...`) are followed; external ones make the part
//! they point to unknown, and an unknown part never raises an alert.
//!
//! Bounded: the file is at most `MAX_FILE_BYTES`, a YAML document at most `MAX_NODES`
//! values (aliases expanded and anchored copies included, so an alias bomb is refused), at
//! most `MAX_OPERATIONS` operations. Matching a template takes time linear in its length
//! per operation tried, and templates longer than `MAX_MATCH_BYTES` aren't matched (the
//! inventory cuts them at the same length).

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use serde_json::{Map, Value};

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_NODES: usize = 2_000_000;
/// Text a YAML document may expand to (scalars and keys, aliases counted at their full
/// size): twice the largest file, so anchors save typing but can't multiply memory.
const MAX_YAML_BYTES: usize = 2 * MAX_FILE_BYTES as usize;
const MAX_YAML_DEPTH: usize = 256;
const MAX_OPERATIONS: usize = 20_000;
/// Body schemas are read this deep; deeper fields are accepted unseen.
const MAX_SCHEMA_DEPTH: usize = 4;
const MAX_REF_HOPS: usize = 32;
/// Longest template matched (`inventory::MAX_TEMPLATE`): a longer one is documented by
/// nothing.
const MAX_MATCH_BYTES: usize = 512;
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Each loaded spec gets its own id, so cached matches of an older one are recognised.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// What a path parameter accepts, from its schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParamKind {
    Any,
    Integer,
    Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Lit(String),
    Param,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Lit(String),
    /// A whole segment that is one parameter (`{id}`).
    Param(ParamKind),
    /// Literal text and parameters in one segment (`{id}.json`, `v{major}`).
    Mixed(Vec<Piece>),
}

/// Whether a body field is declared, unknown (the schema says nothing usable) or open
/// below a prefix (a free-form object).
#[derive(Debug, Clone, Default)]
struct Body {
    /// `None`: the operation documents no usable body schema.
    fields: Option<HashSet<String>>,
    /// Object paths (`""` = the root) whose children are free-form.
    open: Vec<String>,
}

/// One documented operation.
#[derive(Debug, Clone)]
pub struct Operation {
    /// Upper case (`GET`).
    pub method: String,
    /// The path as written in the document, without the base path.
    pub path: String,
    segs: Vec<Seg>,
    query: HashSet<String>,
    /// Prefixes of declared `deepObject` query parameters (`filter[`).
    query_prefixes: Vec<String>,
    /// Any query parameter is fine (a free-form object parameter).
    query_open: bool,
    body: Body,
    /// The document lists a 3xx response (`/oauth/authorize`, `/logout`): a redirect is
    /// how the operation answers, so it counts as use.
    redirects: bool,
}

impl Operation {
    /// `METHOD /path`, the key operations are tracked by.
    pub fn key(&self) -> String {
        format!("{} {}", self.method, self.path)
    }

    /// Whether the operation declares the parameter `key` (`query:page`, `json:user.name`,
    /// `form:email`): `None` when the document doesn't say (no usable schema, or a
    /// free-form object).
    pub fn declares(&self, key: &str) -> Option<bool> {
        if let Some(name) = key.strip_prefix("query:") {
            if self.query_open {
                return None;
            }
            return Some(
                self.query.contains(name)
                    || self.query_prefixes.iter().any(|p| name.starts_with(p)),
            );
        }
        let field = key
            .strip_prefix("json:")
            .or_else(|| key.strip_prefix("form:"))?;
        let fields = self.body.fields.as_ref()?;
        if fields.contains(field) {
            return Some(true);
        }
        let open = self.body.open.iter().any(|p| {
            p.is_empty()
                || field
                    .strip_prefix(p.as_str())
                    .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('['))
        });
        if open { None } else { Some(false) }
    }

    /// Whether the document lists a 3xx response for the operation.
    pub fn redirects(&self) -> bool {
        self.redirects
    }

    /// Literal segments: more is a better (more specific) match.
    fn literals(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| matches!(s, Seg::Lit(_)))
            .count()
    }
}

/// A loaded API description.
#[derive(Debug)]
pub struct ApiSpec {
    /// Changes with every load (also of the same file).
    pub id: u64,
    /// `openapi` / `swagger` version as written.
    pub version: String,
    bases: Vec<Vec<String>>,
    ops: Vec<Operation>,
    /// Operation indexes by method.
    by_method: HashMap<String, Vec<usize>>,
}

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

    pub fn operations(&self) -> &[Operation] {
        &self.ops
    }

    pub fn operation(&self, i: usize) -> Option<&Operation> {
        self.ops.get(i)
    }

    /// The operation documenting `METHOD template`, where `template` is a discovery
    /// template (`/orders/{n}`, see `discovery::template`) or a raw path. The most
    /// specific match wins (most literal segments, then document order). `HEAD` also
    /// matches `GET`; `OPTIONS` (CORS preflight) matches any operation on the path.
    pub fn find(&self, method: &str, template: &str) -> Option<usize> {
        if template.len() > MAX_MATCH_BYTES {
            return None;
        }
        let segs: Vec<&str> = split(template);
        let candidates: Vec<usize> = match method {
            "OPTIONS" => (0..self.ops.len()).collect(),
            "HEAD" => [self.by_method.get("HEAD"), self.by_method.get("GET")]
                .into_iter()
                .flatten()
                .flatten()
                .copied()
                .collect(),
            m => self.by_method.get(m).cloned().unwrap_or_default(),
        };
        let mut best: Option<(usize, usize)> = None;
        for base in &self.bases {
            let Some(rest) = strip_base(&segs, base) else {
                continue;
            };
            for &i in &candidates {
                let op = &self.ops[i];
                if op.segs.len() == rest.len()
                    && op.segs.iter().zip(rest).all(|(s, t)| seg_matches(s, t))
                {
                    let score = op.literals();
                    if best.is_none_or(|(_, b)| score > b) {
                        best = Some((i, score));
                    }
                }
            }
        }
        best.map(|(i, _)| i)
    }

    /// The inventory template of a request that operation `i` documents, matched against
    /// its raw path `raw` (see [`ApiSpec::find`]; `template` is its discovery template).
    /// Segments at the operation's parameters become a placeholder, the discovery
    /// template's own (`{n}`, `{uuid}`, …) or `{param}`, and a segment that mixes text and
    /// parameters keeps its text (`{param}.json`). Literal segments stay as documented. So
    /// a documented parameter never keeps a value (`/users/alice` under
    /// `/users/{username}` is `/users/{param}`), and a documented literal is never
    /// collapsed or taken for a token (`/api/getS3PresignedURL`). `None` when the two paths
    /// don't line up or the operation doesn't match.
    pub fn template_of(&self, i: usize, raw: &str, template: &str) -> Option<String> {
        use crate::observability::template::{PARAM, is_placeholder};
        let op = self.ops.get(i)?;
        if raw.len() > MAX_MATCH_BYTES {
            return None;
        }
        let (raw_segs, t_segs) = (split(raw), split(template));
        if raw_segs.len() != t_segs.len() {
            return None;
        }
        for base in &self.bases {
            let Some(rest) = strip_base(&raw_segs, base) else {
                continue;
            };
            if op.segs.len() != rest.len()
                || !op.segs.iter().zip(rest).all(|(s, t)| seg_matches(s, t))
            {
                continue;
            }
            let head = raw_segs.len() - rest.len();
            let mut out = String::with_capacity(template.len());
            for (k, t) in t_segs.iter().enumerate() {
                out.push('/');
                if k < head {
                    out.push_str(t);
                    continue;
                }
                match &op.segs[k - head] {
                    Seg::Lit(l) => out.push_str(l),
                    Seg::Param(_) => out.push_str(if is_placeholder(t) { t } else { PARAM }),
                    Seg::Mixed(pieces) => {
                        for p in pieces {
                            match p {
                                Piece::Lit(l) => out.push_str(l),
                                Piece::Param => out.push_str(PARAM),
                            }
                        }
                    }
                }
            }
            if out.is_empty() || (template.len() > 1 && template.ends_with('/')) {
                out.push('/');
            }
            return Some(out);
        }
        None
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

/// Path segments without the leading slash and without a trailing empty one.
fn split(path: &str) -> Vec<&str> {
    let p = path.strip_prefix('/').unwrap_or(path);
    let p = p.strip_suffix('/').unwrap_or(p);
    if p.is_empty() {
        return Vec::new();
    }
    p.split('/').collect()
}

fn strip_base<'a, 'b>(segs: &'a [&'b str], base: &[String]) -> Option<&'a [&'b str]> {
    if segs.len() < base.len() {
        return None;
    }
    let (head, rest) = segs.split_at(base.len());
    head.iter()
        .zip(base)
        .all(|(t, b)| template_matches_literal(t, b))
        .then_some(rest)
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

fn operation(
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

fn segment(s: &str, kinds: &HashMap<String, ParamKind>) -> Seg {
    if !s.contains('{') {
        return Seg::Lit(s.to_string());
    }
    if let Some(name) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        if !name.contains(['{', '}']) {
            return Seg::Param(kinds.get(name).copied().unwrap_or(ParamKind::Any));
        }
    }
    let mut pieces = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find('{') {
        if open > 0 {
            pieces.push(Piece::Lit(rest[..open].to_string()));
        }
        match rest[open..].find('}') {
            Some(close) => {
                pieces.push(Piece::Param);
                rest = &rest[open + close + 1..];
            }
            None => {
                pieces.push(Piece::Lit(rest[open..].to_string()));
                rest = "";
            }
        }
    }
    if !rest.is_empty() {
        pieces.push(Piece::Lit(rest.to_string()));
    }
    Seg::Mixed(pieces)
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Whether a spec segment accepts a template (or raw) segment.
fn seg_matches(s: &Seg, t: &str) -> bool {
    match s {
        Seg::Lit(l) => template_matches_literal(t, l),
        Seg::Param(ParamKind::Any) => !t.is_empty(),
        Seg::Param(ParamKind::Integer) => {
            t == "{n}" || (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
        }
        Seg::Param(ParamKind::Uuid) => t == "{uuid}" || is_uuid(t),
        Seg::Mixed(pieces) => mixed_matches(pieces, &sample(t)),
    }
}

/// Whether template segment `t` (`v{n}`, `{n}_{n}.jpg`, `{uuid}`) can stand for the
/// literal `l` (`v2`). A segment without placeholders must equal it.
fn template_matches_literal(t: &str, l: &str) -> bool {
    match t {
        "{uuid}" => return is_uuid(l),
        "{hex}" => return l.len() >= 16 && l.bytes().all(|b| b.is_ascii_hexdigit()),
        "{token}" => {
            return (l.len() >= 24 && l.bytes().any(|b| b.is_ascii_digit()))
                || crate::observability::template::generated(l);
        }
        "{param}" => return false,
        "{email}" => return crate::observability::discovery::is_email(l),
        _ => {}
    }
    let (mut t, mut l) = (t, l);
    loop {
        match t.find("{n}") {
            None => return t == l,
            Some(i) => {
                let Some(rest) = l.strip_prefix(&t[..i]) else {
                    return false;
                };
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                if digits == 0 {
                    return false;
                }
                t = &t[i + 3..];
                l = &rest[digits..];
            }
        }
    }
}

/// A raw segment that template segment `t` stands for (`v{n}` → `v1`).
fn sample(t: &str) -> String {
    match t {
        "{uuid}" => "00000000-0000-0000-0000-000000000000".into(),
        "{hex}" => "0123456789abcdef".into(),
        "{token}" => "t0000000000000000000000000".into(),
        "{email}" => "user@example.com".into(),
        _ => t.replace("{n}", "1"),
    }
}

/// `{id}.json` against `12.json`: each parameter takes at least one character. Dynamic
/// programming over (piece, position): O(pieces × length), whatever the segment holds
/// (`{a}-{b}.json` against 8 000 hyphens used to take O(n²) and more).
fn mixed_matches(pieces: &[Piece], s: &str) -> bool {
    let n = s.len();
    // ok[j]: s[j..] matches the pieces after the current one; starts as "matches nothing"
    let mut ok = vec![false; n + 1];
    ok[n] = true;
    for piece in pieces.iter().rev() {
        let mut next = vec![false; n + 1];
        match piece {
            Piece::Lit(l) => {
                for j in 0..=n {
                    next[j] =
                        s.is_char_boundary(j) && s[j..].starts_with(l.as_str()) && ok[j + l.len()];
                }
            }
            Piece::Param => {
                // a parameter takes s[j..k] for some k > j on a char boundary with ok[k]
                let mut any_after = false;
                for j in (0..=n).rev() {
                    next[j] = any_after && s.is_char_boundary(j);
                    if s.is_char_boundary(j) && ok[j] {
                        any_after = true;
                    }
                }
            }
        }
        ok = next;
    }
    ok[0]
}

// ---------------------------------------------------------------------------- YAML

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

#[cfg(test)]
mod tests {
    use super::*;

    const V3: &str = r##"{
      "openapi": "3.0.3",
      "info": {"title": "shop", "version": "1"},
      "servers": [{"url": "https://api.example.com/{base}", "variables": {"base": {"default": "api"}}}],
      "paths": {
        "/orders/{id}": {
          "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}],
          "get": {"parameters": [{"$ref": "#/components/parameters/page"}]},
          "put": {"requestBody": {"$ref": "#/components/requestBodies/Order"}}
        },
        "/orders/export": {"get": {}},
        "/users/{uid}/avatar.{ext}": {"get": {}},
        "/v2/items": {"post": {"requestBody": {"content": {"application/json": {"schema": {
          "type": "object", "properties": {"meta": {"type": "object"}, "tags": {"type": "array", "items": {"type": "string"}}}}}}}}},
        "/search": {"get": {"parameters": [
          {"name": "filter", "in": "query", "style": "deepObject", "schema": {"type": "object"}},
          {"name": "q", "in": "query", "schema": {"type": "string"}}]}},
        "/files/{fid}": {"get": {"parameters": [{"name": "fid", "in": "path", "schema": {"type": "string", "format": "uuid"}}]}},
        "x-internal": {"get": {}}
      },
      "components": {
        "parameters": {"page": {"name": "page", "in": "query", "schema": {"type": "integer"}}},
        "requestBodies": {"Order": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}},
        "schemas": {
          "Order": {"allOf": [{"$ref": "#/components/schemas/Base"}, {"type": "object", "properties": {
            "items": {"type": "array", "items": {"type": "object", "properties": {"sku": {"type": "string"}}}}}}]},
          "Base": {"type": "object", "properties": {"id": {"type": "integer"}, "note": {"type": "string"}}}
        }
      }
    }"##;

    fn find<'a>(s: &'a ApiSpec, m: &str, t: &str) -> Option<&'a str> {
        s.find(m, t).map(|i| s.ops[i].path.as_str())
    }

    #[test]
    fn operations_bases_and_matching() {
        let s = ApiSpec::from_json_str(V3).unwrap();
        assert_eq!(s.version, "3.0.3");
        assert_eq!(s.operations().len(), 7, "x-internal is not a path");
        // the server path is the base
        assert_eq!(find(&s, "GET", "/api/orders/{n}"), Some("/orders/{id}"));
        assert_eq!(
            find(&s, "GET", "/api/orders/42"),
            Some("/orders/{id}"),
            "raw paths too"
        );
        assert_eq!(find(&s, "GET", "/orders/{n}"), None, "outside the base");
        // integer path parameters don't take words; literal segments beat parameters
        assert_eq!(
            find(&s, "GET", "/api/orders/export"),
            Some("/orders/export")
        );
        assert_eq!(find(&s, "GET", "/api/orders/{uuid}"), None);
        assert_eq!(find(&s, "PUT", "/api/orders/{n}"), Some("/orders/{id}"));
        assert_eq!(
            find(&s, "DELETE", "/api/orders/{n}"),
            None,
            "undocumented method"
        );
        assert_eq!(find(&s, "HEAD", "/api/orders/{n}"), Some("/orders/{id}"));
        assert_eq!(find(&s, "OPTIONS", "/api/orders/{n}"), Some("/orders/{id}"));
        // mixed segments, versions, uuid parameters, trailing slashes
        assert_eq!(
            find(&s, "GET", "/api/users/{n}/avatar.png"),
            Some("/users/{uid}/avatar.{ext}")
        );
        assert_eq!(find(&s, "GET", "/api/users/{n}/avatar"), None);
        assert_eq!(find(&s, "POST", "/api/v2/items"), Some("/v2/items"));
        assert_eq!(find(&s, "POST", "/api/v{n}/items"), Some("/v2/items"));
        assert_eq!(
            find(&s, "POST", "/api/v3/items"),
            None,
            "another version is not documented"
        );
        assert_eq!(find(&s, "GET", "/api/files/{uuid}"), Some("/files/{fid}"));
        assert_eq!(find(&s, "GET", "/api/files/{n}"), None);
        assert_eq!(find(&s, "GET", "/api/search/"), Some("/search"));
    }

    #[test]
    fn declared_parameters_and_fields() {
        let s = ApiSpec::from_json_str(V3).unwrap();
        let op = |m: &str, t: &str| &s.ops[s.find(m, t).unwrap()];
        let get = op("GET", "/api/orders/1");
        assert_eq!(get.declares("query:page"), Some(true), "via $ref");
        assert_eq!(get.declares("query:debug"), Some(false));
        assert_eq!(get.declares("json:x"), None, "no request body documented");
        let put = op("PUT", "/api/orders/1");
        for f in [
            "json:id",
            "json:note",
            "json:items",
            "json:items[]",
            "json:items[].sku",
            "form:note",
        ] {
            assert_eq!(
                put.declares(f),
                Some(true),
                "{f}: allOf and $refs are followed"
            );
        }
        assert_eq!(put.declares("json:items[].price"), Some(false));
        assert_eq!(put.declares("json:role"), Some(false));
        let items = op("POST", "/api/v2/items");
        assert_eq!(items.declares("json:tags[]"), Some(true));
        assert_eq!(
            items.declares("json:meta.anything"),
            None,
            "a free-form object"
        );
        assert_eq!(items.declares("json:other"), Some(false));
        let search = op("GET", "/api/search");
        assert_eq!(search.declares("query:filter[name]"), Some(true));
        assert_eq!(search.declares("query:q"), Some(true));
        assert_eq!(search.declares("query:x"), Some(false));
    }

    #[test]
    fn swagger_2_and_yaml() {
        let yaml = r#"
swagger: "2.0"
info: {title: legacy, version: "1"}
basePath: /v1
x-defaults: &errors
  "404": {description: missing}
paths:
  /login:
    post:
      parameters:
        - {name: username, in: formData, type: string}
        - {name: password, in: formData, type: string}
      responses:
        <<: *errors
        200: {description: ok}
  /accounts/{id}:
    get:
      parameters:
        - name: id
          in: path
          type: integer
        - name: expand
          in: query
          type: boolean
"#;
        let s = ApiSpec::from_yaml_str(yaml).unwrap();
        assert_eq!(s.version, "2.0");
        let login = &s.ops[s.find("POST", "/v1/login").unwrap()];
        assert_eq!(login.declares("form:password"), Some(true));
        assert_eq!(login.declares("form:remember"), Some(false));
        assert_eq!(find(&s, "GET", "/v1/accounts/{n}"), Some("/accounts/{id}"));
        assert_eq!(
            find(&s, "GET", "/v1/accounts/me"),
            None,
            "an integer parameter"
        );
        let acc = &s.ops[s.find("GET", "/v1/accounts/7").unwrap()];
        assert_eq!(acc.declares("query:expand"), Some(true));

        // OpenAPI 3.1 in YAML: type lists, numbers as versions, unknown keywords
        let yaml31 = "openapi: 3.1.0\ninfo: {title: t, version: 1}\nwebhooks: {}\npaths:\n  /things/{id}:\n    get:\n      parameters:\n        - {name: id, in: path, schema: {type: [integer, 'null']}}\n";
        let s = ApiSpec::from_yaml_str(yaml31).unwrap();
        assert_eq!(find(&s, "GET", "/things/{n}"), Some("/things/{id}"));
    }

    #[test]
    fn bad_documents_are_refused_with_a_reason() {
        for (doc, why) in [
            ("{}", "not an OpenAPI"),
            (r#"{"openapi": "3.0.0"}"#, "no `paths`"),
            (r#"{"swagger": "1.2", "paths": {}}"#, "not an OpenAPI"),
        ] {
            let e = ApiSpec::from_json_str(doc).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        assert!(
            ApiSpec::from_yaml_str("a: [1, 2")
                .unwrap_err()
                .contains("invalid YAML")
        );
        // a billion-laughs document stays within the node budget
        let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 0..12 {
            let prev = if i == 0 {
                "a".to_string()
            } else {
                format!("l{}", i - 1)
            };
            bomb.push_str(&format!(
                "l{i}: &l{i} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
            ));
        }
        let e = yaml_to_json(&bomb).unwrap_err();
        assert!(e.contains("larger than"), "{e}");
        // nested anchors around a large value: every anchored copy counts
        let mut nested = String::from("a: ");
        for i in 0..250 {
            nested.push_str(&format!("&a{i} ["));
        }
        nested.push_str(&"1, ".repeat(10_000));
        nested.push('1');
        nested.push_str(&"]".repeat(250));
        let e = yaml_to_json(&nested).unwrap_err();
        assert!(e.contains("larger than"), "{e}");
        // aliases of a long scalar count its bytes: 1 MiB anchored, 2 000 aliases (8 KB of
        // YAML) would need 2 GiB; it is refused before a copy is made
        let mut wide = format!("a: &a \"{}\"\nb: [", "x".repeat(1024 * 1024));
        wide.push_str(&vec!["*a"; 2000].join(", "));
        wide.push_str("]\n");
        let t = std::time::Instant::now();
        let e = yaml_to_json(&wide).unwrap_err();
        assert!(e.contains("bytes"), "{e}");
        assert!(t.elapsed() < std::time::Duration::from_secs(5));
        // within the budget, aliases of long scalars are fine
        let mut ok = format!("a: &a \"{}\"\nb: [", "x".repeat(1024));
        ok.push_str(&vec!["*a"; 100].join(", "));
        ok.push_str("]\n");
        assert_eq!(
            yaml_to_json(&ok).unwrap()["b"].as_array().unwrap().len(),
            100
        );
        // nesting: the scanner refuses deep flow collections, this reader deep block ones
        let deep = format!("{}1{}", "[".repeat(1000), "]".repeat(1000));
        assert!(yaml_to_json(&deep).is_err());
        let deep = format!("{}1\n", "- ".repeat(1000));
        assert!(yaml_to_json(&deep).unwrap_err().contains("deeper"));
    }

    #[test]
    fn documented_redirects() {
        let spec = ApiSpec::from_json_str(
            r#"{"openapi": "3.0.0", "paths": {
                "/oauth/authorize": {"get": {"responses": {"302": {"description": "to the client"}}}},
                "/logout": {"post": {"responses": {"3XX": {"description": "home"}}}},
                "/orders": {"get": {"responses": {"200": {"description": "ok"}}}}}}"#,
        )
        .unwrap();
        let redirects = |m: &str, p: &str| {
            spec.operation(spec.find(m, p).unwrap())
                .unwrap()
                .redirects()
        };
        assert!(redirects("GET", "/oauth/authorize"));
        assert!(redirects("POST", "/logout"));
        assert!(!redirects("GET", "/orders"));
    }

    #[test]
    fn yaml_scalars() {
        let v = yaml_to_json("a: 1\nb: '1'\nc: true\nd: ~\ne: 1.5\nf: 3.0.3\n200: x\ng: !!str 5\n")
            .unwrap();
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"], "1");
        assert_eq!(v["c"], true);
        assert!(v["d"].is_null());
        assert_eq!(v["e"], 1.5);
        assert_eq!(v["f"], "3.0.3");
        assert_eq!(v["200"], "x");
        assert_eq!(v["g"], "5");
    }

    #[test]
    fn template_segments_against_literals() {
        assert!(template_matches_literal("v{n}", "v2"));
        assert!(template_matches_literal("{n}_{n}.jpg", "10_3.jpg"));
        assert!(!template_matches_literal("{n}_{n}.jpg", "10_.jpg"));
        assert!(!template_matches_literal("v{n}", "version"));
        assert!(template_matches_literal("items", "items"));
        assert!(!template_matches_literal("items", "Items"));
        assert!(template_matches_literal(
            "{uuid}",
            "123e4567-e89b-12d3-a456-426614174000"
        ));
        assert!(mixed_matches(
            &[Piece::Param, Piece::Lit(".json".into())],
            "12.json"
        ));
        assert!(!mixed_matches(
            &[Piece::Param, Piece::Lit(".json".into())],
            ".json"
        ));
        let a_b = [
            Piece::Param,
            Piece::Lit("-".into()),
            Piece::Param,
            Piece::Lit(".json".into()),
        ];
        assert!(mixed_matches(&a_b, "1-2.json"));
        assert!(mixed_matches(&a_b, "a-b-c.json"));
        assert!(!mixed_matches(&a_b, "-2.json"));
        assert!(!mixed_matches(&a_b, "12.json"));
        assert!(mixed_matches(&[Piece::Lit("é".into()), Piece::Param], "éé"));
        // linear: 8 000 hyphens against three parameters take no time
        let many = [
            Piece::Param,
            Piece::Lit("-".into()),
            Piece::Param,
            Piece::Lit("-".into()),
            Piece::Param,
            Piece::Lit(".json".into()),
        ];
        let t = std::time::Instant::now();
        assert!(!mixed_matches(&many, &"-".repeat(8000)));
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        // long templates aren't matched at all
        let s = ApiSpec::from_json_str(r#"{"openapi": "3.0.0", "paths": {"/{a}": {"get": {}}}}"#)
            .unwrap();
        assert!(s.find("GET", "/x").is_some());
        assert!(s.find("GET", &format!("/{}", "x".repeat(600))).is_none());
    }
}
