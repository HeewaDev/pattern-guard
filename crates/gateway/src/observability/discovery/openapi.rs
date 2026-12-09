//! The draft OpenAPI document of the confirmed routes, and how it differs from the spec.

use serde_json::{Map, Value, json};

use super::document::data_json;
use super::record::split_key;
use crate::observability::apispec::ApiSpec;
use crate::observability::inventory::{N_TYPES, ParamStat, Route, ValueType, auth};
use crate::state::State;

/// `/inventory/openapi.json`: a draft OpenAPI 3.0 document of the confirmed routes the
/// application served (see [`draft_document`]).
pub fn draft_openapi(state: &State) -> String {
    let c = state.compiled();
    let inv = &state.learned.inventory;
    draft_document(
        &inv.snapshot(),
        c.api_spec.as_deref(),
        inv.observing_since(),
    )
    .to_string()
}

/// An OpenAPI path for a template, with its path parameters named after the
/// placeholders (`{n}`, `{n2}`, `{uuid}`, …). `None` for a cut template or one with braces
/// of its own.
pub(super) fn openapi_path(template: &str) -> Option<(String, Vec<(String, Value)>)> {
    if template.contains('…') {
        return None;
    }
    let mut out = String::with_capacity(template.len());
    let mut params: Vec<(String, Value)> = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let (kind, schema) = [
            ("{n}", json!({"type": "integer"})),
            ("{uuid}", json!({"type": "string", "format": "uuid"})),
            ("{email}", json!({"type": "string", "format": "email"})),
            (
                "{hex}",
                json!({"type": "string", "pattern": "^[0-9a-fA-F]+$"}),
            ),
            ("{token}", json!({"type": "string"})),
            ("{param}", json!({"type": "string"})),
        ]
        .into_iter()
        .find(|(k, _)| tail.starts_with(k))?;
        let base = &kind[1..kind.len() - 1];
        let same = params.iter().filter(|(n, _)| n.starts_with(base)).count();
        let name = if same == 0 {
            base.to_string()
        } else {
            format!("{base}{}", same + 1)
        };
        out.push('{');
        out.push_str(&name);
        out.push('}');
        params.push((name, schema));
        rest = &tail[kind.len()..];
    }
    out.push_str(rest);
    Some((out, params))
}

/// The schema of a value seen with these types. Query and form values are strings on
/// the wire, so a mix of types there is a string; a mix in JSON has no type.
pub(super) fn type_schema(types: &[u32; N_TYPES], text: bool) -> Value {
    let seen: Vec<ValueType> = ValueType::ALL
        .into_iter()
        .filter(|t| *t != ValueType::Null && types[*t as usize] > 0)
        .collect();
    let stringish = |t: &ValueType| {
        matches!(
            t,
            ValueType::String
                | ValueType::Uuid
                | ValueType::Email
                | ValueType::Date
                | ValueType::DateTime
        )
    };
    let mut s = match seen.as_slice() {
        [] => json!({}),
        [ValueType::Integer] => json!({"type": "integer"}),
        [ValueType::Integer, ValueType::Number] | [ValueType::Number] => {
            json!({"type": "number"})
        }
        [ValueType::Boolean] => json!({"type": "boolean"}),
        [ValueType::Object] => json!({"type": "object"}),
        [ValueType::Array] => json!({"type": "array", "items": {}}),
        [one] if stringish(one) && *one != ValueType::String => {
            json!({"type": "string", "format": one.as_str()})
        }
        many if text || many.iter().all(stringish) => json!({"type": "string"}),
        _ => json!({}),
    };
    if types[ValueType::Null as usize] > 0 {
        s["nullable"] = true.into();
    }
    s
}

/// A body schema built from dotted field paths (`user.name`, `items[].sku`).
#[derive(Default)]
struct Node<'a> {
    stat: Option<&'a ParamStat>,
    children: std::collections::BTreeMap<&'a str, Node<'a>>,
    items: Option<Box<Node<'a>>>,
}

impl<'a> Node<'a> {
    fn insert(&mut self, path: &'a str, stat: &'a ParamStat) {
        let mut node = self;
        for seg in path.split('.') {
            let name = seg.trim_end_matches("[]");
            let arrays = (seg.len() - name.len()) / 2;
            if !name.is_empty() {
                node = node.children.entry(name).or_default();
            }
            for _ in 0..arrays {
                node = node.items.get_or_insert_with(Default::default);
            }
        }
        node.stat = Some(stat);
    }

    /// `seen`: how often this node was seen, to tell required children.
    fn schema(&self, seen: u64, text: bool) -> Value {
        let seen = self.stat.map_or(seen, |s| s.seen);
        if !self.children.is_empty() {
            // keys that were values (`{n}`, `{email}`, …): a map, not named properties
            let (map, named): (Vec<_>, Vec<_>) =
                self.children.iter().partition(|(k, _)| k.starts_with('{'));
            let props: Map<String, Value> = named
                .iter()
                .map(|(k, n)| (k.to_string(), n.schema(seen, text)))
                .collect();
            let required: Vec<&str> = named
                .iter()
                .filter(|(_, n)| seen >= 3 && n.stat.is_some_and(|s| s.seen >= seen))
                .map(|(k, _)| **k)
                .collect();
            let mut s = json!({"type": "object"});
            if !props.is_empty() {
                s["properties"] = props.into();
            }
            if let [(_, n)] = map.as_slice() {
                s["additionalProperties"] = n.schema(seen, text);
            } else if !map.is_empty() {
                s["additionalProperties"] = true.into();
            }
            if !required.is_empty() {
                s["required"] = required.into();
            }
            return s;
        }
        if let Some(items) = &self.items {
            return json!({"type": "array", "items": items.schema(seen, text)});
        }
        self.stat
            .map_or_else(|| json!({}), |s| type_schema(&s.types, text))
    }
}

fn operation(
    key: &str,
    r: &Route,
    spec: Option<&ApiSpec>,
    path_params: &[(String, Value)],
) -> Value {
    let (method, template) = key.split_once(' ').unwrap_or(("", key));
    let mut params: Vec<Value> = path_params
        .iter()
        .map(|(name, schema)| json!({"name": name, "in": "path", "required": true, "schema": schema}))
        .collect();
    let mut json_body = Node::default();
    let mut form_body = Node::default();
    for (k, p) in &r.params {
        match split_key(k) {
            ("query", name) => params.push(json!({
                "name": name,
                "in": "query",
                "required": r.sampled >= 3 && p.seen >= r.sampled,
                "schema": type_schema(&p.types, true),
            })),
            ("json", path) => json_body.insert(path, p),
            ("form", name) => form_body.insert(name, p),
            _ => {}
        }
    }
    let mut op = json!({
        "summary": format!("Observed {method} {template}"),
        "responses": r.stats.statuses.iter()
            .map(|(s, n)| (s.to_string(), json!({"description": format!("Observed {n} times")})))
            .collect::<Map<String, Value>>(),
        "x-pattern-guard": {
            "requests": r.stats.requests,
            "first_seen": r.stats.first_seen,
            "last_seen": r.stats.last_seen,
        },
    });
    if !params.is_empty() {
        op["parameters"] = params.into();
    }
    let mut content = Map::new();
    if !json_body.children.is_empty() || json_body.items.is_some() {
        content.insert(
            "application/json".into(),
            json!({"schema": json_body.schema(r.sampled, false)}),
        );
    }
    if !form_body.children.is_empty() {
        content.insert(
            "application/x-www-form-urlencoded".into(),
            json!({"schema": form_body.schema(r.sampled, true)}),
        );
    }
    if !content.is_empty() {
        op["requestBody"] = json!({"content": content});
    }
    if r.data_classes != 0 {
        op["x-pattern-guard"]["data"] = data_json(r);
    }
    if r.auth_with > 0 {
        let mut security: Vec<Value> = auth::names(r.auth_schemes)
            .into_iter()
            .map(|n| {
                let mut requirement = Map::new();
                requirement.insert(n.to_string(), json!([]));
                Value::Object(requirement)
            })
            .collect();
        if r.auth_with < r.sampled {
            security.push(json!({})); // seen without credentials too
        }
        op["security"] = security.into();
    }
    if let Some(spec) = spec {
        let documented = r
            .documented_by(spec, method, template)
            .and_then(|i| spec.operation(i))
            .map(|o| o.path.clone());
        op["x-pattern-guard"]["documented"] = documented.is_some().into();
        if let Some(p) = documented {
            op["x-pattern-guard"]["spec_path"] = p.into();
        }
    }
    op
}

fn security_scheme(name: &str) -> Value {
    match name {
        "bearer" => json!({"type": "http", "scheme": "bearer"}),
        "basic" => json!({"type": "http", "scheme": "basic"}),
        "digest" => json!({"type": "http", "scheme": "digest"}),
        "authorization" => json!({"type": "apiKey", "in": "header", "name": "Authorization"}),
        "x-api-key" => json!({"type": "apiKey", "in": "header", "name": "X-API-Key"}),
        "api-key" => json!({"type": "apiKey", "in": "header", "name": "Api-Key"}),
        _ => json!({"type": "apiKey", "in": "header", "name": "X-Auth-Token"}),
    }
}

/// A draft OpenAPI 3.0.3 document of the confirmed routes in `routes` that the
/// application served:
/// paths from the templates, path, query and body parameters with their inferred types
/// (required when every sampled request had them), the status codes seen, and security
/// where requests carried credentials. Routes with a cut template, braces in the path or
/// a method OpenAPI doesn't know are left out.
pub fn draft_document(routes: &[(String, Route)], spec: Option<&ApiSpec>, since: u64) -> Value {
    const METHODS: [&str; 8] = [
        "get", "put", "post", "delete", "options", "head", "patch", "trace",
    ];
    let mut paths: std::collections::BTreeMap<String, Map<String, Value>> = Default::default();
    let mut schemes = std::collections::BTreeSet::new();
    let mut listed = 0usize;
    for (key, r) in routes {
        if !r.confirmed || r.stats.served == 0 {
            continue;
        }
        let (method, template) = key.split_once(' ').unwrap_or(("", key.as_str()));
        let m = method.to_ascii_lowercase();
        if !METHODS.contains(&m.as_str()) {
            continue;
        }
        let Some((path, path_params)) = openapi_path(template) else {
            continue;
        };
        schemes.extend(auth::names(r.auth_schemes));
        paths
            .entry(path)
            .or_default()
            .insert(m, operation(key, r, spec, &path_params));
        listed += 1;
    }
    let mut doc = json!({
        "openapi": "3.0.3",
        "info": {
            "title": "Draft API from observed traffic",
            "version": "draft",
            "description": format!(
                "Generated by Pattern-Guard from {listed} confirmed operations the application \
                 served (observed since Unix time {since}). Types are inferred from the \
                 requests seen; review before using it as the API description."
            ),
        },
        "paths": paths,
    });
    if !schemes.is_empty() {
        let defs: Map<String, Value> = schemes
            .into_iter()
            .map(|n| (n.to_string(), security_scheme(n)))
            .collect();
        doc["components"] = json!({"securitySchemes": defs});
    }
    doc
}
