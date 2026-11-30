//! `[api] enforce`: requests checked against the OpenAPI spec (`[api] spec`) under
//! `enforce_paths`. A request whose method and path no operation documents (typed path
//! parameters included: `/items/abc` doesn't match `/items/{id}` with an integer id), or
//! that carries a query parameter or body field its operation doesn't declare (where the
//! spec declares them: a free-form object or an undocumented body says nothing), is a
//! violation: logged, or answered 400 (layer `api`). An undeclared body field is how
//! mass assignment (`"isAdmin": true`) gets in.

use crate::observability::apispec::ApiSpec;
use crate::observability::inventory::ValueType;

/// What a request did that the spec doesn't allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// No operation documents this method and path.
    Undocumented,
    /// A parameter its operation doesn't declare (`query:debug`, `json:isAdmin`).
    Undeclared(String),
}

impl Violation {
    pub fn kind(&self) -> &'static str {
        match self {
            Violation::Undocumented => "undocumented",
            Violation::Undeclared(_) => "undeclared",
        }
    }

    pub fn reason(&self, method: &str, path: &str) -> String {
        match self {
            Violation::Undocumented => {
                format!("api:undocumented {method} {path} (not in the OpenAPI spec)")
            }
            Violation::Undeclared(p) => {
                format!("api:undeclared {p} on {method} {path} (not in the OpenAPI spec)")
            }
        }
    }
}

/// The first violation of a request (`params` as `discovery::request_params` gives them).
pub fn check(
    spec: &ApiSpec,
    method: &str,
    path: &str,
    params: &[(String, ValueType)],
    check_params: bool,
) -> Option<Violation> {
    let Some(i) = spec.find(method, path) else {
        return Some(Violation::Undocumented);
    };
    if !check_params || method == "OPTIONS" {
        return None;
    }
    let op = spec.operation(i)?;
    params
        .iter()
        .find(|(k, _)| op.declares(k) == Some(false))
        .map(|(k, _)| Violation::Undeclared(k.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{"openapi":"3.0.3","info":{"title":"shop","version":"1"},"paths":{
      "/api/items/{id}":{"get":{"parameters":[
        {"name":"id","in":"path","required":true,"schema":{"type":"integer"}},
        {"name":"page","in":"query","schema":{"type":"integer"}}]}},
      "/api/items":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","properties":{
        "name":{"type":"string"},"price":{"type":"number"}}}}}}}},
      "/api/notes":{"post":{"requestBody":{"content":{"application/json":{"schema":{"type":"object","additionalProperties":true}}}}}}
    }}"#;

    fn p(keys: &[&str]) -> Vec<(String, ValueType)> {
        keys.iter()
            .map(|k| (k.to_string(), ValueType::String))
            .collect()
    }

    #[test]
    fn routes_methods_and_parameters() {
        let spec = ApiSpec::from_json_str(SPEC).unwrap();
        let v = |m: &str, path: &str, keys: &[&str]| check(&spec, m, path, &p(keys), true);
        assert_eq!(v("GET", "/api/items/7", &["query:page"]), None);
        assert_eq!(v("HEAD", "/api/items/7", &[]), None);
        assert_eq!(
            v("GET", "/api/items/abc", &[]),
            Some(Violation::Undocumented),
            "typed path parameter"
        );
        assert_eq!(
            v("DELETE", "/api/items/7", &[]),
            Some(Violation::Undocumented),
            "method"
        );
        assert_eq!(
            v("GET", "/api/admin/users", &[]),
            Some(Violation::Undocumented)
        );
        assert_eq!(
            v("GET", "/api/items/7", &["query:debug"]),
            Some(Violation::Undeclared("query:debug".into()))
        );
        assert_eq!(v("POST", "/api/items", &["json:name", "json:price"]), None);
        assert_eq!(
            v("POST", "/api/items", &["json:name", "json:isAdmin"]),
            Some(Violation::Undeclared("json:isAdmin".into())),
            "mass assignment"
        );
        assert_eq!(
            v("POST", "/api/notes", &["json:anything"]),
            None,
            "a free-form body says nothing"
        );
        assert_eq!(
            check(&spec, "GET", "/api/items/7", &p(&["query:debug"]), false),
            None,
            "routes only"
        );
        assert!(
            Violation::Undeclared("json:isAdmin".into())
                .reason("POST", "/api/items")
                .contains("json:isAdmin on POST /api/items")
        );
    }
}
