//! One documented operation: its method, its path as segments, and what it declares.

use std::collections::HashSet;

/// What a path parameter accepts, from its schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ParamKind {
    Any,
    Integer,
    Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Piece {
    Lit(String),
    Param,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Seg {
    Lit(String),
    /// A whole segment that is one parameter (`{id}`).
    Param(ParamKind),
    /// Literal text and parameters in one segment (`{id}.json`, `v{major}`).
    Mixed(Vec<Piece>),
}

/// Whether a body field is declared, unknown (the schema says nothing usable) or open
/// below a prefix (a free-form object).
#[derive(Debug, Clone, Default)]
pub(super) struct Body {
    /// `None`: the operation documents no usable body schema.
    pub(super) fields: Option<HashSet<String>>,
    /// Object paths (`""` = the root) whose children are free-form.
    pub(super) open: Vec<String>,
}

/// One documented operation.
#[derive(Debug, Clone)]
pub struct Operation {
    /// Upper case (`GET`).
    pub method: String,
    /// The path as written in the document, without the base path.
    pub path: String,
    pub(super) segs: Vec<Seg>,
    pub(super) query: HashSet<String>,
    /// Prefixes of declared `deepObject` query parameters (`filter[`).
    pub(super) query_prefixes: Vec<String>,
    /// Any query parameter is fine (a free-form object parameter).
    pub(super) query_open: bool,
    pub(super) body: Body,
    /// The document lists a 3xx response (`/oauth/authorize`, `/logout`): a redirect is
    /// how the operation answers, so it counts as use.
    pub(super) redirects: bool,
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
    pub(super) fn literals(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| matches!(s, Seg::Lit(_)))
            .count()
    }
}
