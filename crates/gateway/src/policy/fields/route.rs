//! The route an operation or a login applies to.

use hyper::http::request::Parts;
use regex::Regex;

use crate::policy::path::PathView;

/// Where an operation or login applies: a path prefix and / or regex, and methods.
pub(in crate::policy) struct Route {
    prefix: Option<String>,
    re: Option<Regex>,
    methods: Vec<String>,
}

impl Route {
    pub(in crate::policy) fn new(
        what: &str,
        prefix: &Option<String>,
        re: &Option<String>,
        methods: &[String],
    ) -> Result<Self, String> {
        if prefix.is_none() && re.is_none() {
            return Err(format!("{what}: set path or path_regex"));
        }
        Ok(Self {
            prefix: prefix.clone(),
            re: re
                .as_deref()
                .map(Regex::new)
                .transpose()
                .map_err(|e| format!("{what}: bad path_regex: {e}"))?,
            methods: methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
        })
    }

    pub(in crate::policy) fn matches(&self, parts: &Parts) -> bool {
        let path = PathView::new(parts.uri.path());
        self.prefix
            .as_deref()
            .is_none_or(|p| path.protects_prefix(p))
            && self.re.as_ref().is_none_or(|re| path.protects_regex(re))
            && (self.methods.is_empty() || self.methods.iter().any(|m| m == parts.method.as_str()))
    }
}
