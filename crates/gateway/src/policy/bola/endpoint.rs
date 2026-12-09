//! A configured endpoint: its template, resource namespaces, methods and thresholds; and
//! the sensitivity a route's data-classification label gives it.

use hyper::http::request::Parts;

use super::names::Namespaces;
use super::{MAX_THRESHOLD, names, store};
use crate::config::{BolaAction, BolaConfig, BolaEndpointConfig, Sensitivity};
use crate::hardening::classify::Class;
use crate::policy::path::PathView;
use crate::util::form_decode;

/// Count thresholds of one endpoint (0 = that signal is off).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    pub unowned: u32,
    pub distinct: u32,
    pub sequential: u32,
    pub not_found: u32,
}

impl Thresholds {
    /// For `sensitivity = "high"`: half of each, rounded up, at least 2.
    fn stricter(self) -> Self {
        let half = |v: u32| if v == 0 { 0 } else { v.div_ceil(2).max(2) };
        Self {
            unowned: half(self.unowned),
            distinct: half(self.distinct),
            sequential: half(self.sequential),
            not_found: half(self.not_found),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Literal(String),
    Param,
}

pub(super) struct Endpoint {
    /// Which learned state is this endpoint's (stable across reloads, by name).
    pub(super) id: u64,
    pub(super) name: String,
    segs: Vec<Seg>,
    /// Index in `segs` of the object parameter.
    param: usize,
    pub(super) param_name: String,
    /// The endpoint's resource namespaces (`names.rs`), indexes into `Bola::names`: the
    /// segment before the parameter, then the parameter's name.
    pub(super) ns: Vec<usize>,
    methods: Vec<String>,
    sensitivity: Option<Sensitivity>,
    pub(super) action: BolaAction,
    /// The section's thresholds, and this endpoint's explicit overrides.
    base: Thresholds,
    overrides: [Option<u32>; 4],
}

impl Endpoint {
    pub(super) fn compile(
        c: &BolaEndpointConfig,
        id: u64,
        s: &BolaConfig,
        space: &mut Namespaces,
    ) -> Result<Self, String> {
        let what = format!("bola endpoint {:?}", c.path);
        if !c.path.starts_with('/') {
            return Err(format!("{what}: the path must start with /"));
        }
        let mut segs = Vec::new();
        let mut names = Vec::new();
        for seg in c.path.split('/').filter(|s| !s.is_empty()) {
            if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                if name.is_empty() || names.contains(&name) {
                    return Err(format!("{what}: parameters need distinct names ({{id}})"));
                }
                names.push(name);
                segs.push(Seg::Param);
            } else if seg.contains(['{', '}', '*']) {
                return Err(format!("{what}: a segment is either text or one {{name}}"));
            } else {
                segs.push(Seg::Literal(seg.to_ascii_lowercase()));
            }
        }
        let param_name = match &c.param {
            Some(p) if names.contains(&p.as_str()) => p.clone(),
            Some(p) => return Err(format!("{what}: no parameter {{{p}}} in the path")),
            None => names
                .last()
                .ok_or_else(|| format!("{what}: name the object parameter, e.g. /orders/{{id}}"))?
                .to_string(),
        };
        let nth = names
            .iter()
            .position(|n| *n == param_name)
            .expect("present");
        let param = (segs.iter().enumerate())
            .filter(|(_, s)| **s == Seg::Param)
            .nth(nth)
            .map(|(i, _)| i)
            .expect("present");
        let overrides = [c.unowned, c.distinct, c.sequential, c.not_found];
        if overrides.iter().flatten().any(|&v| v > MAX_THRESHOLD) {
            return Err(format!(
                "{what}: thresholds must be at most {MAX_THRESHOLD}"
            ));
        }
        if c.sequential.is_some_and(|v| v > store::BLOCK_IDS) {
            return Err(format!(
                "{what}: sequential must be at most {} (the ids in a block)",
                store::BLOCK_IDS
            ));
        }
        // the resource: the collection segment, then the parameter's name (`{order_id}`)
        let collection = param.checked_sub(1).and_then(|i| match &segs[i] {
            Seg::Literal(l) => names::noun(l),
            Seg::Param => None,
        });
        let from_param = match names::id_key(&param_name) {
            Some((_, Some(prefix))) => names::noun(names::last_word(prefix)),
            Some((_, None)) => None,
            None => names::noun(&param_name),
        };
        let mut ns: Vec<usize> = Vec::new();
        for n in [collection, from_param].into_iter().flatten() {
            let i = space.add(n);
            if !ns.contains(&i) {
                ns.push(i);
            }
        }
        if ns.is_empty() {
            return Err(format!(
                "{what}: name the resource: put its collection before the parameter (/orders/{{id}}) or name the parameter after it ({{order}})"
            ));
        }
        Ok(Self {
            id,
            name: c.name.clone().unwrap_or_else(|| c.path.clone()),
            segs,
            param,
            param_name,
            ns,
            methods: c.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
            sensitivity: c.sensitivity,
            action: c.action.unwrap_or(s.action),
            base: Thresholds {
                unowned: s.unowned,
                distinct: s.distinct,
                sequential: s.sequential,
                not_found: s.not_found,
            },
            overrides,
        })
    }

    /// The thresholds that apply. `label` is the endpoint's data-classification label
    /// ([`classification_label`]); an explicit `sensitivity` wins over it, and explicit
    /// thresholds over both.
    pub fn thresholds(&self, label: Option<Sensitivity>) -> Thresholds {
        let t = match self.sensitivity.or(label).unwrap_or(Sensitivity::Normal) {
            Sensitivity::Normal => self.base,
            Sensitivity::High => self.base.stricter(),
        };
        let [u, d, s, n] = self.overrides;
        Thresholds {
            unowned: u.unwrap_or(t.unowned),
            distinct: d.unwrap_or(t.distinct),
            sequential: s.unwrap_or(t.sequential),
            not_found: n.unwrap_or(t.not_found),
        }
    }

    /// The scope of a matched path (its segments `got`): the values of the endpoint's
    /// other parameters, percent-decoded (`acme` for `/t/acme/invoices/5` under
    /// `/t/{tenant}/invoices/{id}`); `""` for an endpoint with one parameter.
    fn scope_of(&self, got: &[&str]) -> String {
        let mut scope = String::new();
        for (i, (seg, g)) in self.segs.iter().zip(got).enumerate() {
            if *seg == Seg::Param && i != self.param {
                if !scope.is_empty() {
                    scope.push('\u{1f}');
                }
                scope.push_str(&percent_decode(g));
            }
        }
        scope
    }

    /// The object parameter of `path` and its scope, percent-decoded, if `path` is this
    /// endpoint.
    pub(super) fn capture(&self, path: &str) -> Option<(String, String)> {
        let got: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if got.len() != self.segs.len() {
            return None;
        }
        for (seg, g) in self.segs.iter().zip(&got) {
            if let Seg::Literal(l) = seg {
                if !g.eq_ignore_ascii_case(l) {
                    return None;
                }
            }
        }
        Some((percent_decode(got[self.param]), self.scope_of(&got)))
    }

    /// The scope of `path` if it is this endpoint's collection: the template up to the
    /// object parameter (`/api/orders` for `/api/orders/{id}`).
    pub(super) fn collection(&self, path: &str) -> Option<String> {
        let got: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        (got.len() == self.param
            && (self.segs.iter().zip(&got)).all(|(seg, g)| match seg {
                Seg::Literal(l) => g.eq_ignore_ascii_case(l),
                Seg::Param => true,
            }))
        .then(|| self.scope_of(&got))
    }

    /// Whether requests of `method` are judged here.
    pub(super) fn allows(&self, method: &str) -> bool {
        self.methods.is_empty() || self.methods.iter().any(|m| m == method)
    }

    /// The object of a request to this endpoint, and its scope: the canonical path first,
    /// then the raw one (a protection matches either view). Any method: one that isn't
    /// judged still mustn't teach (see `Bola::check`).
    pub(super) fn object(&self, parts: &Parts) -> Option<(String, String)> {
        let view = PathView::new(parts.uri.path());
        self.capture(view.canonical())
            .or_else(|| self.capture(view.raw()))
    }
}

/// The sensitivity a route's data-classification label gives a `[bola]` endpoint: the
/// most sensitive data the API inventory found in the route's sampled answers (`[api]
/// classify_one_in`, `Inventory::sensitivity_of`). Phone numbers, IBANs, secrets,
/// national ids and card numbers make it `High` (half the thresholds, as `sensitivity
/// = "high"` does) unless the endpoint sets `sensitivity` or the thresholds itself; an
/// e-mail address alone, which nearly every account answer holds, doesn't.
pub fn classification_label(label: Option<Class>) -> Option<Sensitivity> {
    match label? {
        Class::Email => None,
        Class::Phone | Class::Iban | Class::Secret | Class::NationalId | Class::Card => {
            Some(Sensitivity::High)
        }
    }
}

/// `%XX` decoding of a path segment (`+` is not a space in a path).
pub(super) fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    form_decode(&s.replace('+', "%2B"))
}
