//! `[[waf.exclusions]]` and `[waf] exclusion_packages`: indicators the WAF leaves out at
//! some locations of some paths, where an application sends what looks like an attack
//! (an editor's HTML, a password's random characters). The WAF applies them as it scores
//! each value (`pattern_guard::waf::Exclusion`), so a value keeps whatever else it matches.
//!
//! Paths: a pattern with `*` (`*/wp-admin/post.php`, `/api/*/notes`) must match the whole
//! path; one without is a prefix (`/admin` covers `/admin/x`). Both the path as sent and
//! its canonical form must match, as for `exclude_paths`, so `/admin/../x` doesn't borrow
//! `/admin`'s exclusions.

use hyper::Method;
use pattern_guard::waf::{AttackClass, Exclusion, glob};
use serde::Deserialize;

use crate::config::{WafConfig, WafExclusionConfig};
use crate::policy::path::PathView;

/// Built-in packages: (name, TOML with `[[exclusions]]`).
pub const PACKAGES: &[(&str, &str)] = &[(
    "wordpress",
    include_str!("../../data/waf-exclusions/wordpress.toml"),
)];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    exclusions: Vec<WafExclusionConfig>,
}

#[derive(Debug, Clone)]
struct Rule {
    name: String,
    paths: Vec<String>,
    methods: Vec<Method>,
    exclusion: Exclusion,
}

/// The compiled exclusions of a config (packages first, then its own).
#[derive(Debug, Clone, Default)]
pub struct WafExclusions {
    rules: Vec<Rule>,
}

fn compile_rule(e: &WafExclusionConfig, what: &str) -> Result<Rule, String> {
    for p in &e.paths {
        if !p.starts_with('/') && !p.starts_with('*') {
            return Err(format!("{what}: paths must start with / or * (got {p:?})"));
        }
    }
    let methods = (e.methods.iter())
        .map(|m| {
            Method::from_bytes(m.to_ascii_uppercase().as_bytes())
                .map_err(|_| format!("{what}: {m:?} is not an HTTP method"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let classes = (e.classes.iter())
        .map(|c| {
            AttackClass::from_name(c).ok_or_else(|| {
                let names: Vec<&str> = AttackClass::ALL.iter().map(|c| c.as_str()).collect();
                format!("{what}: unknown class {c:?} (one of {})", names.join(", "))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if e.paths.is_empty() && e.locations.is_empty() {
        return Err(format!(
            "{what}: set paths or locations (an exclusion of everything everywhere is waf.enabled = false)"
        ));
    }
    if e.locations.iter().any(|l| l.trim().is_empty())
        || e.indicators.iter().any(|i| i.trim().is_empty())
    {
        return Err(format!("{what}: empty location or indicator"));
    }
    Ok(Rule {
        name: e.name.clone(),
        paths: e.paths.clone(),
        methods,
        exclusion: Exclusion {
            locations: e.locations.clone(),
            indicators: e.indicators.clone(),
            classes,
        },
    })
}

impl WafExclusions {
    pub fn compile(cfg: &WafConfig) -> Result<Self, String> {
        let mut rules = Vec::new();
        for name in &cfg.exclusion_packages {
            let Some((_, toml)) = PACKAGES.iter().find(|(n, _)| n == name) else {
                let known: Vec<&str> = PACKAGES.iter().map(|(n, _)| *n).collect();
                return Err(format!(
                    "waf.exclusion_packages: unknown package {name:?} (one of {})",
                    known.join(", ")
                ));
            };
            let p: Package =
                toml::from_str(toml).map_err(|e| format!("waf exclusion package {name}: {e}"))?;
            for (i, e) in p.exclusions.iter().enumerate() {
                rules.push(compile_rule(
                    e,
                    &format!("waf exclusion package {name} [{i}]"),
                )?);
            }
        }
        for (i, e) in cfg.exclusions.iter().enumerate() {
            let mut r = compile_rule(e, &format!("waf.exclusions[{i}]"))?;
            if r.name.is_empty() {
                r.name = format!("waf.exclusions[{i}]");
            }
            rules.push(r);
        }
        Ok(Self { rules })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The exclusions that apply to a request, with their names.
    pub fn applicable(&self, method: &Method, path: &str) -> (Vec<&Exclusion>, Vec<&str>) {
        if self.rules.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let view = PathView::new(path);
        self.rules
            .iter()
            .filter(|r| r.methods.is_empty() || r.methods.contains(method))
            .filter(|r| {
                r.paths.is_empty()
                    || r.paths.iter().any(|p| {
                        if p.contains('*') {
                            view.exempts_with(|v| glob(p, v))
                        } else {
                            view.exempts_prefix(p)
                        }
                    })
            })
            .map(|r| (&r.exclusion, r.name.as_str()))
            .unzip()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waf(toml: &str) -> Result<WafExclusions, String> {
        let cfg = crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://x\"\n[waf]\n{toml}"
        ))?;
        WafExclusions::compile(&cfg.waf)
    }

    #[test]
    fn packages_and_own_rules_compile_and_match_paths() {
        let w = waf("exclusion_packages = [\"wordpress\"]\n[[waf.exclusions]]\nname = \"notes\"\npaths = [\"/api/*/notes\"]\nmethods = [\"post\"]\nlocations = [\"json.text\"]\nclasses = [\"xss\"]\n").unwrap();
        let names = |m: &str, p: &str| {
            w.applicable(&Method::from_bytes(m.as_bytes()).unwrap(), p)
                .1
        };
        assert_eq!(
            names("POST", "/blog/wp-admin/post.php"),
            ["WordPress: post editor"]
        );
        assert!(
            names("POST", "/wp-admin/post.php/../../shop/checkout").is_empty(),
            "a traversal doesn't borrow it"
        );
        assert!(names("POST", "/wp-admin/post.phpx").is_empty());
        assert_eq!(names("POST", "/api/v2/notes"), ["notes"]);
        assert!(names("GET", "/api/v2/notes").is_empty(), "methods");
        assert!(
            names("POST", "/api/v2/notes/7").is_empty(),
            "a * pattern matches the whole path"
        );
        assert!(
            names("GET", "/wp-json/wp/v2/posts/12").contains(&"WordPress: block editor (REST API)")
        );
        let wp = waf("exclusion_packages = [\"wordpress\"]\n").unwrap();
        assert!(wp.rules.len() >= 8);
    }

    #[test]
    fn bad_rules_are_refused() {
        assert!(
            waf("exclusion_packages = [\"drupal\"]\n")
                .unwrap_err()
                .contains("wordpress")
        );
        assert!(
            waf("[[waf.exclusions]]\nlocations = [\"query:q\"]\nclasses = [\"sqli\"]\n")
                .unwrap_err()
                .contains("sql_injection")
        );
        assert!(
            waf("[[waf.exclusions]]\nclasses = [\"xss\"]\n")
                .unwrap_err()
                .contains("paths or locations")
        );
        assert!(
            waf("[[waf.exclusions]]\npaths = [\"admin\"]\n")
                .unwrap_err()
                .contains("start with")
        );
        assert!(waf("[[waf.exclusions]]\npaths = [\"/a\"]\nmethods = [\"G ET\"]\n").is_err());
        assert!(
            waf("[[waf.exclusions]]\npaths = [\"/a\"]\nnmae = \"typo\"\n").is_err(),
            "unknown keys"
        );
    }
}
