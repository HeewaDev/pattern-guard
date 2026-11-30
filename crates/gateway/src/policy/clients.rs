//! `[clients]`: what kind of client each route serves (`browser`, `app`, `server`).
//!
//! The behavioural engine's `Challenge` means "unsure": its evidence alone can't block.
//! Only a browser can solve the proof-of-work challenge, so the kind of a route decides
//! what becomes of that verdict (`proxy::verdict::Unsure`). Nothing else reads it: the
//! WAF, rules, rate limits, bans, reputation and the engine's own blocks are the same on
//! every kind.
//!
//! Paths are matched like `[[rules]]` (`policy::path`): an `app` or `server` route lifts a
//! mitigation, so it is an **exemption** and its path conditions must hold for the raw and
//! the canonical path exactly (`/%77ebhooks/x` or `/webhooks/../admin` is not on
//! `/webhooks/`); a `browser` route (under an `app` or `server` default) brings the
//! challenge back, so it is a **protection** and either view is enough, ignoring case.

use hyper::Method;
use regex::Regex;

use crate::config::{ClientKind, ClientsConfig};
use crate::policy::path::PathView;

/// Most `[[clients.routes]]` entries: each request may try them all.
pub const MAX_ROUTES: usize = 256;

struct Route {
    path_prefix: Option<String>,
    path_re: Option<Regex>,
    methods: Vec<Method>,
    kind: ClientKind,
}

impl Route {
    fn matches(&self, method: &Method, path: &PathView) -> bool {
        if !self.methods.is_empty() && !self.methods.contains(method) {
            return false;
        }
        let exemption = self.kind != ClientKind::Browser;
        if let Some(p) = &self.path_prefix {
            let hit = if exemption {
                path.exempts_prefix(p)
            } else {
                path.protects_prefix(p)
            };
            if !hit {
                return false;
            }
        }
        if let Some(re) = &self.path_re {
            let hit = if exemption {
                path.exempts_regex(re)
            } else {
                path.protects_regex(re)
            };
            if !hit {
                return false;
            }
        }
        true
    }
}

/// The compiled `[clients]` section (rebuilt on reload).
#[derive(Default)]
pub struct ClientKinds {
    default: ClientKind,
    routes: Vec<Route>,
}

impl ClientKinds {
    pub fn compile(cfg: &ClientsConfig) -> Result<Self, String> {
        if cfg.routes.len() > MAX_ROUTES {
            return Err(format!(
                "clients.routes: at most {MAX_ROUTES} entries (got {})",
                cfg.routes.len()
            ));
        }
        let mut routes = Vec::with_capacity(cfg.routes.len());
        for (i, r) in cfg.routes.iter().enumerate() {
            let what = format!("clients.routes[{i}]");
            if r.path.is_none() && r.path_regex.is_none() {
                return Err(format!(
                    "{what}: set path or path_regex (clients.default is the kind of every other route)"
                ));
            }
            if let Some(p) = r.path.as_deref().filter(|p| !p.starts_with('/')) {
                return Err(format!("{what}: path must start with / (got {p:?})"));
            }
            let path_re = (r.path_regex.as_deref())
                .map(|p| Regex::new(p).map_err(|e| format!("{what}: bad path_regex: {e}")))
                .transpose()?;
            let methods = (r.methods.iter())
                .map(|m| {
                    Method::from_bytes(m.to_ascii_uppercase().as_bytes())
                        .map_err(|_| format!("{what}: methods: {m:?} is not an HTTP method"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            routes.push(Route {
                path_prefix: r.path.clone(),
                path_re,
                methods,
                kind: r.kind,
            });
        }
        Ok(Self {
            default: cfg.default,
            routes,
        })
    }

    /// The kind of client the route of `method path` serves: the first matching entry's,
    /// else `default`.
    pub fn kind(&self, method: &Method, path: &str) -> ClientKind {
        if self.routes.is_empty() {
            return self.default;
        }
        let view = PathView::new(path);
        (self.routes.iter())
            .find(|r| r.matches(method, &view))
            .map_or(self.default, |r| r.kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ClientKind::{App, Browser, Server};

    fn kinds(toml: &str) -> Result<ClientKinds, String> {
        let cfg = crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n{toml}"
        ))?;
        ClientKinds::compile(&cfg.clients)
    }

    fn kind(k: &ClientKinds, method: &str, path: &str) -> ClientKind {
        k.kind(&Method::from_bytes(method.as_bytes()).unwrap(), path)
    }

    #[test]
    fn every_route_is_a_browser_route_by_default() {
        let k = kinds("").unwrap();
        assert_eq!(kind(&k, "POST", "/webhooks/pay"), Browser);
        let k = kinds("[clients]\ndefault = \"app\"\n").unwrap();
        assert_eq!(kind(&k, "GET", "/anything"), App);
    }

    #[test]
    fn routes_match_path_and_methods_and_the_first_decides() {
        let k = kinds(
            r#"
[[clients.routes]]
path = "/webhooks/"
methods = ["post"]
kind = "server"
[[clients.routes]]
path_regex = "^/api/v[0-9]+/"
kind = "app"
[[clients.routes]]
path = "/api/"
kind = "server"
"#,
        )
        .unwrap();
        assert_eq!(kind(&k, "POST", "/webhooks/pay"), Server);
        assert_eq!(kind(&k, "GET", "/webhooks/pay"), Browser, "methods");
        assert_eq!(kind(&k, "PUT", "/api/v2/orders"), App, "the first match");
        assert_eq!(kind(&k, "PUT", "/api/orders"), Server);
        assert_eq!(kind(&k, "GET", "/shop"), Browser, "the default");
    }

    #[test]
    fn app_and_server_routes_need_the_raw_and_the_canonical_path() {
        let k = kinds(
            "[[clients.routes]]\npath = \"/webhooks/\"\nkind = \"server\"\n\
             [[clients.routes]]\npath_regex = \"^/app/\"\nkind = \"app\"\n",
        )
        .unwrap();
        assert_eq!(kind(&k, "POST", "/webhooks/pay"), Server);
        assert_eq!(kind(&k, "POST", "/webhooks/a%2Fb"), Server, "%2F stays");
        for p in [
            "/%77ebhooks/pay",      // canonical only
            "/webhooks/../account", // raw only
            "/webhooks/..;/account",
            "/WEBHOOKS/pay", // exact case
            "//webhooks/pay",
        ] {
            assert_eq!(kind(&k, "POST", p), Browser, "{p}");
        }
        assert_eq!(kind(&k, "GET", "/app/feed"), App);
        assert_eq!(kind(&k, "GET", "/%61pp/feed"), Browser);
        assert_eq!(kind(&k, "GET", "/app/../login"), Browser);
    }

    #[test]
    fn browser_routes_under_another_default_match_either_path() {
        let k = kinds(
            "[clients]\ndefault = \"server\"\n[[clients.routes]]\npath = \"/portal/\"\nkind = \"browser\"\n",
        )
        .unwrap();
        assert_eq!(kind(&k, "GET", "/portal/login"), Browser);
        for p in ["/%70ortal/login", "/PORTAL/login", "/x/../portal/login"] {
            assert_eq!(kind(&k, "GET", p), Browser, "{p}");
        }
        assert_eq!(kind(&k, "POST", "/hooks/pay"), Server);
    }

    #[test]
    fn bad_routes_are_refused_naming_the_entry() {
        let route = |body: &str| kinds(&format!("[[clients.routes]]\n{body}\n"));
        let e = route("methods = [\"POST\"]\nkind = \"server\"")
            .err()
            .unwrap();
        assert!(
            e.contains("clients.routes[0]") && e.contains("path or path_regex"),
            "{e}"
        );
        let e = route("path = \"webhooks\"\nkind = \"server\"")
            .err()
            .unwrap();
        assert!(
            e.contains("clients.routes[0]: path must start with /"),
            "{e}"
        );
        let e = route("path_regex = \"(\"\nkind = \"app\"").err().unwrap();
        assert!(e.contains("clients.routes[0]: bad path_regex"), "{e}");
        let e = route("path = \"/a\"\nmethods = [\"G ET\"]\nkind = \"app\"")
            .err()
            .unwrap();
        assert!(e.contains("clients.routes[0]: methods"), "{e}");
        // parsed by serde: unknown keys and kinds, a missing kind
        let e = route("path = \"/a\"\npath_prefix = \"/a\"\nkind = \"app\"")
            .err()
            .unwrap();
        assert!(e.contains("path_prefix"), "{e}");
        assert!(route("path = \"/a\"\nkind = \"robot\"").is_err());
        assert!(route("path = \"/a\"").err().unwrap().contains("kind"));
        assert!(kinds("[clients]\ndefault = \"robot\"\n").is_err());
        // bounded
        let many: String = (0..=MAX_ROUTES)
            .map(|i| format!("[[clients.routes]]\npath = \"/r{i}/\"\nkind = \"app\"\n"))
            .collect::<Vec<_>>()
            .concat();
        let e = kinds(&many).err().unwrap();
        assert!(e.contains("clients.routes: at most 256"), "{e}");
        let fits: String = (0..MAX_ROUTES)
            .map(|i| format!("[[clients.routes]]\npath = \"/r{i}/\"\nkind = \"app\"\n"))
            .collect::<Vec<_>>()
            .concat();
        assert!(kinds(&fits).is_ok());
    }
}
