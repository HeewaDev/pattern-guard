use std::net::IpAddr;

use hyper::http::request::Parts;

use super::*;
use hyper::Request;

/// Definitions and caches together, as the gateway holds them.
pub(in crate::policy) struct Ops {
    pub(in crate::policy) defs: Operations,
    pub(in crate::policy) caches: OperationCaches,
}

impl Ops {
    pub(in crate::policy) fn check(
        &self,
        ip: IpAddr,
        parts: &Parts,
        body: &[u8],
    ) -> (Option<OpHit>, Ticket<'_>) {
        self.defs.check(&self.caches, ip, parts, body)
    }

    pub(in crate::policy) fn check_at(
        &self,
        ip: IpAddr,
        parts: &Parts,
        body: &[u8],
        now: Instant,
    ) -> (Option<OpHit>, Ticket<'_>) {
        self.defs.check_at(&self.caches, ip, parts, body, now)
    }
}

pub(in crate::policy) fn ops(toml: &str) -> Ops {
    let cfg = crate::config::GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n{toml}"
    ))
    .unwrap();
    Ops {
        defs: Operations::compile(&cfg.operations, &cfg.logins).unwrap(),
        caches: OperationCaches::default(),
    }
}

pub(in crate::policy) fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(()).unwrap().into_parts().0
}

pub(in crate::policy) const IP: &str = "198.51.100.7";
