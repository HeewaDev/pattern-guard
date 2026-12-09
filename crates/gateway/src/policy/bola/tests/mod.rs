//! Unit tests of BOLA detection: endpoints and config, signals, baselines, ownership
//! learning; the harness they share.

use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;

use http_body_util::BodyExt;
use hyper::http::request::Parts;
use hyper::{Method, Request, Response};

use super::*;
use crate::config::{BolaAction, GatewayConfig, Sensitivity};
use crate::identity::User;
use crate::state::State;

mod baselines;
mod endpoints;
mod ownership;
mod signals;

const SECRET: &str = "bola-test-secret-bola-test-secret-0001";
const T0: u64 = 1_800_000_000;

fn cfg(bola: &str) -> GatewayConfig {
    GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n[identity]\nhs256_secret = \"{SECRET}\"\n[bola]\n{bola}\n"
    ))
    .unwrap()
}

const ORDERS: &str = "[[bola.endpoints]]\npath = \"/api/orders/{id}\"\nname = \"orders\"\n";

struct T {
    state: Arc<State>,
}

fn user(hash: u64) -> Option<User> {
    Some(User { hash, claim: None })
}

fn parts(method: &str, uri: &str, content_type: Option<&str>) -> Parts {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(ct) = content_type {
        b = b.header("content-type", ct);
    }
    b.body(()).unwrap().into_parts().0
}

impl T {
    fn new(bola: &str) -> Self {
        Self {
            state: crate::build_state(cfg(bola)).unwrap(),
        }
    }

    fn req(&self, user: u64, method: &str, uri: &str, body: &str, now: u64) -> Option<BolaHit> {
        let ct = if body.starts_with('{') {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        self.req_as(user, method, uri, Some(ct), body, now)
    }

    fn req_as(
        &self,
        who: u64,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        let c = self.state.compiled();
        let (hit, _unsettled) = c.bola.check(
            &self.state.learned.bola,
            &self.state.runtime.metrics,
            user(who),
            &parts(method, uri, content_type),
            body.as_bytes(),
            now,
        );
        hit
    }

    /// An access and its answer.
    fn get(&self, user: u64, id: &str, status: u16, now: u64) -> Option<BolaHit> {
        self.answer(
            user,
            "GET",
            &format!("/api/orders/{id}"),
            status,
            &[],
            "",
            now,
        )
    }

    /// A request of `who` and its answer (`headers`, and a JSON `body` read to the end).
    #[allow(clippy::too_many_arguments)]
    fn answer(
        &self,
        who: u64,
        method: &str,
        uri: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        self.answer_as(user(who), method, uri, status, headers, body, now)
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_as(
        &self,
        who: Option<User>,
        method: &str,
        uri: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        self.exchange(who, method, uri, "", status, headers, body, now)
    }

    /// A request with a JSON body `sent` and its answer.
    #[allow(clippy::too_many_arguments)]
    fn exchange(
        &self,
        who: Option<User>,
        method: &str,
        uri: &str,
        sent: &str,
        status: u16,
        headers: &[(&str, &str)],
        body: &str,
        now: u64,
    ) -> Option<BolaHit> {
        let c = self.state.compiled();
        let m = Method::from_bytes(method.as_bytes()).unwrap();
        let ct = (!sent.is_empty()).then_some("application/json");
        let (hit, ticket) = c.bola.check(
            &self.state.learned.bola,
            &self.state.runtime.metrics,
            who,
            &parts(method, uri, ct),
            sent.as_bytes(),
            now,
        );
        let mut resp = Response::builder().status(status);
        if !body.is_empty() {
            resp = resp.header("content-type", "application/json");
        }
        for (k, v) in headers {
            resp = resp.header(*k, *v);
        }
        let resp = resp
            .body(crate::proxy::full(Bytes::from(body.to_string())))
            .unwrap();
        let resp = ticket.settle(&self.state, &m, status, resp);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(resp.into_body().collect()).unwrap();
        hit
    }

    /// The owned-object key of order `id`.
    fn key(&self, id: &str) -> u64 {
        let c = self.state.compiled();
        c.bola.names.key(c.bola.endpoints[0].ns[0], id).unwrap()
    }

    fn own(&self, user: u64, ids: &[&str]) {
        let h: Vec<u64> = ids.iter().map(|v| self.key(v)).collect();
        let lim = self.state.compiled().bola.limits;
        for chunk in h.chunks(lim.per_response()) {
            self.state.learned.bola.learn(user, chunk, lim);
        }
    }

    fn owns(&self, user: u64, id: &str) -> bool {
        self.state.learned.bola.lock().owns(user, &[self.key(id)])
    }

    fn signals(hit: &Option<BolaHit>) -> Vec<&'static str> {
        hit.as_ref().map(|h| h.signals.clone()).unwrap_or_default()
    }

    fn window(&self, user: u64) -> store::Window {
        let ep = self.state.compiled().bola.endpoints[0].id;
        let g = self.state.learned.bola.lock();
        g.windows.peek(&(ep, user)).unwrap().clone()
    }

    fn level(&self) -> Option<(u32, u32)> {
        let ep = self.state.compiled().bola.endpoints[0].id;
        self.state.learned.bola.lock().baseline(ep)
    }
}

use bytes::Bytes;

const ALICE: u64 = 0xa11c3;
const MALLORY: u64 = 0x6a11;
