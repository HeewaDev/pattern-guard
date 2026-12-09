//! How an enforced block is answered (`[block_response]`, prevent mode only). The
//! decision, the decision log (`layer`, `http.status`), the behavioural engine's feedback
//! and the inventory are the same in every mode: only what the client receives changes.
//!
//! * `standard`: the winning layer's answer (403 block page, 429 + `Retry-After`, the
//!   protocol and operation statuses). The default.
//! * `uniform`: one status (403), body, header set and body length for every block, so
//!   a client can't tell a WAF block from a rate limit, a ban or a protocol refusal. The
//!   request id is padded to its longest form.
//! * `tarpit`: the uniform answer, its body dripped out over `tarpit_secs`. At most
//!   `tarpit_max` at once; beyond that, the uniform answer at once.
//! * `fake_success`: a plausible 200 (an empty HTML page for browsers; `[]` for a `GET`
//!   of what looks like a collection, `{}` otherwise), with the security headers and
//!   `Cache-Control: no-store`.
//! * `shadow`: the request is forwarded to `shadow_upstream`, a sandbox, and its whole
//!   answer (at most 512 KiB, within `shadow_timeout_secs`) passed on with
//!   `Cache-Control: no-store`; otherwise, without a sandbox, beyond `shadow_max` at once
//!   or on a login or operation route, `fake_success`. Unless `shadow_forward_credentials`
//!   is set, the credentials the gateway knows of are removed first (`Cookie`,
//!   `Authorization`, the `[[operations]]` / `[[logins]]` identities, the
//!   `shadow_strip_headers`) and the sandbox's `Set-Cookie` dropped. A credential it
//!   doesn't know of (a form field on another route, an unlisted header) still reaches
//!   the sandbox.
//!
//! `standard_layers` keeps the standard answer for the layers named there.
//!
//! Here: the mode of a block and its answer. The modes that build an answer of their
//! own have a file each (`uniform.rs`, `tarpit.rs`, `fake_success.rs`, `shadow.rs`);
//! `slot.rs` caps the tarpits and the requests at the sandbox in progress.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use hyper::Response;
use hyper::http::request::Parts;
use pattern_guard::Assessment;

use super::responses::standard;
use super::{Body, Layer, Respond};
use crate::config::{BlockMode, BlockResponseConfig};
use crate::state::{Compiled, State};

mod fake_success;
mod shadow;
mod slot;
mod tarpit;
#[cfg(test)]
mod tests;
mod uniform;

use fake_success::fake_success;
use shadow::shadow;
use slot::{Gauge, Slot};
use tarpit::tarpit;
use uniform::uniform;

/// The block being answered.
pub(super) struct Blocked<'a> {
    pub(super) layer: Layer,
    pub(super) respond: &'a Respond,
    pub(super) peer: SocketAddr,
    pub(super) ip: IpAddr,
    pub(super) id: &'a str,
}

/// The mode for a block by `layer`: `standard` for the layers in `standard_layers`.
fn mode_for(cfg: &BlockResponseConfig, layer: Layer) -> BlockMode {
    if cfg.standard_layers.iter().any(|l| l == layer.as_str()) {
        BlockMode::Standard
    } else {
        cfg.mode
    }
}

/// The answer to an enforced block, and the mode it was given in (a tarpit over its cap
/// answers `uniform`; a shadow without a working sandbox, `fake_success`).
pub(super) async fn answer(
    state: &State,
    c: &Compiled,
    b: Blocked<'_>,
    parts: &Parts,
    body: Bytes,
    assessment: &Assessment,
) -> (Response<Body>, BlockMode) {
    let cfg = &c.cfg.block_response;
    let h = &parts.headers;
    match mode_for(cfg, b.layer) {
        BlockMode::Standard => (standard(b.respond, h, b.id), BlockMode::Standard),
        BlockMode::Uniform => (uniform(h, b.id), BlockMode::Uniform),
        BlockMode::Tarpit => {
            match Slot::take(&state.runtime.metrics, Gauge::Tarpit, cfg.tarpit_max) {
                Some(slot) => {
                    let total = Duration::from_secs_f64(cfg.tarpit_secs);
                    (tarpit(h, b.id, total, slot), BlockMode::Tarpit)
                }
                None => (uniform(h, b.id), BlockMode::Uniform),
            }
        }
        BlockMode::FakeSuccess => (fake_success(c, parts), BlockMode::FakeSuccess),
        BlockMode::Shadow => shadow(state, c, b, parts, body, assessment).await,
    }
}
