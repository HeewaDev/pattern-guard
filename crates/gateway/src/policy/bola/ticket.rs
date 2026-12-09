//! What a request leaves to settle once the upstream answered: the access's status and
//! what the answer teaches.

use std::sync::Arc;

use hyper::{Method, Response};

use super::check::Access;
use super::store::{BolaState, Counted};
use super::{Bola, learn};
use crate::identity::Claim;
use crate::proxy::Body;
use crate::state::State;

/// What a request leaves to settle once the upstream answered: the status of an object
/// access, and the ids its response teaches.
pub struct Ticket<'a> {
    pub(super) bola: &'a Bola,
    pub(super) user: Option<u64>,
    /// The access to a configured endpoint.
    pub(super) access: Option<Access>,
    /// The access was the user's own object, or raised a signal: a 2xx for it doesn't
    /// make the user one of the object's sharers.
    pub(super) no_sharer: bool,
    /// The answer may teach what the user owns: the request was no access to an object
    /// that isn't theirs (whatever its method), raised no signal and wasn't refused. (An
    /// answer to someone else's object names someone else's objects; it teaches only if
    /// it names the user as owner.)
    pub(super) teaches: bool,
    /// Blocked or challenged (or would have been, in detect mode).
    pub(super) refused: bool,
    /// Where the answer's ids land: the route's namespace and scope, and the values the
    /// request named (never learned).
    pub(super) ctx: learn::Landing,
    /// The access counted as unowned (taken back if the answer names the user), and the
    /// user's claim.
    pub(super) counted: Option<Counted>,
    pub(super) claim: Option<Claim>,
}

impl Ticket<'_> {
    /// The request was refused (blocked or challenged; or would have been, in detect
    /// mode): the access's window stays out of the endpoint's baseline. A block's answer
    /// (forwarded in detect mode) also teaches nothing and makes no sharer, as in prevent
    /// mode, where it never reaches the application: a WAF-flagged request that dumps the
    /// orders can't hand them over. A challenge's can: in prevent mode the request is sent
    /// again once the challenge is solved, and that one teaches.
    pub fn refused(&mut self, state: &BolaState, blocked: bool) {
        if blocked {
            self.refused = true;
            self.teaches = false;
            self.no_sharer = true;
        }
        if let (Some(user), Some(a)) = (self.user, self.access) {
            state.refused(a.endpoint, user, a.window);
        }
    }

    /// Settles with the upstream's `status`: counts it in the access's window (403 /
    /// 404; a 2xx adds the user to the object's sharers), learns created objects from
    /// the `Location` of a `201 Created`, and returns `resp` with its body read for ids on
    /// the way out when it is a 2xx JSON answer.
    pub fn settle(
        self,
        state: &Arc<State>,
        method: &Method,
        status: u16,
        resp: Response<Body>,
    ) -> Response<Body> {
        let Some(user) = self.user else {
            return resp;
        };
        let ok = (200..300).contains(&status);
        if let Some(a) = self.access {
            let mut g = state.learned.bola.lock();
            if let Some(w) = g.windows.peek_mut(&(a.endpoint, user)) {
                w.responses = w.responses.saturating_add(1);
                if status == 403 || status == 404 {
                    w.errors = w.errors.saturating_add(1);
                }
            }
            if ok && !self.no_sharer {
                g.add_sharer(a.endpoint, a.object, user);
            }
        }
        let limits = self.bola.limits;
        let created = matches!(*method, Method::POST | Method::PUT) && status == 201;
        // a create at the object's own URL (`PUT /api/orders/<client uuid>` answered 201):
        // the object is the user's, and the access no longer counts
        if let (true, false, Some(a)) = (created, self.refused, self.access) {
            if let Some(key) = a.key {
                state.learned.bola.learn(user, &[key], limits);
                if let Some(counted) = self.counted {
                    state.learned.bola.vouch(user, &counted, limits);
                }
            }
        }
        // only what was created: a redirect's Location may name anything
        if self.teaches && created {
            if let Some(loc) = crate::util::header_str(resp.headers(), "location") {
                let keys = self.bola.location_keys(loc);
                state.learned.bola.learn(user, &keys, limits);
            }
        }
        let vouch = self.claim.zip(self.counted);
        if !ok
            || *method == Method::HEAD
            || !(self.teaches || vouch.is_some())
            || !learn::learnable(resp.headers())
        {
            return resp;
        }
        let sink = learn::Sink {
            state: state.clone(),
            names: self.bola.names.clone(),
            ctx: self.ctx,
            user,
            limits,
            teaches: self.teaches,
            vouch,
        };
        let max = self.bola.max_response_bytes;
        resp.map(|b| http_body_util::BodyExt::boxed(learn::Tee::new(b, max, sink)))
    }
}
