//! Checking a request against every operation and login on its route.

use std::net::IpAddr;
use std::time::Instant;

use hyper::http::request::Parts;

use super::caches::OperationCaches;
use super::ticket::Ticket;
use super::{Bucket, Op, OpHit, Operations, Seen, lock};
use crate::config::OperationAction;
use crate::ipnet::any_contains;
use crate::policy::fields::{Body, Field, hash};
use crate::policy::logins::Login;

fn severity(a: OperationAction) -> u8 {
    match a {
        OperationAction::Log => 0,
        OperationAction::Delay => 1,
        OperationAction::Challenge => 2,
        OperationAction::Block => 3,
    }
}

impl Operations {
    /// Whether a request is on the route of an operation or a login, whose body holds
    /// a password, payment details or a transfer.
    pub fn covers(&self, parts: &Parts) -> bool {
        self.ops.iter().any(|op| op.route.matches(parts))
            || self.logins.iter().any(|l| l.route.matches(parts))
    }

    /// Checks a request. The returned ticket must be completed with the upstream
    /// status once the request has been forwarded.
    pub fn check<'a>(
        &'a self,
        caches: &'a OperationCaches,
        ip: IpAddr,
        parts: &Parts,
        body: &[u8],
    ) -> (Option<OpHit>, Ticket<'a>) {
        self.check_at(caches, ip, parts, body, Instant::now())
    }

    pub(super) fn check_at<'a>(
        &'a self,
        caches: &'a OperationCaches,
        ip: IpAddr,
        parts: &Parts,
        body: &[u8],
        now: Instant,
    ) -> (Option<OpHit>, Ticket<'a>) {
        let mut ticket = Ticket {
            ops: self,
            caches,
            tokens: Vec::new(),
            unique: Vec::new(),
            logins: Vec::new(),
            done: false,
        };
        if self.is_empty() {
            return (None, ticket);
        }
        let ops: Vec<(usize, &Op)> = (self.ops.iter().enumerate())
            .filter(|(_, op)| op.route.matches(parts))
            .collect();
        let logins: Vec<(usize, &Login)> = (self.logins.iter().enumerate())
            .filter(|(_, l)| l.route.matches(parts))
            .collect();
        // one lazy reading of the body, shared by every matching entry
        let mut wanted: Vec<&[String]> = Vec::new();
        let fields = ops
            .iter()
            .flat_map(|(_, op)| [op.account.as_ref(), op.unique.as_ref()])
            .flatten()
            .chain(logins.iter().map(|(_, l)| &l.account));
        for path in fields.filter_map(Field::body_path) {
            if !wanted.contains(&path) {
                wanted.push(path);
            }
        }
        let body = Body::new(body, parts, wanted);
        let mut worst: Option<OpHit> = None;
        let mut consider = |hit: OpHit| {
            if worst
                .as_ref()
                .is_none_or(|w| severity(hit.action) > severity(w.action))
            {
                worst = Some(hit);
            }
        };
        for (i, op) in ops {
            let account = op.account.as_ref().and_then(|f| f.extract(parts, &body));
            let short = account
                .as_deref()
                .map(|a| format!("{:08x}", hash(&op.name, a) >> 32));
            let hit = |kind, status, retry_after| OpHit {
                name: op.name.clone(),
                kind,
                action: op.action,
                status,
                retry_after,
                account: short.clone(),
            };
            if !op.allowed.is_empty() && !any_contains(&op.allowed, ip) {
                consider(hit("source_not_allowed", 403, None));
                continue;
            }
            if op.require_account && account.is_none() {
                consider(hit("account_missing", 403, None));
                continue;
            }
            if let Some((capacity, refill)) = op.limit {
                let key = match &account {
                    Some(a) => hash(&op.name, a),
                    None => hash(&op.name, &format!("ip:{ip}")),
                };
                let mut buckets = lock(&caches.buckets);
                let b = buckets.get_or_insert_mut((op.id, key), || Bucket {
                    tokens: capacity,
                    at: now,
                });
                let elapsed = now.saturating_duration_since(b.at).as_secs_f64();
                b.tokens = (b.tokens + elapsed * refill).min(capacity);
                b.at = now;
                if b.tokens >= 1.0 {
                    // reserved now, so a concurrent burst is limited; the ticket gives
                    // it back if the request is not forwarded or not that account's
                    b.tokens -= 1.0;
                    ticket.tokens.push((i, key));
                } else {
                    let wait = ((1.0 - b.tokens) / refill).ceil().max(1.0) as u64;
                    consider(hit("account_limit", 429, Some(wait)));
                }
            }
            if let Some(v) = op.unique.as_ref().and_then(|f| f.extract(parts, &body)) {
                let key = hash(&format!("{}/unique", op.name), &v);
                let mut seen = lock(&caches.unique);
                match seen.get(&(op.id, key)).copied() {
                    Some(Seen::InFlight) => consider(hit("replay", 409, None)),
                    Some(Seen::Used(until)) if until > now => consider(hit("replay", 409, None)),
                    _ => {
                        seen.put((op.id, key), Seen::InFlight);
                        ticket.unique.push((i, key));
                    }
                }
            }
        }
        for (i, l) in logins {
            let Some(account) = l.account.extract(parts, &body) else {
                continue;
            };
            let acct = l.check(&caches.logins, ip, &account, now, &mut consider);
            ticket.logins.push((i, acct, ip));
        }
        (worst, ticket)
    }
}
