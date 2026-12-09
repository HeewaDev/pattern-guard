//! The reputation layers: threat intel (`[crowdsec]`, `[feeds]` and the bans), the marks
//! `[deception]` left on a client that touched a decoy before, and `[verified_bots]`
//! (a crawler from its published ranges, or a client that only claims to be one).

use std::sync::atomic::Ordering::Relaxed;

use crate::config::CrawlerAction;
use crate::intel::{IntelAction, IntelEntry};
use crate::policy::deception::MarkHit;
use crate::policy::verified_bots::Claim;
use crate::proxy::ctx::RequestCtx;
use crate::proxy::{Action, Layer, Signal, Verdict};
use crate::state::{Compiled, State};
use crate::util::header_str;

/// What threat intel holds against the client: a ban blocks, else a challenge.
pub(in crate::proxy) fn raise_reputation(verdict: &mut Verdict, intel: Option<&IntelEntry>) {
    if let Some(e) = intel {
        let a = match e.action {
            IntelAction::Ban => Action::Block,
            IntelAction::Challenge => Action::Challenge,
        };
        verdict.raise(Signal::new(
            a,
            Layer::Reputation,
            format!("{}: {}", e.source, e.reason),
        ));
    }
}

/// A mark an earlier decoy touch left on the account, subnet or fingerprint (layer
/// `reputation`): a block or a challenge.
pub(in crate::proxy) fn raise_decoy_mark(verdict: &mut Verdict, mark: Option<MarkHit>) {
    if let Some(m) = mark {
        let a = if m.block {
            Action::Block
        } else {
            Action::Challenge
        };
        verdict.raise(Signal::new(a, Layer::Reputation, m.reason));
    }
}

/// `[verified_bots]`: a crawler from its published ranges isn't challenged for behaving
/// like one; a client that only claims to be one is (`fake_action`). Both are counted.
/// Returns the verified crawler's name.
pub(in crate::proxy) fn raise_crawler<'c>(
    verdict: &mut Verdict,
    state: &State,
    c: &'c Compiled,
    ctx: &RequestCtx,
) -> Option<&'c str> {
    let crawler = (c.verified_bots.as_ref()).map(|vb| {
        let ua = header_str(&ctx.parts.headers, "user-agent");
        (vb, vb.check(&state.runtime.crawler_ranges, ua, ctx.ip))
    });
    match crawler {
        Some((_, Claim::Verified(name))) => {
            state
                .runtime
                .metrics
                .crawlers_verified
                .fetch_add(1, Relaxed);
            Some(name)
        }
        Some((vb, Claim::Fake(name))) => {
            state.runtime.metrics.crawlers_fake.fetch_add(1, Relaxed);
            let why = format!("crawler:{name} claimed from outside its published ranges");
            match vb.fake_action {
                CrawlerAction::Log => verdict.note(why),
                CrawlerAction::Challenge => {
                    verdict.raise(Signal::new(Action::Challenge, Layer::Crawler, why))
                }
                CrawlerAction::Block => {
                    verdict.raise(Signal::new(Action::Block, Layer::Crawler, why))
                }
            }
            None
        }
        _ => None,
    }
}
