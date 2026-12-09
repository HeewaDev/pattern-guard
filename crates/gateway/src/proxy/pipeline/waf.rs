//! The WAF layer and `[waf.near_duplicate]`: the inspection (through
//! [`payload`](crate::proxy::payload), the code the offline replay of recorded traffic
//! runs too), the WAF's signal, and the near-duplicates of payloads the client had
//! blocked (fused by `policy::near_duplicate`).

use std::net::IpAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

use pattern_guard::waf::{Finding, ValueView};

use crate::hardening::exploit::Seen;
use crate::policy::near_duplicate::Matcher;
use crate::proxy::ctx::RequestCtx;
use crate::proxy::payload::{self, WafFindings};
use crate::proxy::{Action, Layer, Signal, Verdict};
use crate::state::{Compiled, State};

/// The WAF on a request whose payload is inspected (`payload`): its findings (each
/// counted), what it left out and what a higher paranoia level alone would block; every
/// value's score, also below `log_score`; and the near-duplicate matcher, which saw the
/// same values.
pub(in crate::proxy) fn inspect<'a>(
    state: &'a State,
    c: &'a Compiled,
    ctx: &RequestCtx,
    payload: bool,
) -> (Option<Matcher<'a>>, Seen, WafFindings) {
    let nd = &c.cfg.waf.near_duplicate;
    let mut near = (nd.enabled && c.cfg.waf.enabled && payload).then(|| {
        (state.learned.near_duplicates).matcher(nd, c.cfg.waf.block_score, ctx.ip, Instant::now())
    });
    // every value's score, also below `log_score`: what `[exploit_detection]` reads
    let mut seen = Seen::default();
    let found = if c.cfg.waf.enabled && payload {
        let exploit = c.exploit.is_some();
        let observing = near.is_some() || exploit;
        // (values under `exclude_params` aren't observed)
        let mut observe = |v: &ValueView<'_>| {
            if let Some(m) = near.as_mut() {
                m.observe(v);
            }
            if exploit {
                seen.observe(v);
            }
        };
        let found = payload::inspect_waf(
            c,
            &state.runtime.waf,
            &ctx.parts,
            &ctx.path_q,
            &ctx.body,
            if observing { Some(&mut observe) } else { None },
        );
        if found.detection_only.is_some() {
            (state.runtime.metrics)
                .waf_detection_only
                .fetch_add(1, Relaxed);
        }
        found
    } else {
        WafFindings::default()
    };
    for f in &found.findings {
        state.runtime.metrics.inc_waf(f.class.as_str());
    }
    (near, seen, found)
}

/// The WAF's block: its strongest finding, at or over `block_score`. Returns that
/// finding's class (what `[sessions]` reads).
pub(in crate::proxy) fn raise(
    verdict: &mut Verdict,
    c: &Compiled,
    findings: &[Finding],
) -> Option<&'static str> {
    let top_block = payload::waf_block(c, findings);
    let waf_block = top_block.map(|t| t.class.as_str());
    if let Some(top) = top_block {
        verdict.raise(Signal::new(
            Action::Block,
            Layer::Waf,
            format!(
                "waf:{} at {} (score {:.1})",
                top.class.as_str(),
                top.location,
                top.score
            ),
        ));
    }
    waf_block
}

/// The near-duplicates of payloads the client had blocked, fused by
/// `policy::near_duplicate`. Returns whether the client had a WAF block (an exploit
/// probe, for `[exploit_detection]`) and whether this request is a near-duplicate of
/// one (for `[sessions]`).
pub(in crate::proxy) fn raise_near_duplicate(
    verdict: &mut Verdict,
    state: &State,
    c: &Compiled,
    near: Option<Matcher<'_>>,
    ip: IpAddr,
) -> (bool, bool) {
    let had_blocks = near.as_ref().is_some_and(|m| m.had_blocks());
    let near_hit = near.as_ref().is_some_and(|m| m.hit().is_some());
    if let Some(m) = near {
        crate::policy::near_duplicate::apply(state, c, verdict, m, ip);
    }
    (had_blocks, near_hit)
}
