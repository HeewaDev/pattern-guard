//! Request path: access lists → threat intel → WAF → behavioural ML → one decision →
//! enforce (or log, in detect mode) → forward → feed the response back to the engine.

pub(crate) mod authz;
mod blocking;
mod client_ip;
mod decision_log;
mod forward;
pub(crate) mod responses;
mod tunnel;
mod verdict;
mod verify;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use pattern_guard::waf::{Finding, HttpRequest};
use pattern_guard::{Decision, Event};

pub use client_ip::client_ip;
pub use responses::full;
pub use verdict::{
    Action, Decided, Layer, LayerSet, Respond, Signal, Unsure, Verdict, watched_note,
};

use crate::config::{ClientKind, CrawlerAction, SpecEnforce};
use crate::policy::verified_bots::Claim;
use decision_log::{LogCtx, log_decision};
use forward::{CloneHead, forward};
use responses::{respond, wants_html};
use verify::verify;

use crate::challenge::VERIFY_PATH;
use crate::config::{BolaAction, LimitAction, Mode, OperationAction, RuleAction};
use crate::hardening::exploit::{Seen, Watch};
use crate::intel::IntelAction;
use crate::ipnet::any_contains;
use crate::observability::discovery;
use crate::policy::browser::made_for_a_page;
use crate::policy::path::PathView;
use crate::policy::sessions::{Evidence, Stage, recon_path};
use crate::state::{Compiled, State};
use crate::util::header_str;

pub type Body = BoxBody<Bytes, hyper::Error>;

/// Parameter name of a WAF location (`query:id`, `body:comment`, `cookie:sid`, `json.user.name`).
fn param_name(location: &str) -> Option<&str> {
    if let Some((_, n)) = location.split_once(':') {
        return Some(n);
    }
    location.strip_prefix("json").map(|r| {
        r.trim_end_matches("-key")
            .rsplit('.')
            .next()
            .unwrap_or(r)
            .split('[')
            .next()
            .unwrap_or("")
    })
}

/// Handles one request. `c` is the config snapshot taken when the request head arrived
/// (see `server::serve`); it sets the body-read limits. Once the body is in, the request
/// takes the current snapshot and keeps it to the end, so the decision and the forward
/// never mix two configs, and an upload that trickled in across a reload is judged on
/// the new config.
pub async fn handle(
    state: Arc<State>,
    c: Arc<Compiled>,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let started = Instant::now();
    let id = format!(
        "{:x}-{:x}",
        crate::util::now_secs(),
        state.runtime.req_counter.fetch_add(1, Relaxed)
    );
    let (mut parts, body) = req.into_parts();
    // a WebSocket handshake: its connection, should `[websocket]` tunnel it
    let on_upgrade = tunnel::is_websocket(&parts)
        .then(|| parts.extensions.remove::<hyper::upgrade::OnUpgrade>())
        .flatten();
    let ip = client_ip(&c, peer.ip(), &parts.headers);

    if parts.uri.path() == VERIFY_PATH {
        return Ok(verify(&state, &c, ip, parts.uri.query().unwrap_or("")));
    }

    // 413 / 408 (too slow) / 503 (body budget) / 400; the reservation is held until the
    // request is done, i.e. as long as the buffered body.
    let (body, _body_reservation) = match crate::server::read_body(&state, &c, body).await {
        Ok(b) => b,
        Err(refusal) => return Ok(*refusal),
    };
    // A body may take hours to arrive (`body_min_bytes_per_sec`); decide on the config
    // current now, not the one from when the head arrived.
    let c = state.compiled();
    let ip = client_ip(&c, peer.ip(), &parts.headers);

    // `[websocket]`: an allowed upgrade is tunnelled once forwarded; at `max_tunnels`, 503
    let ws = &c.cfg.websocket;
    let mut upgrade = match on_upgrade {
        Some(on) if ws.enabled && tunnel::allowed(ws, parts.uri.path()) => {
            let metrics = &state.runtime.metrics;
            if metrics.websocket_open.load(Relaxed) >= ws.max_tunnels as u64 {
                metrics.websocket_refused.fetch_add(1, Relaxed);
                return Ok(respond(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain",
                    "too many WebSocket connections",
                ));
            }
            Some(tunnel::Upgrade {
                on,
                state: state.clone(),
                slot: parts.extensions.remove::<crate::server::ConnectionSlot>(),
            })
        }
        _ => None,
    };
    let path_q = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());

    // Trusted requests skip inspection; they only mark the documented operation they call
    // as used, so an operation only a partner calls is no zombie.
    if any_contains(&c.allow, ip) {
        let method = parts.method.clone();
        let (resp, status, _) = forward(
            &state,
            &c,
            parts,
            body,
            peer.ip(),
            ip,
            &id,
            None,
            false,
            None,
            upgrade.take(),
        )
        .await;
        discovery::record_trusted(&state, &c, method.as_str(), &path_q, status);
        return Ok(resp);
    }

    // ---- custom rules (an `allow` rule bypasses inspection like the allow list) ----
    let country = c.geo_db.as_ref().and_then(|g| g.lookup(ip));
    let rule = c.rules.evaluate(ip, &parts, country);
    if matches!(rule.terminal, Some((RuleAction::Allow, _))) {
        let method = parts.method.clone();
        let (resp, status, _) = forward(
            &state,
            &c,
            parts,
            body,
            peer.ip(),
            ip,
            &id,
            None,
            false,
            None,
            upgrade.take(),
        )
        .await;
        discovery::record_trusted(&state, &c, method.as_str(), &path_q, status);
        return Ok(resp);
    }
    // ---- verified identity: only a token that checks out names a user ----
    let now = crate::util::now_secs();
    let user = c.identity.as_ref().and_then(|i| {
        let counts = &state.runtime.metrics.identity_tokens;
        i.user(&parts.headers, now, counts)
    });
    let limit = c.rate_limits.check(&state.learned.rate_buckets, ip, &parts);
    // business operations and logins (settled with the upstream status below)
    let (op_hit, op_ticket) = c
        .operations
        .check(&state.learned.operations, ip, &parts, &body);
    // BOLA: a verified user on an object endpoint (settled with the response below)
    // with the route's data label: personal data makes its thresholds stricter
    let label = || {
        (state.learned.inventory).sensitivity_of(
            parts.method.as_str(),
            parts.uri.path(),
            c.api_spec.as_deref(),
        )
    };
    let (bola_hit, mut bola_ticket) = (c.bola).check_labelled(
        &state.learned.bola,
        &state.runtime.metrics,
        user,
        &parts,
        &body,
        now,
        &label,
    );
    let violation = c.protocol.check(&parts);
    let trap = c.bans.trap(parts.uri.path()).map(str::to_string);
    // A browser fetching a trap path for a page (`<img src=/wp-login.php>` in a comment)
    // or a previewer fetching a posted link may do so for someone else: logged, not
    // banned (as for decoys).
    let trap_logged = trap.as_ref().and_then(|_| made_for_a_page(&parts));
    if let (Some(t), None) = (&trap, trap_logged) {
        c.bans.ban_now(
            &state.learned.offenders,
            ip,
            &state.learned.intel,
            format!("honeypot trap {t}"),
        );
    }
    // Payload inspection (the WAF, the decoy key and field) is off for exempted paths
    // and `skip_waf` rules.
    let payload = !rule.skip_waf
        && !(c.cfg.waf.exclude_paths.iter())
            .any(|p| PathView::new(parts.uri.path()).exempts_prefix(p));
    // `[deception]`: touching a decoy is a trap hit (banned at once, also in detect mode),
    // unless a browser did it for a page (logged only); an earlier touch marks the
    // account, subnet and fingerprint
    let decoy =
        crate::policy::deception::check(&c, &state.learned, ip, peer.ip(), &parts, &body, payload);
    if let Some(k) = decoy.touch {
        state.runtime.metrics.inc_decoy_touch(k.as_str(), "banned");
    }
    if let Some((k, _)) = decoy.logged {
        state.runtime.metrics.inc_decoy_touch(k.as_str(), "logged");
    }

    // ---- behavioural ML (always recorded, even if another layer blocks) ----
    let actor = match user {
        Some(u) if c.identity.as_ref().is_some_and(|i| i.engine_actor) => {
            format!("user:{}", u.id())
        }
        _ => format!("ip:{ip}"),
    };
    let mut event = Event::new(
        actor,
        parts.method.as_str(),
        path_q.clone(),
        SystemTime::now(),
    )
    .with_ip(ip);
    // `[clients]`: what calls this route. The engine doesn't count a first write on a
    // route other servers call, and its unsure verdict is eased by the same kind below.
    let client_kind = c.clients.kind(&parts.method, parts.uri.path());
    if client_kind == ClientKind::Server {
        event = event.server_to_server();
    }
    if let Some(ua) = header_str(&parts.headers, "user-agent") {
        event = event.with_user_agent(ua);
    }
    if let Some(fp) = c
        .cfg
        .client_ip
        .fingerprint_header
        .as_deref()
        .and_then(|h| header_str(&parts.headers, h))
    {
        event = event.with_fingerprint(fp);
    } else if let Some(f) = parts.extensions.get::<crate::tls::Fingerprint>() {
        // `[tls]`: the connection's JA4
        event = event.with_fingerprint(f.0.to_string());
    }
    let assessment = state.learned.guard.assess(&event);

    // ---- WAF (and near-duplicates of payloads this client had blocked) ----
    let excluded = |location: &str| {
        param_name(location).is_some_and(|n| {
            c.cfg
                .waf
                .exclude_params
                .iter()
                .any(|x| x.eq_ignore_ascii_case(n))
        })
    };
    let nd = &c.cfg.waf.near_duplicate;
    let mut near = (nd.enabled && c.cfg.waf.enabled && payload).then(|| {
        (state.learned.near_duplicates).matcher(nd, c.cfg.waf.block_score, ip, Instant::now())
    });
    // every value's score, also below `log_score`: what `[exploit_detection]` reads
    let mut seen = Seen::default();
    // the names of the `[[waf.exclusions]]` that left something out
    let mut waf_excluded: Vec<String> = Vec::new();
    // `[waf] detection_paranoia`: what the higher level alone would block (noted only)
    let mut detection_only: Option<String> = None;
    let findings: Vec<Finding> = if c.cfg.waf.enabled && payload {
        // Every header is inspected, whatever bytes its value holds. A value may carry
        // bytes outside visible ASCII (UTF-8, Latin-1), and `to_str` refuses those: read
        // that way, one such byte hid the whole header from the WAF (`Cookie: a=<script>…;
        // b=é` passed). Bytes that aren't UTF-8 become U+FFFD; the rest is kept.
        let headers: Vec<(String, String)> = parts
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        // (the same for the type that decides how the body is read)
        let content_type = (parts.headers.get(hyper::header::CONTENT_TYPE))
            .map(|v| String::from_utf8_lossy(v.as_bytes()));
        // the whole body: the inspector keeps to `inspect_body_bytes` itself, flags
        // what it couldn't inspect, and still finds fields after large file uploads
        let req = HttpRequest {
            path_and_query: &path_q,
            headers: &headers,
            content_type: content_type.as_deref(),
            body: &body,
        };
        let (waf, limits) = (&state.runtime.waf, c.cfg.waf.inspect_limits());
        let exploit = c.exploit.is_some();
        let (exclusions, names) = c.waf_exclusions.applicable(&parts.method, parts.uri.path());
        let observing = near.is_some() || exploit;
        let mut observe = |v: &pattern_guard::waf::ValueView<'_>| {
            if excluded(v.location) {
                return;
            }
            if let Some(m) = near.as_mut() {
                m.observe(v);
            }
            if exploit {
                seen.observe(v);
            }
        };
        let inspection = waf.inspect_excluding(
            &req,
            limits,
            &exclusions,
            if observing { Some(&mut observe) } else { None },
        );
        waf_excluded = (inspection.excluded.iter())
            .filter_map(|&i| names.get(i).map(|n| (*n).to_string()))
            .collect();
        let found: Vec<Finding> = inspection
            .findings
            .into_iter()
            .filter(|f| f.score >= c.cfg.waf.log_score && !excluded(&f.location))
            .collect();
        // `detection_paranoia`: what a higher level would block that this one doesn't
        let block = c.cfg.waf.block_score;
        if let Some(d) = (c.cfg.waf.detection_paranoia).filter(|d| *d > c.cfg.waf.paranoia) {
            if !found.iter().any(|f| f.score >= block) {
                let higher =
                    waf.inspect_excluding(&req, limits.with_paranoia(d), &exclusions, None);
                let top = (higher.findings.iter())
                    .filter(|f| f.score >= block && !excluded(&f.location))
                    .max_by(|a, b| a.score.total_cmp(&b.score));
                if let Some(t) = top {
                    state
                        .runtime
                        .metrics
                        .waf_detection_only
                        .fetch_add(1, Relaxed);
                    detection_only = Some(format!(
                        "waf at paranoia {d} would block: {} at {} (score {:.1}; {})",
                        t.class.as_str(),
                        t.location,
                        t.score,
                        t.indicators.join(",")
                    ));
                }
            }
        }
        found
    } else {
        Vec::new()
    };
    for f in &findings {
        state.runtime.metrics.inc_waf(f.class.as_str());
    }

    // ---- reputation ----
    let intel = state.learned.intel.lookup(ip);
    let denied = any_contains(&c.deny, ip);

    // ---- fuse: raise order = tie-break order (see verdict.rs); `detect_layers` (prevent
    // mode) only watch ----
    let mut verdict = Verdict::watching(c.watched);
    if denied {
        verdict.raise(Signal::new(Action::Block, Layer::DenyList, "deny_list"));
    }
    if let Some(v) = &violation {
        verdict.raise(
            Signal::new(
                Action::Block,
                Layer::Protocol,
                format!("protocol:{}", v.reason),
            )
            .respond(Respond::Status {
                status: v.status,
                reason: v.reason.clone(),
            }),
        );
    }
    match (&trap, trap_logged) {
        (Some(t), None) => {
            verdict.raise(Signal::new(Action::Block, Layer::Trap, format!("trap:{t}")));
        }
        (Some(t), Some(why)) => {
            let reason = format!("trap-log:{t} ({why})");
            verdict.raise(Signal::new(Action::Allow, Layer::Trap, reason));
        }
        (None, _) => {}
    }
    if let Some(k) = decoy.touch {
        let reason = format!("trap:decoy:{}", k.as_str());
        verdict.raise(Signal::new(Action::Block, Layer::Trap, reason));
    }
    if let Some((k, why)) = decoy.logged {
        let reason = format!("trap-log:decoy:{} ({why})", k.as_str());
        verdict.raise(Signal::new(Action::Allow, Layer::Trap, reason));
    }
    if let Some((a, name)) = &rule.terminal {
        let a = match a {
            RuleAction::Block => Action::Block,
            RuleAction::Challenge => Action::Challenge,
            _ => Action::Delay,
        };
        verdict.raise(Signal::new(a, Layer::Rule, format!("rule:{name}")));
    }
    let geo = match c.geo_policy.verdict(country) {
        Some(crate::geo::GeoVerdict::Block) => Some(Action::Block),
        Some(crate::geo::GeoVerdict::Challenge) => Some(Action::Challenge),
        None => None,
    };
    if let Some(a) = geo {
        verdict.raise(Signal::new(
            a,
            Layer::Geo,
            format!("geo:{}", country.unwrap_or("?")),
        ));
    }
    if let Some(hit) = &limit {
        let a = match hit.action {
            LimitAction::Block => Action::Block,
            LimitAction::Challenge => Action::Challenge,
            LimitAction::Delay => Action::Delay,
        };
        verdict.raise(
            Signal::new(a, Layer::RateLimit, format!("rate_limit:{}", hit.name)).respond(
                Respond::TooManyRequests {
                    retry_after: hit.retry_after,
                },
            ),
        );
    }
    if let Some(hit) = &op_hit {
        let a = match hit.action {
            OperationAction::Block => Action::Block,
            OperationAction::Challenge => Action::Challenge,
            OperationAction::Delay => Action::Delay,
            OperationAction::Log => Action::Allow,
        };
        let account = hit
            .account
            .as_deref()
            .map(|a| format!(" account={a}"))
            .unwrap_or_default();
        let respond = if hit.status == 429 {
            Respond::TooManyRequests {
                retry_after: hit.retry_after.unwrap_or(1),
            }
        } else {
            Respond::Status {
                status: StatusCode::from_u16(hit.status).unwrap_or(StatusCode::FORBIDDEN),
                reason: hit.kind.to_string(),
            }
        };
        verdict.raise(
            Signal::new(
                a,
                Layer::Operation,
                format!("operation:{}:{}{account}", hit.name, hit.kind),
            )
            .respond(respond),
        );
    }
    for name in &rule.logged {
        verdict.raise(Signal::new(
            Action::Allow,
            Layer::Rule,
            format!("rule-log:{name}"),
        ));
    }
    if any_contains(&c.challenge_list, ip) {
        verdict.raise(Signal::new(
            Action::Challenge,
            Layer::ChallengeList,
            "challenge_list",
        ));
    }
    if let Some(e) = &intel {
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
    if let Some(m) = decoy.mark {
        let a = if m.block {
            Action::Block
        } else {
            Action::Challenge
        };
        verdict.raise(Signal::new(a, Layer::Reputation, m.reason));
    }
    // `[sessions]`: an account a decision blocked, from any address
    let sessions = &state.learned.sessions;
    let scfg = &c.cfg.sessions;
    let skeys = (scfg.enabled).then(|| sessions.keys(ip, user.map(|u| u.hash), &parts.headers));
    if let Some(why) = skeys.and_then(|k| sessions.blocked(scfg, k, Instant::now())) {
        state
            .runtime
            .metrics
            .session_account_blocks
            .fetch_add(1, Relaxed);
        verdict.raise(Signal::new(
            Action::Block,
            Layer::Session,
            format!("session:account blocked after {why}"),
        ));
    }
    let waf_block = (findings.iter())
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .filter(|t| t.score >= c.cfg.waf.block_score)
        .map(|t| t.class.as_str());
    if let Some(top) = findings.iter().max_by(|a, b| a.score.total_cmp(&b.score)) {
        if top.score >= c.cfg.waf.block_score {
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
    }
    let had_blocks = near.as_ref().is_some_and(|m| m.had_blocks());
    let near_hit = near.as_ref().is_some_and(|m| m.hit().is_some());
    if let Some(m) = near {
        crate::policy::near_duplicate::apply(&state, &c, &mut verdict, m, ip);
    }
    let ml = match assessment.decision {
        Decision::Block => Action::Block,
        Decision::Challenge => Action::Challenge,
        Decision::Delay(_) => Action::Delay,
        Decision::Allow | Decision::Warn => Action::Allow,
    };
    // `[verified_bots]`: a crawler from its published ranges isn't challenged for
    // behaving like one; a client that only claims to be one is
    let crawler = (c.verified_bots.as_ref()).map(|vb| {
        let ua = header_str(&parts.headers, "user-agent");
        (vb, vb.check(&state.runtime.crawler_ranges, ua, ip))
    });
    let verified_crawler = match crawler {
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
    };
    if ml > Action::Allow {
        let why: Vec<String> = assessment.reasons.iter().map(|r| r.to_string()).collect();
        match verified_crawler {
            Some(name) => verdict.note(format!(
                "verified crawler {name}: behavioural {} skipped (ml:{})",
                ml.as_str(),
                why.join(",")
            )),
            // an unsure engine (`Challenge`) gets what the route's clients can answer
            None => verdict.raise_behaviour(
                ml,
                format!("ml:{}", why.join(",")),
                || client_kind,
                c.cfg.challenge.enabled,
            ),
        }
    } else if let Some(name) = verified_crawler {
        verdict.note(format!("verified crawler {name}"));
    }
    // `[api] enforce`: what the OpenAPI spec doesn't allow, under `enforce_paths`
    let acfg = &c.cfg.api;
    if let (Some(spec), true) = (c.api_spec.as_deref(), acfg.enforce != SpecEnforce::Off) {
        let view = crate::policy::path::PathView::new(parts.uri.path());
        if acfg.enforce_paths.iter().any(|p| view.protects_prefix(p)) {
            let params = if acfg.enforce_params {
                crate::observability::discovery::request_params(
                    &parts,
                    &body,
                    c.cfg.waf.inspect_body_bytes,
                )
            } else {
                Vec::new()
            };
            let (method, path) = (parts.method.as_str(), parts.uri.path());
            if let Some(v) =
                crate::policy::api_schema::check(spec, method, path, &params, acfg.enforce_params)
            {
                let m = &state.runtime.metrics;
                match v {
                    crate::policy::api_schema::Violation::Undocumented => &m.api_undocumented,
                    crate::policy::api_schema::Violation::Undeclared(_) => &m.api_undeclared,
                }
                .fetch_add(1, Relaxed);
                let why = v.reason(method, path);
                if acfg.enforce == SpecEnforce::Block {
                    verdict.raise(Signal::new(Action::Block, Layer::Api, why.clone()).respond(
                        verdict::Respond::Status {
                            status: StatusCode::BAD_REQUEST,
                            reason: why,
                        },
                    ));
                } else {
                    verdict.note(why);
                }
            }
        }
    }
    if let Some(hit) = &bola_hit {
        let a = match hit.action {
            BolaAction::Block => Action::Block,
            BolaAction::Challenge => Action::Challenge,
            BolaAction::Log => Action::Allow,
        };
        verdict.raise(Signal::new(a, Layer::Bola, hit.reason()));
    }
    // `[sessions]`: what this request shows of an attack's stages; a session that went
    // through `block_after` of them in order is decided here (blocking this request)
    let session_block =
        scfg.action == crate::config::LeakAction::Block && c.enforces(Layer::Session);
    let block_for =
        (session_block && scfg.block_accounts).then(|| Duration::from_secs(c.cfg.bans.ban_secs));
    let mut session_logged = false;
    if let Some(k) = skeys {
        let mut e = Evidence::default();
        if recon_path(parts.uri.path()) {
            e.saw(Stage::Recon, "recon_path");
        }
        if decoy.touch.is_some() || decoy.logged.is_some() {
            e.saw(Stage::Recon, "decoy");
        }
        if trap.is_some() {
            e.saw(Stage::Recon, "trap");
        }
        if !findings.is_empty() {
            e.saw(Stage::Probe, "waf");
        }
        if violation.is_some() {
            e.saw(Stage::Probe, "protocol");
        }
        if bola_hit.is_some() {
            e.saw(Stage::Probe, "bola");
        }
        if near_hit {
            e.saw(Stage::Mutation, "near_duplicate");
        }
        e.waf_block = waf_block;
        if let Some(d) = sessions.record(scfg, k, &e, block_for, Instant::now()) {
            session_logged = true;
            decided_session(&state, &c, &mut verdict, ip, &d.reason, session_block);
        }
    }
    if !c.cfg.challenge.enabled {
        verdict.challenge_disabled();
    }
    // the engine's challenge, as `raise_behaviour` eased it for this route
    let unsure = verdict.unsure();
    let forwarded_unsure = matches!(unsure, Some(Unsure::Forwarded(_)));
    // what another layer suspected (or would have, watched), before a clearance lifts it
    // (an exploit probe); an unsure engine, delayed or forwarded instead of challenged,
    // suspected it too
    let (would, would_layer) = verdict.would();
    let suspected = (would >= Action::Challenge)
        .then_some(would_layer)
        .or(unsure.map(|_| Layer::Behaviour));
    if verdict.clearable()
        && c.challenger
            .has_clearance(ip, header_str(&parts.headers, "cookie"))
    {
        verdict.clear();
    }
    // What is enforced, and what the line shows: in prevent mode, a decision only
    // `detect_layers` would make is logged as detect mode logs it (`Verdict::decide`).
    let Decided {
        action,
        layer,
        enforced: enforce,
    } = verdict.decide(c.cfg.mode == Mode::Prevent);
    // every layer's decision, watched ones included (`action` without `detect_layers`):
    // what learning reads, and the would-be bans
    let (would, would_layer) = verdict.would();
    if would >= Action::Challenge {
        // (a refused request's window says nothing about normal use: kept out of the
        // BOLA baseline, in detect mode and when only watched too)
        bola_ticket.refused(&state.learned.bola, would == Action::Block);
    }

    let decide_us = started.elapsed().as_micros() as u64;
    state
        .runtime
        .metrics
        .duration_us_sum
        .fetch_add(decide_us, Relaxed);
    state.runtime.metrics.requests.fetch_add(1, Relaxed);
    let counter = match (action, &assessment.decision) {
        (Action::Block, _) => &state.runtime.metrics.block,
        (Action::Challenge, _) => &state.runtime.metrics.challenge,
        (Action::Delay, _) => &state.runtime.metrics.delay,
        (Action::Allow, Decision::Warn) => &state.runtime.metrics.warn,
        // allowed although the engine was unsure (an app or server route): as a warning
        (Action::Allow, _) if forwarded_unsure => &state.runtime.metrics.warn,
        _ => &state.runtime.metrics.allow,
    };
    counter.fetch_add(1, Relaxed);
    if action == Action::Block {
        state.runtime.metrics.inc_blocked_by(layer.as_str());
    }
    if !enforce && action > Action::Allow {
        state.runtime.metrics.would_mitigate.fetch_add(1, Relaxed);
    }

    // Repeat offenders get banned (bans and traps don't count, they already are one; nor
    // does `[bola]`, a user's signal: see `Layer::counts_towards_bans`). Nor does a WAF
    // block for size alone (`inspection_limit`): a client whose bodies are too large to
    // inspect is refused each time, but that is no sign of an attack.
    let counts = |layer: Layer| {
        layer.counts_towards_bans()
            && !(layer == Layer::Waf
                && findings
                    .iter()
                    .filter(|f| f.score >= c.cfg.waf.block_score)
                    .all(|f| f.indicators == ["inspection_limit"]))
    };
    // A block that isn't enforced (detect mode, or a layer in `detect_layers`) is only
    // counted towards the ban it would make, which is noted (live finding A-5): the log
    // then shows which clients enforcing it would ban, a real user among them.
    if enforce && action == Action::Block {
        if counts(layer) {
            if let Some(d) =
                (c.bans).record_block(&state.learned.offenders, ip, &state.learned.intel)
            {
                verdict.note(format!("banned for {}s", d.as_secs()));
            }
        }
    } else if would == Action::Block && counts(would_layer) {
        if let Some(d) = c.bans.would_ban(&state.learned.offenders, ip) {
            verdict.note(format!("would ban for {}s", d.as_secs()));
        }
    }

    // Requests refused by `[protocol]` (oversized, malformed) aren't API routes: they stay
    // out of the inventory, so they can't fill it with attacker-sized templates.
    let discover = |status: u16, blocked: bool| {
        if violation.is_none() {
            let clean = would == Action::Allow && findings.is_empty();
            let seen = discovery::Seen {
                parts: &parts,
                body: &body,
                ip,
                id: &id,
                clean,
            };
            discovery::record(&state, &c, &seen, status, blocked);
        }
    };
    // after the decision's own reasons: what the WAF was told to leave out, and what a
    // higher paranoia level would have blocked
    for name in &waf_excluded {
        verdict.note(format!("waf exclusion: {name}"));
    }
    if let Some(why) = detection_only {
        verdict.note(why);
    }
    let ctx = LogCtx {
        id: &id,
        ip,
        peer,
        assessment: &assessment,
        findings: &findings,
        intel: intel.as_ref(),
        reasons: verdict.reasons(),
        action,
        layer,
        enforced: enforce,
        country,
        response_mode: None,
        mask: c.cfg.log.mask,
        user,
        bola: bola_hit.as_ref(),
        decide_us,
    };

    // How long a delay lasts, at most `delay_max_secs`: the engine's own delay for its
    // `Delay` and for an unsure verdict delayed instead of challenged; the longest for a
    // delay another layer decided (always, when `behaviour` only watches).
    let max_delay = Duration::from_secs_f64(c.cfg.delay_max_secs.max(0.0));
    let engine_enforced = !c.watched.contains(Layer::Behaviour);
    let delay = match assessment.decision {
        Decision::Delay(d) if engine_enforced => d,
        _ if engine_enforced && unsure == Some(Unsure::Delayed) => {
            let engine = state.learned.guard.config();
            let secs = engine.guard.for_actor(&event.actor).delay_secs;
            Duration::try_from_secs_f64(secs).unwrap_or(max_delay)
        }
        _ => max_delay,
    }
    .min(max_delay);

    // ---- `[authz]`: the decision is the answer; nothing is forwarded ----
    if parts.extensions.get::<authz::Check>().is_some() {
        if enforce && action == Action::Delay {
            tokio::time::sleep(delay).await;
        }
        let status = authz::status(&c.cfg.authz, enforce, action);
        log_decision(&state, &parts, &ctx, status);
        return Ok(authz::answer(status, &id, &assessment, action));
    }

    // ---- enforce ----
    if enforce {
        match action {
            Action::Block => {
                // the ML, the inventory and the log see the decided status, whatever the
                // `[block_response]` mode sends
                let respond = verdict.respond();
                let status = respond.status().as_u16();
                state.learned.guard.observe_response(&event, status);
                discover(status, true);
                let to = blocking::Blocked {
                    layer,
                    respond,
                    peer,
                    ip,
                    id: &id,
                };
                let (resp, mode) =
                    blocking::answer(&state, &c, to, &parts, body, &assessment).await;
                state.runtime.metrics.inc_block_response(mode.as_str());
                let ctx = LogCtx {
                    response_mode: Some(mode.as_str()),
                    ..ctx
                };
                log_decision(&state, &parts, &ctx, status);
                return Ok(resp);
            }
            Action::Challenge => {
                // Neutral for the behavioural engine: a human who meets a challenge must
                // not look like a client collecting failures.
                discover(403, true);
                log_decision(&state, &parts, &ctx, 403);
                let resp = if wants_html(&parts.headers) {
                    // A browser: the proof-of-work page. A challenged form POST is sent again
                    // once solved when it came from this origin, else the user returns to
                    // the form (see challenge::resubmission).
                    let page = if parts.method == hyper::Method::GET {
                        c.challenger.page(ip, &path_q)
                    } else if let Some(fields) =
                        crate::challenge::resubmission(&parts.headers, &parts.method, &body)
                    {
                        c.challenger.page_resubmit(ip, &path_q, &fields)
                    } else {
                        c.challenger
                            .page(ip, &crate::challenge::return_after_post(&parts.headers))
                    };
                    respond(StatusCode::FORBIDDEN, "text/html; charset=utf-8", page)
                } else {
                    respond(
                        StatusCode::FORBIDDEN,
                        "application/json",
                        format!("{{\"error\":\"challenge_required\",\"request_id\":\"{id}\"}}"),
                    )
                };
                return Ok(resp);
            }
            Action::Delay => tokio::time::sleep(delay).await,
            Action::Allow => {}
        }
    }

    let watch = (c.exploit.as_ref())
        .filter(|x| !x.excluded(parts.uri.path()))
        .map(|x| {
            let probe = match (&seen.top, suspected) {
                (Some((s, class, at)), _) if *s >= x.cfg.probe_score => {
                    Some(format!("waf {} at {at} score {s:.1}", class.as_str()))
                }
                (_, Some(l)) => Some(format!("{} suspected it", l.as_str())),
                _ if had_blocks => Some("client had a WAF block".to_string()),
                _ => None,
            };
            // a delay (a new client the engine is unsure of) is no suspicion of an attack
            let learn = probe.is_none()
                && would <= Action::Delay
                && findings.is_empty()
                && violation.is_none();
            let route = (state.learned.inventory).route_of(
                parts.method.as_str(),
                parts.uri.path(),
                c.api_spec.as_deref(),
            );
            let mut mentions = seen.mentions;
            let mut weak = None;
            if probe.is_none() {
                weak = type_violation(&state, &route, &parts, &body, x.cfg.min_samples);
                if weak.is_some() {
                    mentions |= crate::hardening::exploit::mention::TYPE;
                } else if mentions & crate::hardening::exploit::mention::QUERY != 0 {
                    weak = Some("sql traces".to_string());
                }
            }
            // a value with SQL traces (any score), or of another type than its parameter's,
            // is no clean answer to learn from either
            let learn = learn && mentions & crate::hardening::exploit::mention::WEAK == 0;
            Watch {
                route,
                probe,
                weak,
                learn,
                mentions,
            }
        });
    let (resp, status, flag) = forward(
        &state,
        &c,
        parts.clone_head(),
        body.clone(),
        peer.ip(),
        ip,
        &id,
        Some(&assessment),
        violation.is_none(),
        watch.as_ref(),
        upgrade.take(),
    )
    .await;
    op_ticket.complete(status);
    let resp = bola_ticket.settle(&state, &parts.method, status, resp);
    state.learned.guard.observe_response(&event, status);
    discover(status, false);
    // `[sessions]`: what the answer showed (a missing path, an exploit, another user's
    // object read); a decision now bans for the requests to come
    let mut reasons = verdict.reasons().to_vec();
    if let Some(k) = skeys {
        let mut e = Evidence::default();
        if status == 404 {
            e.not_found = Some(parts.uri.path().to_string());
        }
        if flag.as_ref().is_some_and(|f| f.layer == Layer::Exploit) {
            e.saw(Stage::Exploit, "exploit");
        }
        if bola_hit.is_some() && (200..300).contains(&status) {
            e.saw(Stage::Exploit, "bola_read");
        }
        if let Some(d) = sessions.record(scfg, k, &e, block_for, Instant::now()) {
            session_logged = true;
            let mut after = Verdict::default();
            decided_session(&state, &c, &mut after, ip, &d.reason, session_block);
            reasons.extend(after.reasons().iter().cloned());
        }
    }
    if let Some(f) = flag {
        let mut leak_reasons = reasons;
        leak_reasons.push(f.reason.clone());
        // an answer that shows an exploit worked: the client is banned (prevent mode,
        // `action = "block"`), as for near-duplicates
        if f.layer == Layer::Exploit && f.blocked {
            if let Some(d) =
                (c.bans).ban_offender(&state.learned.offenders, ip, &state.learned.intel, f.reason)
            {
                leak_reasons.push(format!("banned for {}s", d.as_secs()));
            }
        }
        // `detect_layers`: the request's decision and the answer's flag, one enforced and
        // the other only watched. The line shows the enforced one and notes the other; a
        // watched leak block alone is logged as detect mode logs a leak.
        let mut enforced = enforce || f.blocked;
        if f.blocked && !enforce && action > Action::Allow {
            leak_reasons.push(watched_note(layer, action));
        }
        if f.watched {
            if action == Action::Allow {
                enforced = false;
            } else if enforce {
                leak_reasons.push(watched_note(f.layer, Action::Block));
            }
        }
        let ctx = LogCtx {
            reasons: &leak_reasons,
            action: if f.blocked { Action::Block } else { action },
            layer: if f.blocked { f.layer } else { layer },
            enforced,
            ..ctx
        };
        log_decision(&state, &parts, &ctx, status);
    } else if action > Action::Allow
        || !findings.is_empty()
        || !rule.logged.is_empty()
        || decoy.logged.is_some()
        || trap_logged.is_some()
        || bola_hit.is_some()
        || session_logged
        || forwarded_unsure
        || c.cfg.log.include_allowed
    {
        let ctx = LogCtx {
            reasons: &reasons,
            ..ctx
        };
        log_decision(&state, &parts, &ctx, status);
    } else {
        // a clean, allowed request: not logged, but counted in the analytics
        decision_log::record_analytics(&state, &parts, &ctx, status);
    }
    Ok(resp)
}

/// The first parameter of the request whose value is of another type than its usual one
/// on this route (or on the `GET` of its template: an application that reads
/// `$_REQUEST` answers a `POST` like the `GET`), as `query:id is integer, got string`.
fn type_violation(
    state: &State,
    route: &str,
    parts: &hyper::http::request::Parts,
    body: &[u8],
    min_seen: u32,
) -> Option<String> {
    use crate::observability::inventory::ValueType;
    let inv = &state.learned.inventory;
    let get = route.split_once(' ').map(|(_, t)| format!("GET {t}"));
    let params = crate::observability::discovery::request_params(parts, body, 64 * 1024);
    params.iter().find_map(|(key, t)| {
        let name = key.split_once(':').map_or(key.as_str(), |(_, n)| n);
        let usual = inv
            .usual_type(route, name, u64::from(min_seen))
            .or_else(|| {
                get.as_deref()
                    .and_then(|g| inv.usual_type(g, name, u64::from(min_seen)))
            })?;
        let strict = matches!(
            usual,
            ValueType::Integer
                | ValueType::Number
                | ValueType::Boolean
                | ValueType::Uuid
                | ValueType::Date
                | ValueType::DateTime
                | ValueType::Email
        );
        // an integer is a number too; a JSON client may quote a number
        let fits = *t == usual
            || (usual == ValueType::Number && *t == ValueType::Integer)
            || *t == ValueType::Null;
        (strict && !fits).then(|| format!("{key} is {}, got {}", usual.as_str(), t.as_str()))
    })
}

/// A `[sessions]` decision: raised on `verdict` (a block in prevent mode with `action =
/// "block"`, which also bans the client through `[bans]`; otherwise logged).
fn decided_session(
    state: &State,
    c: &Compiled,
    verdict: &mut Verdict,
    ip: std::net::IpAddr,
    reason: &str,
    block: bool,
) {
    state.runtime.metrics.session_decided.fetch_add(1, Relaxed);
    let why = format!("session:{reason}");
    if !block {
        verdict.raise(Signal::new(Action::Allow, Layer::Session, why));
        verdict.note("session: would block");
        return;
    }
    verdict.raise(Signal::new(Action::Block, Layer::Session, why.clone()));
    if let Some(d) = (c.bans).ban_offender(&state.learned.offenders, ip, &state.learned.intel, why)
    {
        verdict.note(format!("banned for {}s", d.as_secs()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn param_names() {
        assert_eq!(param_name("query:password"), Some("password"));
        assert_eq!(param_name("json.user.password"), Some("password"));
        assert_eq!(param_name("json.items[2]"), Some("items"));
        assert_eq!(param_name("path"), None);
    }
}
