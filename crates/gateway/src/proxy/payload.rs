//! The WAF's part of the request path: which requests it inspects, what it is given
//! (target, headers, body, limits, exclusions), which findings count, and when it
//! blocks. The request path calls these (`pipeline/waf.rs`); so does the offline replay
//! of recorded traffic (`tools/redteam`, `oa_replay`), which therefore inspects a request
//! exactly as the gateway does instead of through a copy that could drift.

use hyper::http::request::Parts;
use pattern_guard::waf::{Finding, HttpRequest, Inspector, ValueView};

use super::param_name;
use crate::policy::path::PathView;
use crate::state::Compiled;

/// Whether a request's payload is inspected (the WAF, `[deception]`'s decoy key and
/// field): not under a `[waf] exclude_paths` prefix, nor matched by a rule with
/// `skip_waf`.
pub fn inspected(c: &Compiled, path: &str, skip_waf: bool) -> bool {
    !skip_waf && !(c.cfg.waf.exclude_paths.iter()).any(|p| PathView::new(path).exempts_prefix(p))
}

/// What the WAF found in one request.
#[derive(Debug, Default)]
pub struct WafFindings {
    /// Every finding scoring at least `log_score` outside `exclude_params`, in the
    /// inspector's order.
    pub findings: Vec<Finding>,
    /// The names of the `[[waf.exclusions]]` that left something out.
    pub excluded: Vec<String>,
    /// `[waf] detection_paranoia`: what the higher level alone would block (noted in the
    /// decision log, never enforced).
    pub detection_only: Option<String>,
}

/// Inspects a request the WAF is on for (`[waf] enabled` and [`inspected`]). `path_q` is
/// the request target as received (path and query), `body` the whole body: the inspector
/// keeps to `inspect_body_bytes` itself, flags what it couldn't inspect, and still finds
/// fields after large file uploads. `observe` is called for every value inspected
/// outside `exclude_params`, whatever its score.
pub fn inspect_waf(
    c: &Compiled,
    waf: &Inspector,
    parts: &Parts,
    path_q: &str,
    body: &[u8],
    observe: Option<&mut dyn FnMut(&ValueView<'_>)>,
) -> WafFindings {
    let cfg = &c.cfg.waf;
    let excluded = |location: &str| {
        param_name(location)
            .is_some_and(|n| cfg.exclude_params.iter().any(|x| x.eq_ignore_ascii_case(n)))
    };
    // Every header is inspected, whatever bytes its value holds. A value may carry bytes
    // outside visible ASCII (UTF-8, Latin-1), and `to_str` refuses those: read that way,
    // one such byte hid the whole header from the WAF (`Cookie: a=<script>…; b=é`
    // passed). Bytes that aren't UTF-8 become U+FFFD; the rest is kept.
    let headers: Vec<(String, String)> = (parts.headers.iter())
        .map(|(k, v)| {
            let value = String::from_utf8_lossy(v.as_bytes()).into_owned();
            (k.as_str().to_string(), value)
        })
        .collect();
    // (the same for the type that decides how the body is read)
    let content_type = (parts.headers.get(hyper::header::CONTENT_TYPE))
        .map(|v| String::from_utf8_lossy(v.as_bytes()));
    let req = HttpRequest {
        path_and_query: path_q,
        headers: &headers,
        content_type: content_type.as_deref(),
        body,
    };
    let limits = cfg.inspect_limits();
    let (exclusions, names) = c.waf_exclusions.applicable(&parts.method, parts.uri.path());
    let mut outside = observe.map(|f| {
        move |v: &ValueView<'_>| {
            if !excluded(v.location) {
                f(v)
            }
        }
    });
    let inspection = waf.inspect_excluding(
        &req,
        limits,
        &exclusions,
        outside
            .as_mut()
            .map(|f| f as &mut dyn FnMut(&ValueView<'_>)),
    );
    let excluded_by: Vec<String> = (inspection.excluded.iter())
        .filter_map(|&i| names.get(i).map(|n| (*n).to_string()))
        .collect();
    let findings: Vec<Finding> = (inspection.findings.into_iter())
        .filter(|f| f.score >= cfg.log_score && !excluded(&f.location))
        .collect();
    // `detection_paranoia`: what a higher level would block that this one doesn't
    let block = cfg.block_score;
    let mut detection_only = None;
    if let Some(d) = (cfg.detection_paranoia).filter(|d| *d > cfg.paranoia) {
        if !findings.iter().any(|f| f.score >= block) {
            let higher = waf.inspect_excluding(&req, limits.with_paranoia(d), &exclusions, None);
            let top = (higher.findings.iter())
                .filter(|f| f.score >= block && !excluded(&f.location))
                .max_by(|a, b| a.score.total_cmp(&b.score));
            detection_only = top.map(|t| {
                format!(
                    "waf at paranoia {d} would block: {} at {} (score {:.1}; {})",
                    t.class.as_str(),
                    t.location,
                    t.score,
                    t.indicators.join(",")
                )
            });
        }
    }
    WafFindings {
        findings,
        excluded: excluded_by,
        detection_only,
    }
}

/// The finding the WAF blocks for: the strongest (the last of equal scores), when it
/// reaches `block_score`.
pub fn waf_block<'a>(c: &Compiled, findings: &'a [Finding]) -> Option<&'a Finding> {
    (findings.iter())
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .filter(|t| t.score >= c.cfg.waf.block_score)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;

    fn compiled(waf: &str) -> Compiled {
        let cfg = GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n[waf]\n{waf}"
        ))
        .unwrap();
        Compiled::compile(cfg).unwrap()
    }

    fn parts(uri: &str) -> Parts {
        let req = hyper::Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", "shop.example")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(())
            .unwrap();
        req.into_parts().0
    }

    #[test]
    fn findings_keep_to_exclude_params_and_block_at_block_score() {
        let waf = Inspector::new();
        let attack = b"comment=' OR '1'='1' --";
        let p = parts("/post?q=O'Brien");
        let c = compiled("");
        let found = inspect_waf(&c, &waf, &p, "/post?q=O'Brien", attack, None);
        let top = waf_block(&c, &found.findings).expect("the WAF blocks");
        assert_eq!(top.location, "body:comment");
        // the benign apostrophe is no finding; every finding reaches log_score
        assert!(found.findings.iter().all(|f| f.location != "query:q"));
        assert!(found.findings.iter().all(|f| f.score >= 4.0));

        // the same body with the parameter excluded: nothing found, nothing observed there
        let c = compiled("exclude_params = [\"Comment\"]");
        let mut seen: Vec<String> = Vec::new();
        let mut observe = |v: &ValueView<'_>| seen.push(v.location.to_string());
        let found = inspect_waf(&c, &waf, &p, "/post?q=O'Brien", attack, Some(&mut observe));
        assert!(waf_block(&c, &found.findings).is_none());
        assert!(seen.iter().any(|l| l == "query:q"));
        assert!(!seen.iter().any(|l| l == "body:comment"));

        // findings between log_score and block_score are kept, and don't block
        let c = compiled("log_score = 3.0\nblock_score = 10.0");
        let found = inspect_waf(&c, &waf, &p, "/post", b"comment=select it", None);
        assert!(found.findings.iter().all(|f| f.score >= 3.0));
        let top = found.findings.iter().map(|f| f.score).fold(0.0, f64::max);
        assert_eq!(waf_block(&c, &found.findings).is_some(), top >= 10.0);
    }

    /// Padding a body past `inspect_body_bytes` must not hide a payload at any size: at
    /// 64, 128, 256 and 512 KiB, a payload past the first 64 KiB, at the end of a body just
    /// under the size, across the size, in the middle of a body twice as long and at its
    /// end, in a JSON, form or multipart body, is blocked: by its own finding when the body
    /// is inspected whole, at least by `inspection_limit` when it isn't.
    #[test]
    fn padded_payloads_are_blocked_at_every_inspected_size() {
        let waf = Inspector::new();
        let pad = |n: usize| {
            let mut s = "padding text, ".repeat(n / 14 + 1);
            s.truncate(n);
            s
        };
        // (name, content type, body) with `payload` between `before` and `after` bytes
        let bodies = |payload: &str, before: usize, after: usize| {
            let (b, a) = (pad(before), pad(after));
            let form = payload.replace(' ', "+");
            let mut multipart = String::new();
            for (name, value) in [("pad", &b), ("q", &payload.to_string()), ("more", &a)] {
                multipart.push_str(&format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
                ));
            }
            multipart.push_str("--XyZ--\r\n");
            [
                (
                    "JSON",
                    "application/json",
                    format!("{{\"pad\":\"{b}\",\"q\":\"{payload}\",\"more\":\"{a}\"}}"),
                ),
                (
                    "form",
                    "application/x-www-form-urlencoded",
                    format!("pad={b}&q={form}&more={a}"),
                ),
                ("multipart", "multipart/form-data; boundary=XyZ", multipart),
            ]
        };
        let payloads = [
            "' UNION SELECT username,password FROM users--",
            "<script>alert(document.cookie)</script>",
        ];
        for kib in [64, 128, 256, 512] {
            let n = kib * 1024;
            let c = compiled(&format!("inspect_body_bytes = {n}"));
            let places = [
                ("past the first 64 KiB", 70_000, 0),
                ("at the end, just under the size", n - 1024, 0),
                ("across the size", n - 20, 1000),
                ("in the middle", n, n),
                ("at the end", 2 * n, 0),
            ];
            for (k, (place, before, after)) in places.into_iter().enumerate() {
                for (p, payload) in payloads.iter().enumerate() {
                    for (s, (shape, ct, body)) in
                        bodies(payload, before, after).into_iter().enumerate()
                    {
                        // one payload per place and shape, in turn (a test build is slow)
                        if (k + p + s) % 2 == 1 {
                            continue;
                        }
                        let what = format!("{kib} KiB, {shape}, {place}: {payload}");
                        let head = hyper::Request::builder()
                            .method("POST")
                            .uri("/submit")
                            .header("host", "shop.example")
                            .header("content-type", ct)
                            .body(())
                            .unwrap()
                            .into_parts()
                            .0;
                        let found = inspect_waf(&c, &waf, &head, "/submit", body.as_bytes(), None);
                        assert!(waf_block(&c, &found.findings).is_some(), "{what}");
                        let flagged = |f: &Finding| f.indicators == ["inspection_limit"];
                        if body.len() <= n {
                            // inspected whole: found for what it is, and not flagged
                            assert!(
                                found.findings.iter().any(|f| f.score >= 7.0 && !flagged(f)),
                                "{what}"
                            );
                            assert!(!found.findings.iter().any(flagged), "{what}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn exclude_paths_and_skip_waf_turn_inspection_off() {
        let c = compiled("exclude_paths = [\"/healthz\"]");
        assert!(inspected(&c, "/login", false));
        assert!(!inspected(&c, "/healthz", false));
        assert!(!inspected(&c, "/healthz/deep", false));
        assert!(!inspected(&c, "/login", true));
    }
}
