//! `[waf] inspect_body_bytes` (parameters, 128 KiB by default) and `inspect_file_bytes`
//! (text file content, 64 KiB by default, a budget of its own), through the gateway's own
//! WAF call: at their defaults, and after a reload changes them.

use pattern_guard_gateway::config::GatewayConfig;
use pattern_guard_gateway::proxy::payload::{inspect_waf, waf_block};
use pattern_guard_gateway::state::State;

const KIB: usize = 1024;
const SQLI: &str = "' UNION SELECT username,password FROM users--";
const JSON: &str = "application/json";
const MULTIPART: &str = "multipart/form-data; boundary=XyZ";

fn pad(n: usize) -> String {
    let mut s = "padding text, ".repeat(n / 14 + 1);
    s.truncate(n);
    s
}

/// The indicators of the finding that blocks a POST of `body`, if one does.
fn blocked_by(state: &State, ct: &str, body: &str) -> Option<Vec<&'static str>> {
    let c = state.compiled();
    let parts = hyper::Request::builder()
        .method("POST")
        .uri("/submit")
        .header("host", "shop.example")
        .header("content-type", ct)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let found = inspect_waf(
        &c,
        &state.runtime.waf,
        &parts,
        "/submit",
        body.as_bytes(),
        None,
    );
    waf_block(&c, &found.findings).map(|f| f.indicators.clone())
}

#[tokio::test]
async fn both_budgets_apply_by_default_and_on_reload() {
    let cfg = GatewayConfig::from_toml_str("upstream = \"http://127.0.0.1:1\"\n").unwrap();
    let state = pattern_guard_gateway::build_state(cfg).unwrap();
    let limit = Some(vec!["inspection_limit"]);
    // a payload at the end of a 100 KiB JSON body, and a 200 KiB clean one
    let json = format!("{{\"pad\":\"{}\",\"q\":\"{SQLI}\"}}", pad(100 * KIB));
    let long = format!("{{\"pad\":\"{}\"}}", pad(200 * KIB));
    // an upload of a 100 KiB text file with a payload 40 KiB into it
    let mut file = pad(40 * KIB);
    file.push_str(SQLI);
    file.push_str(&pad(100 * KIB - file.len()));
    let upload = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"notes.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n{file}\r\n--XyZ--\r\n"
    );

    // the defaults: the 100 KiB body is inspected whole, the payload found for what it
    // is; the 200 KiB one is flagged; the file's first 64 KiB are inspected
    let found = blocked_by(&state, JSON, &json);
    assert!(found.is_some() && found != limit, "{found:?}");
    assert_eq!(blocked_by(&state, JSON, &long), limit);
    let found = blocked_by(&state, MULTIPART, &upload);
    assert!(found.is_some() && found != limit, "{found:?}");

    // both keys change on a reload, each on its own
    let mut cfg = state.compiled().cfg.clone();
    cfg.waf.inspect_body_bytes = 64 * KIB;
    cfg.waf.inspect_file_bytes = 32 * KIB;
    pattern_guard_gateway::reload(&state, cfg).unwrap();
    assert_eq!(blocked_by(&state, JSON, &json), limit);
    assert_eq!(blocked_by(&state, MULTIPART, &upload), None);
    let mut cfg = state.compiled().cfg.clone();
    cfg.waf.inspect_file_bytes = 64 * KIB;
    pattern_guard_gateway::reload(&state, cfg).unwrap();
    assert_eq!(blocked_by(&state, JSON, &json), limit);
    assert!(blocked_by(&state, MULTIPART, &upload).is_some_and(|f| f != ["inspection_limit"]));
}
