//! Security scanners: their user agents and callback hosts.

use crate::indicators::AttackClass::Scanner;
use crate::inspect::{HttpRequest, Inspector};

/// A scanner's own User-Agent and an out-of-band callback host are flagged; browsers,
/// apps and the HTTP libraries of integrations are not, and a scanner name elsewhere
/// (a query, another header) is no finding.
#[test]
fn scanner_user_agents_and_callback_hosts() {
    let w = Inspector::new();
    let top = |path: &str, ua: &str| {
        let headers = vec![("User-Agent".to_string(), ua.to_string())];
        w.inspect(&HttpRequest {
            path_and_query: path,
            headers: &headers,
            content_type: None,
            body: b"",
        })
        .top()
        .map(|f| (f.class, f.score, f.location.clone()))
    };
    for ua in [
        "sqlmap/1.8.2#stable (https://sqlmap.org)",
        "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
        "Mozilla/5.0 [en] (X11, U; OpenVAS-VT 23.1.0)",
        "Fuzz Faster U Fool v2.1.0",
        "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 root@c59e3crp82ke7bcnedq0cfjqdpeyyyyyn.oast.fun",
    ] {
        let found = top("/", ua);
        assert!(
            found
                .as_ref()
                .is_some_and(|(c, s, l)| *c == Scanner && *s >= 7.0 && l == "header:user-agent"),
            "{ua}: {found:?}"
        );
    }
    let probe = top(
        "/fetch?url=http://lmb1ikpej3yys0gqft8lxewm2d89w5qtgh840sp.oastify.com/x",
        "Mozilla/5.0",
    );
    assert!(probe.is_some_and(|(c, s, _)| c == Scanner && s >= 7.0));
    for ua in [
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
        "curl/8.5.0",
        "python-requests/2.32.3",
        "okhttp/4.12.0",
        "Dart/3.4 (dart:io)",
        "Go-http-client/2.0",
        "Stripe/1.0 (+https://stripe.com/docs/webhooks)",
    ] {
        assert!(top("/", ua).is_none(), "{ua}");
    }
    // a scanner's name in a search, a short or unrelated host: no finding
    assert!(top("/search?q=sqlmap+tutorial+nmap", "Mozilla/5.0").is_none());
    assert!(top("/dl?f=scripts/interact.sh&h=abc.oast.fun", "Mozilla/5.0").is_none());
}
