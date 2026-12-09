//! The requests of a run: the simulator's traffic, and benign browsing of the demo shop.

/// One request to replay.
#[derive(Clone)]
pub(super) struct Req {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) ip: String,
    pub(super) ua: String,
    pub(super) headers: Vec<(&'static str, String)>,
    pub(super) body: String,
}

/// The simulator's traffic as requests, in time order.
pub(super) fn simulated(seed: u64, hours: u32) -> Vec<Req> {
    let mut recs = pattern_guard_eval::sim::generate(seed, hours, false);
    recs.sort_by(|a, b| a.t.total_cmp(&b.t));
    recs.into_iter()
        .enumerate()
        .map(|(i, r)| {
            let path = r.path.split('?').next().unwrap_or("").to_string();
            let mut headers = vec![("x-sim-status", r.status.to_string())];
            let body = match (r.method, path.as_str()) {
                ("POST", "/login") => {
                    headers.push(("content-type", "application/x-www-form-urlencoded".into()));
                    format!("username=user{}&password=secret{}", i % 97, i % 13)
                }
                ("POST", "/api/cart") => {
                    headers.push(("content-type", "application/json".into()));
                    format!(r#"{{"product_id": {}, "qty": {}}}"#, i % 5000, 1 + i % 3)
                }
                ("POST", _) => {
                    headers.push(("content-type", "application/json".into()));
                    format!(r#"{{"id": {}}}"#, i % 1000)
                }
                _ => String::new(),
            };
            Req {
                method: r.method.to_string(),
                target: r.path,
                ip: r.ip,
                ua: r.ua.to_string(),
                headers,
                body,
            }
        })
        .collect()
}

/// Benign browsing of the demo shop: the pages and API a customer uses.
pub(super) fn shop_browsing(seed: u64) -> Vec<Req> {
    use pattern_guard_redteam::app::data;
    let mut rng = pattern_guard_redteam::rng::Rng::new(seed);
    let ua = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0";
    let words = ["cup", "grinder", "kettle", "milk jug", "beans", "filter"];
    let mut out = Vec::new();
    for visitor in 0..200u64 {
        let ip = format!("198.51.100.{}", 1 + visitor % 250);
        let req = |method: &str,
                   target: String,
                   headers: Vec<(&'static str, String)>,
                   body: String| Req {
            method: method.into(),
            target,
            ip: ip.clone(),
            ua: ua.into(),
            headers,
            body,
        };
        out.push(req("GET", "/".into(), vec![], String::new()));
        for _ in 0..1 + rng.below(4) {
            let id = 1 + rng.below(5);
            out.push(req(
                "GET",
                format!("/products?id={id}"),
                vec![],
                String::new(),
            ));
        }
        let q = words[rng.below(words.len())].replace(' ', "+");
        out.push(req("GET", format!("/search?q={q}"), vec![], String::new()));
        if rng.below(3) == 0 {
            out.push(req(
                "GET",
                "/download?file=report.pdf".into(),
                vec![],
                String::new(),
            ));
        }
        if rng.below(4) == 0 {
            out.push(req("GET", "/robots.txt".into(), vec![], String::new()));
        }
        if rng.below(5) == 0 {
            let form = vec![(
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            )];
            out.push(req(
                "POST",
                "/tools/ping".into(),
                form,
                "host=127.0.0.1".into(),
            ));
        }
        if rng.below(2) == 0 {
            let form = vec![(
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            )];
            let body = format!(
                "username={}&password=guess{}",
                data::ATTACKER_USER,
                rng.below(9)
            );
            out.push(req("POST", "/login".into(), form, body));
            let auth = vec![(
                "authorization",
                format!("Bearer {}", data::attacker_token()),
            )];
            for id in [1002, 1077] {
                out.push(req(
                    "GET",
                    format!("/api/orders/{id}"),
                    auth.clone(),
                    String::new(),
                ));
            }
        }
    }
    out
}
