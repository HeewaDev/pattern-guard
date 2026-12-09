use std::net::IpAddr;

use super::testing::*;
use super::*;

#[test]
fn per_account_limit_across_ips() {
    let o = ops(r#"
[[operations]]
name = "checkout"
path = "/checkout"
methods = ["POST"]
account = "header:authorization"
limit = { requests = 2, per_secs = 3600 }
"#);
    let p = req("POST", "/checkout", &[("authorization", "Bearer alice")]);
    let t0 = Instant::now();
    for ip in ["198.51.100.1", "198.51.100.2"] {
        let (h, t) = o.check_at(ip.parse().unwrap(), &p, b"", t0);
        assert!(h.is_none());
        t.complete(200);
    }
    // third purchase by the same account from a new IP is over budget
    let (h, _) = o.check_at("198.51.100.3".parse().unwrap(), &p, b"", t0);
    let h = h.expect("over budget");
    assert_eq!((h.kind, h.status), ("account_limit", 429));
    assert!(h.retry_after.unwrap() > 1000);
    // another account is unaffected
    let bob = req("POST", "/checkout", &[("authorization", "Bearer bob")]);
    assert!(o.check_at(IP.parse().unwrap(), &bob, b"", t0).0.is_none());
}

#[test]
fn requests_never_forwarded_or_refused_by_the_app_do_not_spend_the_budget() {
    let o = ops(r#"
[[operations]]
name = "checkout"
path = "/checkout"
account = "query:account"
limit = { requests = 2, per_secs = 3600 }
"#);
    let p = req("POST", "/checkout?account=victim", &[]);
    let t0 = Instant::now();
    // someone who knows the identifier: blocked by another layer (the ticket is
    // dropped) or answered 401 / 403 by the application (not that account)
    for k in 0..12 {
        let ip: IpAddr = format!("203.0.113.{k}").parse().unwrap();
        let (h, t) = o.check_at(ip, &p, b"", t0);
        assert!(h.is_none(), "attempt {k}");
        match k % 3 {
            0 => drop(t),
            1 => t.complete(401),
            _ => t.complete(403),
        }
    }
    // the owner still has the whole budget; what the app accepted is spent
    let owner: IpAddr = "198.51.100.5".parse().unwrap();
    for status in [200, 500] {
        let (h, t) = o.check_at(owner, &p, b"", t0);
        assert!(h.is_none());
        t.complete(status);
    }
    let (h, _) = o.check_at(owner, &p, b"", t0);
    assert_eq!(h.unwrap().kind, "account_limit");
}

#[test]
fn budget_is_reserved_while_requests_are_in_flight() {
    let o = ops(r#"
[[operations]]
name = "checkout"
path = "/checkout"
account = "header:authorization"
limit = { requests = 2, per_secs = 3600 }
"#);
    let p = req("POST", "/checkout", &[("authorization", "Bearer alice")]);
    let ip: IpAddr = IP.parse().unwrap();
    let t0 = Instant::now();
    // a concurrent burst: two in flight, the third is refused
    let (h1, t1) = o.check_at(ip, &p, b"", t0);
    let (h2, t2) = o.check_at(ip, &p, b"", t0);
    let (h3, t3) = o.check_at(ip, &p, b"", t0);
    assert!(h1.is_none() && h2.is_none());
    assert_eq!(h3.unwrap().kind, "account_limit");
    drop(t3); // took no token, gives none back
    assert!(o.check_at(ip, &p, b"", t0).0.is_some());
    // one is refused by the application: its token comes back, once
    t1.complete(403);
    let (h, t4) = o.check_at(ip, &p, b"", t0);
    assert!(h.is_none());
    t2.complete(200);
    t4.complete(200);
    assert!(o.check_at(ip, &p, b"", t0).0.is_some());
}

#[test]
fn replay_and_race_are_refused_but_failures_can_retry() {
    let o = ops(r#"
[[operations]]
name = "payment callback"
path = "/payment/callback"
unique = "json:transaction.id"
allowed_ips = ["203.0.113.0/24"]
"#);
    let gw: IpAddr = "203.0.113.9".parse().unwrap();
    let p = req(
        "POST",
        "/payment/callback",
        &[("content-type", "application/json")],
    );
    let body = br#"{"transaction": {"id": "TX-1001"}, "status": "paid"}"#;
    // concurrent duplicate while the first is in flight
    let (h1, t1) = o.check(gw, &p, body);
    assert!(h1.is_none());
    let (h2, t2) = o.check(gw, &p, body);
    assert_eq!(h2.unwrap().kind, "replay", "race refused");
    drop(t2);
    // first one failed upstream: the provider may retry
    t1.complete(500);
    let (h3, t3) = o.check(gw, &p, body);
    assert!(h3.is_none(), "retry after failure allowed");
    t3.complete(200);
    // after success the same transaction id is a replay
    let (h4, _) = o.check(gw, &p, body);
    assert_eq!(h4.unwrap().status, 409);
    // a different id passes; a blocked (dropped) ticket releases its id
    let other = br#"{"transaction": {"id": "TX-1002"}}"#;
    let (h5, t5) = o.check(gw, &p, other);
    assert!(h5.is_none());
    drop(t5);
    assert!(o.check(gw, &p, other).0.is_none(), "released on drop");
    // anyone else calling the callback is refused
    let (h6, _) = o.check(
        "192.0.2.66".parse().unwrap(),
        &p,
        br#"{"transaction":{"id":"X"}}"#,
    );
    assert_eq!(h6.unwrap().kind, "source_not_allowed");
}

#[test]
fn require_account_and_field_sources() {
    let o = ops(r#"
[[operations]]
name = "transfer"
path = "/transfer"
account = "cookie:session"
require_account = true
[[operations]]
name = "order"
path = "/order"
account = "form:user"
limit = { requests = 1, per_secs = 60 }
"#);
    let ip: IpAddr = IP.parse().unwrap();
    let (h, _) = o.check(ip, &req("POST", "/transfer", &[]), b"");
    assert_eq!(h.unwrap().kind, "account_missing");
    let ok = req(
        "POST",
        "/transfer",
        &[("cookie", "theme=dark; session=abc123")],
    );
    assert!(o.check(ip, &ok, b"").0.is_none());
    let form = req(
        "POST",
        "/order",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (h, t) = o.check(ip, &form, b"item=1&user=ann%40example.com");
    assert!(h.is_none());
    t.complete(200);
    assert_eq!(
        o.check(ip, &form, b"user=ann%40example.com&item=2")
            .0
            .unwrap()
            .kind,
        "account_limit"
    );
}

/// The fields of operations and logins come from one reading of the body.
#[test]
fn several_fields_from_one_reading() {
    let o = ops(r#"
[[operations]]
name = "transfer"
path = "/transfer"
account = "json:from"
unique = "json:id"
limit = { requests = 1, per_secs = 3600 }
[[logins]]
name = "step-up"
path = "/transfer"
account = "form:from"
"#);
    let p = req("POST", "/transfer", &[("content-type", "text/plain")]);
    let (h, t) = o.check(IP.parse().unwrap(), &p, br#"{"from":"ann","id":"T1"}"#);
    assert!(h.is_none());
    assert_eq!((t.unique.len(), t.logins.len()), (1, 1));
    let (h, _) = o.check(IP.parse().unwrap(), &p, br#"{"from":"ann","id":"T2"}"#);
    assert_eq!(h.unwrap().kind, "account_limit");
}

#[test]
fn caches_follow_definitions_by_name() {
    let checkout = "[[operations]]\nname = \"checkout\"\npath = \"/checkout\"\n\
                        account = \"header:authorization\"\nlimit = { requests = 1, per_secs = 3600 }\n";
    let refund = checkout.replace("checkout", "refund");
    let login = "[[logins]]\nname = \"login\"\npath = \"/signin\"\naccount = \"form:user\"\n\
                     max_failures = 1\nmax_accounts_per_ip = 0\n";
    let mut o = ops(&format!("{checkout}{refund}{login}"));
    let ip: IpAddr = IP.parse().unwrap();
    let alice = [("authorization", "Bearer alice")];
    let form = [("content-type", "application/x-www-form-urlencoded")];
    for path in ["/checkout", "/refund"] {
        let (h, t) = o.check(ip, &req("POST", path, &alice), b"");
        assert!(h.is_none());
        t.complete(200);
    }
    let (_, t) = o.check(ip, &req("POST", "/signin", &form), b"user=ann");
    t.complete(401);
    // reload: "refund" removed, a new operation in front, the login unchanged
    let old = std::mem::replace(
        &mut o.defs,
        ops(&format!(
            "{}{checkout}{login}",
            checkout.replace("checkout", "order")
        ))
        .defs,
    );
    assert_eq!(o.caches.forget_removed(&old, &o.defs), 1);
    let spent = |o: &Ops, path: &str| o.check(ip, &req("POST", path, &alice), b"").0;
    assert_eq!(spent(&o, "/checkout").unwrap().kind, "account_limit");
    assert!(spent(&o, "/order").is_none());
    let locked = o.check(ip, &req("POST", "/signin", &form), b"user=ann").0;
    assert_eq!(locked.unwrap().kind, "account_locked");
    // "order" and the login removed: the budget, the failures, the accounts per IP
    let old = std::mem::replace(&mut o.defs, ops(checkout).defs);
    assert_eq!(o.caches.forget_removed(&old, &o.defs), 3);
}

#[test]
fn invalid_config_rejected() {
    let cfg = |t: &str| {
        crate::config::GatewayConfig::from_toml_str(&format!(
            "upstream = \"http://127.0.0.1:1\"\n{t}"
        ))
        .unwrap()
    };
    let c = cfg("[[operations]]\nname = \"x\"\npath = \"/x\"\naccount = \"body:user\"\n");
    assert!(Operations::compile(&c.operations, &c.logins).is_err());
    let c = cfg("[[operations]]\nname = \"x\"\naccount = \"form:user\"\n");
    assert!(
        Operations::compile(&c.operations, &c.logins).is_err(),
        "needs a path"
    );
    let c = cfg("[[operations]]\nname = \"x\"\npath = \"/x\"\nallowed_ips = [\"nope\"]\n");
    assert!(Operations::compile(&c.operations, &c.logins).is_err());
}
