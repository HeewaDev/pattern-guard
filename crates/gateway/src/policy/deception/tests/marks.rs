use super::super::marks::{Subnet, live, mark};
use super::*;
use crate::ipnet::Cidr;
use crate::policy::operations::AccountKey;

#[test]
fn subnets_are_24_and_64() {
    let a: IpAddr = "203.0.113.7".parse().unwrap();
    let b: IpAddr = "203.0.113.200".parse().unwrap();
    let c: IpAddr = "203.0.114.7".parse().unwrap();
    assert_eq!(Subnet::of(a), Subnet::of(b));
    assert_ne!(Subnet::of(a), Subnet::of(c));
    assert_eq!(
        Subnet::of("::ffff:203.0.113.9".parse().unwrap()),
        Subnet::of(a)
    );
    assert_eq!(Subnet::of(a).to_string(), "203.0.113.0/24");
    let v6 = Subnet::of("2001:db8:1:2:aaaa::1".parse().unwrap());
    assert_eq!(v6, Subnet::of("2001:db8:1:2:ffff::9".parse().unwrap()));
    assert_ne!(v6, Subnet::of("2001:db8:1:3::1".parse().unwrap()));
    assert_eq!(v6.to_string(), "2001:db8:1:2::/64");
}

#[test]
fn a_touch_bans_the_ip_and_marks_subnet_account_and_fingerprint() {
    let c = compiled(
        "[client_ip]\ntrusted_proxies = [\"10.0.0.1\"]\nfingerprint_header = \"x-ja4\"\n[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:authorization\"\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n",
    );
    let mut c = c;
    c.deception.as_mut().unwrap().cfg.challenge_fingerprint = true;
    let l = learned(&c);
    let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
    let proxy: IpAddr = "10.0.0.1".parse().unwrap();
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    let t0 = Instant::now();
    let at = |p: &Parts, ip: &str, now: Instant| {
        check_at(&c, &l, ip.parse().unwrap(), proxy, p, b"", true, now)
    };
    let token = ("authorization", "Bearer s3cr3t");
    let touch = req("GET", &d.link, &[token, ("x-ja4", "t13d1516h2")]);
    let r = check_at(&c, &l, ip, proxy, &touch, b"", true, t0);
    assert_eq!(r.touch, Some(DecoyKind::Link));
    assert_eq!(r.mark, None, "no earlier touch");
    let ban = l.intel.lookup(ip).unwrap();
    assert_eq!(ban.reason, "decoy link");
    assert_eq!(l.decoy_marks.len(), 3, "subnet, fingerprint, account");
    // the same token from anywhere is blocked
    let same_account = req("GET", "/shop", &[token]);
    let m = at(&same_account, "198.51.100.1", t0).mark.unwrap();
    assert!(m.block, "{m:?}");
    assert!(
        m.reason.starts_with("gateway:decoy: account="),
        "{}",
        m.reason
    );
    // a neighbour is challenged, a stranger isn't
    let plain = req("GET", "/shop", &[]);
    let m = at(&plain, "203.0.113.99", t0).mark.unwrap();
    assert_eq!(
        m,
        MarkHit {
            block: false,
            reason: "gateway:decoy: subnet 203.0.113.0/24".into()
        }
    );
    assert_eq!(at(&plain, "198.51.100.1", t0).mark, None);
    // the same fingerprint elsewhere is challenged
    let fp = req("GET", "/shop", &[("x-ja4", "t13d1516h2")]);
    let m = at(&fp, "198.51.100.1", t0).mark.unwrap();
    assert_eq!(m.reason, "gateway:decoy: fingerprint");
    // ... but only when the header came through the trusted proxy
    let direct = check_at(
        &c,
        &l,
        "198.51.100.1".parse().unwrap(),
        "198.51.100.1".parse().unwrap(),
        &fp,
        b"",
        true,
        t0,
    );
    assert_eq!(direct.mark, None);
    // everything ends with the ban (traps.ban_secs, 3600 by default)
    let later = t0 + Duration::from_secs(3601);
    assert_eq!(at(&same_account, "198.51.100.1", later).mark, None);
    assert_eq!(at(&plain, "203.0.113.99", later).mark, None);
    assert_eq!(at(&fp, "198.51.100.1", later).mark, None);
    assert_eq!(l.decoy_marks.len(), 0, "expired marks are dropped");
}

#[test]
fn cookie_and_basic_accounts_are_marked_only_when_the_client_sent_the_key() {
    // a cookie and cached Basic credentials go with any request a browser makes, also
    // one a third party causes; a bearer token or an API key header doesn't, and
    // neither does a key in a request header no page can add without a preflight
    let c = compiled(
        "[[operations]]\nname = \"shop\"\npath = \"/shop\"\naccount = \"cookie:session\"\n[[operations]]\nname = \"intranet\"\npath = \"/intranet\"\naccount = \"header:authorization\"\n[[operations]]\nname = \"api\"\npath = \"/api\"\naccount = \"header:x-api-token\"\n",
    );
    let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
    let now = Instant::now();
    let key = d.key.as_str();
    let basic_key = format!("Basic {}", encode_base64(format!("{key}:").as_bytes()));
    let cookie = ("cookie", "session=attacker");
    let basic = ("authorization", "Basic YXR0YWNrZXI6cHc=");
    let accounts = |target: &str, headers: &[(&str, &str)]| {
        let l = learned(&c);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let r = check_at(&c, &l, ip, ip, &req("GET", target, headers), b"", true, now);
        assert!(r.touch.is_some(), "{target} {headers:?}");
        l.decoy_marks.len() - 1 // without the subnet
    };
    // the hidden link (a third party can make a browser fetch it), the key in the
    // query or in cached Basic credentials: no cookie or Basic account
    assert_eq!(accounts(&d.link, &[cookie]), 0);
    assert_eq!(accounts(&d.link, &[basic]), 0);
    assert_eq!(accounts(&format!("/?k={key}"), &[cookie]), 0);
    assert_eq!(accounts("/", &[cookie, ("authorization", &basic_key)]), 0);
    // the key in a header the client's own code set: every account on the request
    assert_eq!(accounts("/", &[cookie, ("x-api-key", key)]), 1);
    // (the bearer header is an identity of its own here: `header:authorization`)
    let bearer = format!("Bearer {key}");
    assert_eq!(accounts("/", &[cookie, ("authorization", &bearer)]), 2);
    assert_eq!(accounts("/", &[basic, ("x-api-key", key)]), 1);
    // header tokens always
    for h in [
        ("authorization", "Bearer agent-token"),
        ("x-api-token", "agent-key"),
    ] {
        assert_eq!(accounts(&d.link, &[h]), 1, "{h:?}");
    }
    // a marked cookie account is blocked from anywhere
    let l = learned(&c);
    let ip: IpAddr = "192.0.2.1".parse().unwrap();
    check_at(
        &c,
        &l,
        ip,
        ip,
        &req("GET", "/", &[cookie, ("x-api-key", key)]),
        b"",
        true,
        now,
    );
    let elsewhere: IpAddr = "198.51.100.1".parse().unwrap();
    let r = check_at(
        &c,
        &l,
        elsewhere,
        elsewhere,
        &req("GET", "/shop", &[cookie]),
        b"",
        true,
        now,
    );
    assert!(r.mark.as_ref().is_some_and(|m| m.block), "{r:?}");
}

#[test]
fn an_unban_lifts_the_marks_the_client_left() {
    let c = compiled(
        "[[operations]]\nname = \"orders\"\npath = \"/api/orders\"\naccount = \"header:x-api-token\"\n",
    );
    let l = learned(&c);
    let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
    let now = Instant::now();
    let touch = req("GET", &d.link, &[("x-api-token", "s")]);
    for ip in ["203.0.113.7", "198.51.100.7"] {
        let ip: IpAddr = ip.parse().unwrap();
        check_at(&c, &l, ip, ip, &touch, b"", true, now);
    }
    assert_eq!(l.decoy_marks.len(), 3, "two subnets, one account");
    // the account was marked last by 198.51.100.7: unbanning 203.0.113.7 keeps it
    assert_eq!(
        l.decoy_marks.forget(&Cidr::parse("203.0.113.7").unwrap()),
        1
    );
    assert_eq!(
        l.decoy_marks
            .forget(&Cidr::parse("198.51.100.0/24").unwrap()),
        2
    );
    assert!(l.decoy_marks.is_empty());
}

#[test]
fn claimed_names_proxies_and_disabled_challenges_are_never_marked() {
    let c = compiled(
        "[client_ip]\ntrusted_proxies = [\"10.0.0.1\"]\n[[logins]]\nname = \"login\"\npath = \"/login\"\naccount = \"form:username\"\n[[operations]]\nname = \"transfer\"\npath = \"/transfer\"\naccount = \"json:from\"\n",
    );
    let l = learned(&c);
    let d = c.deception.as_ref().unwrap().decoys(&c.challenger);
    // a touch that names someone else's account in a form or JSON field
    let p = req(
        "POST",
        &d.endpoint,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let proxy: IpAddr = "10.0.0.1".parse().unwrap();
    let r = check_at(
        &c,
        &l,
        "203.0.113.7".parse().unwrap(),
        proxy,
        &p,
        b"username=victim&from=victim",
        true,
        Instant::now(),
    );
    assert_eq!(r.touch, Some(DecoyKind::Endpoint));
    assert_eq!(l.decoy_marks.len(), 1, "only the subnet");
    let victim = req(
        "POST",
        "/login",
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let r = check_at(
        &c,
        &l,
        "198.51.100.1".parse().unwrap(),
        proxy,
        &victim,
        b"username=victim",
        true,
        Instant::now(),
    );
    assert_eq!(r.mark, None, "the victim can still log in");
    // the proxy's own subnet is never marked (a request without the client header)
    let r = check_at(
        &c,
        &l,
        proxy,
        proxy,
        &req("GET", &d.link, &[]),
        b"",
        true,
        Instant::now(),
    );
    assert_eq!(r.touch, Some(DecoyKind::Link));
    assert_eq!(l.decoy_marks.len(), 1);
    // with challenges off, a subnet mark is not raised (it would block neighbours)
    let mut off = compiled("[challenge]\nenabled = false\n");
    off.deception.as_mut().unwrap().cfg.challenge_subnet = true;
    let l = learned(&off);
    let d = off.deception.as_ref().unwrap().decoys(&off.challenger);
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    check_at(
        &off,
        &l,
        ip,
        ip,
        &req("GET", &d.link, &[]),
        b"",
        true,
        Instant::now(),
    );
    let r = check_at(
        &off,
        &l,
        "203.0.113.8".parse().unwrap(),
        ip,
        &req("GET", "/", &[]),
        b"",
        true,
        Instant::now(),
    );
    assert_eq!(r.mark, None);
}

#[test]
fn mark_tables_are_bounded() {
    let m = Marks::with_cap(4);
    let now = Instant::now();
    {
        let mut t = m.lock();
        let by: IpAddr = "203.0.113.1".parse().unwrap();
        let until = now + Duration::from_secs(60);
        for i in 0..100u32 {
            mark(&mut t.subnets, Subnet::V4(i), until, by);
            mark(&mut t.fingerprints, i as u64, until, by);
            let a = AccountKey {
                definition: 1,
                hash: i as u64,
            };
            mark(&mut t.accounts, a, until, by);
        }
    }
    assert_eq!(m.len(), 12);
    let mut t = m.lock();
    // a mark keeps the later of two expiries
    let by: IpAddr = "203.0.113.2".parse().unwrap();
    mark(
        &mut t.subnets,
        Subnet::V4(99),
        now + Duration::from_secs(10),
        by,
    );
    assert!(live(
        &mut t.subnets,
        &Subnet::V4(99),
        now + Duration::from_secs(30)
    ));
}
