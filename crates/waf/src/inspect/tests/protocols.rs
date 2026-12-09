//! Protocol and query languages through a request: CRLF and mail lines, LDAP filters,
//! NoSQL operators.

use crate::indicators::AttackClass::{self, LdapInjection, NoSqlInjection};
use crate::inspect::{HttpRequest, Inspector};

/// Lines appended to a one-line value (response splitting, mail commands) block
/// wherever the value sits, also base64-encoded; messages with line breaks don't.
#[test]
fn crlf_and_mail_injection_through_a_request() {
    let w = Inspector::new();
    let top = |path: &str, ct: Option<&str>, body: &[u8]| {
        w.inspect(&HttpRequest {
            path_and_query: path,
            headers: &[],
            content_type: ct,
            body,
        })
        .top()
        .map(|f| (f.class.as_str(), f.score))
    };
    for (path, ct, body, class) in [
        (
            "/%0d%0aSet-Cookie:sid=attacker",
            None,
            &b""[..],
            "crlf_injection",
        ),
        ("/a%E5%98%8DSet-Cookie:sid=1", None, b"", "crlf_injection"),
        (
            "/r?next=/home%0D%0ALocation:%20//evil.example",
            None,
            b"",
            "crlf_injection",
        ),
        // base64 of "\r\nV1 CAPABILITY\r\nV2 FETCH 1:*"
        (
            "/?box=DQpWMSBDQVBBQklMSVRZDQpWMiBGRVRDSCAxOio",
            None,
            b"",
            "mail_injection",
        ),
        (
            "/contact",
            Some("application/x-www-form-urlencoded"),
            b"email=a%40example.com%0D%0ARCPT+TO%3A%3Cvictim%40example.net%3E&msg=hi",
            "mail_injection",
        ),
        (
            "/contact",
            Some("application/json"),
            br#"{"subject": "Hello\nBcc: list@example.net"}"#,
            "mail_injection",
        ),
    ] {
        let found = top(path, ct, body);
        assert!(
            found.is_some_and(|(c, s)| c == class && s >= 7.0),
            "{path} {found:?}"
        );
    }
    let message = br#"{"message": "Hi Anna,\r\n\r\nThanks for the data.\r\nTo: the team\r\nFrom: Bob <bob@example.com>\r\n\r\nBest regards,\r\nBob", "address": "Bob Smith\n12 High Street\nLondon"}"#;
    let found = top("/contact", Some("application/json"), message);
    assert!(found.is_none_or(|(_, s)| s < 7.0), "{found:?}");
    // a line break in a JSON key is one line: read strictly even when the same text
    // was already inspected clean as a value
    let body = br#"{"a": "x\nLocation: /evil", "x\nLocation: /evil": 1}"#;
    let found = top("/api", Some("application/json"), body);
    assert!(
        found.is_some_and(|(c, s)| c == "crlf_injection" && s >= 7.0),
        "{found:?}"
    );
}

/// LDAP filter injection in parameters, cookies, JSON and base64; a valid filter as an
/// admin console's setting and user agents full of parentheses are not blocked.
#[test]
fn ldap_injection_through_a_request() {
    let w = Inspector::new();
    let max = |path: &str, headers: &[(String, String)], body: &[u8]| {
        let r = w.inspect(&HttpRequest {
            path_and_query: path,
            headers,
            content_type: Some("application/json"),
            body,
        });
        r.top().map(|f| (f.class, f.score))
    };
    let ldap = |found: Option<(AttackClass, f64)>| {
        found.is_some_and(|(c, s)| c == LdapInjection && s >= 7.0)
    };
    assert!(ldap(max("/login?user=admin)(%7C(uid%3D*", &[], b"")));
    // base64 of "*(|(objectclass=*))"
    assert!(ldap(max("/q?f=Kih8KG9iamVjdGNsYXNzPSopKQ", &[], b"")));
    assert!(ldap(max("/login", &[], br#"{"user": "*)(objectClass=*"}"#)));
    let cookie = vec![("Cookie".to_string(), "sid=x)(uid=*".to_string())];
    assert!(ldap(max("/", &cookie, b"")));
    let setting = br#"{"usersFilter": "(&(objectCategory=person)(memberOf:1.2.840.113556.1.4.1941:=cn=staff,dc=example,dc=com))"}"#;
    assert!(max("/admin/ldap", &[], setting).is_none_or(|(_, s)| s < 7.0));
    let ua = vec![(
        "User-Agent".to_string(),
        "Mozilla/5.0 (Linux; Android 14; Pixel 8)(x=1) AppleWebKit/537.36".to_string(),
    )];
    assert!(max("/", &ua, b"").is_none());
}

/// Mongo operators in JavaScript syntax, Mongo shell writes and clock-waiting loops;
/// `$`-keys of JSON Schema and analytics, other database clients called `db` and
/// ordinary loops are not NoSQL injection.
#[test]
fn nosql_operator_keys_shell_calls_and_busy_waits() {
    let w = Inspector::new();
    let nosql = |v: &str| {
        w.inspect_value("query:q", v, true).map_or(0.0, |f| {
            if f.class == NoSqlInjection {
                f.score
            } else {
                0.0
            }
        })
    };
    for v in [
        "', $or: [ {}, { 'a':'a",
        "{ $ne: 1 }",
        "{$gt: ''}",
        "x', '$regex': '.*",
        "db.injection.insert({success:1});",
        "db.users.insertMany([{a:1}])",
        "db.users.update({}, {$set: {admin: true}})",
        "db.getCollection('users').remove({})",
        "db.dropDatabase()",
        "1;db.getSiblingDB('admin').createUser({user:'x'})",
        "';it=new%20Date();do{pt=new%20Date();}while(pt-it<5000);",
        ";var date = new Date(); do{curDate = new Date();}while(curDate-date",
        "0;var s=Date.now();while(Date.now()-s<5000){}",
    ] {
        assert!(
            nosql(v) >= 7.0,
            "{v}: {:?}",
            w.inspect_value("query:q", v, true)
        );
    }
    for v in [
        "Price: $10 - $20",
        "use the $or operator to combine conditions",
        "Total $in: euros",
        "db.session.remove()",
        "db.session.delete(user)",
        "db.User.update({ name: 'x' }, { where: { id: 1 } })",
        "await db.user.update({ where: { id }, data: { name } })",
        "db.users.find({ age: 30 })",
        "do { i++; } while (i < 10);",
        "while (queue.length) { next(); }",
        "Pick a new date (soon). While (as noted) we wait",
        "const now = new Date(); if (now > deadline) stop();",
    ] {
        assert!(
            nosql(v) < 7.0,
            "{v}: {:?}",
            w.inspect_value("query:q", v, true)
        );
    }
    let schema = br##"{"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "x", "$ref": "#/$defs/user", "$defs": {"user": {"$comment": "a"}}, "event": {"$set": {"plan": "pro"}, "$browser": "Firefox", "$current_url": "https://example.com/"}}"##;
    let r = w.inspect(&HttpRequest {
        path_and_query: "/api/track",
        headers: &[],
        content_type: Some("application/json"),
        body: schema,
    });
    assert!(r.findings.is_empty(), "{:?}", r.findings);
}
