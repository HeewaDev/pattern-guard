//! Attacks in headers: client addresses and Origin, user-agent locale tokens, upload
//! file names and cookie names.

use pattern_guard_waf::Inspector;

use crate::harness::*;

/// Client-address headers and Origin get full analysis, without URL analysis.
#[test]
fn client_address_headers_and_origin() {
    let w = Inspector::new();
    for (h, v) in [
        (
            "X-Forwarded-For",
            "1' UNION SELECT username,password FROM users-- ",
        ),
        ("X-Real-IP", "1' OR '1'='1"),
        ("Origin", "<script>alert(1)</script>"),
        ("Forwarded", "for=\"<svg onload=alert(1)>\""),
    ] {
        assert!(request_score(&w, &[(h, v)], None, b"") >= BLOCK, "{h}: {v}");
    }
    for (h, v) in [
        ("X-Forwarded-For", "203.0.113.7, 10.0.0.1, 192.168.1.5"),
        ("X-Forwarded-For", "2001:db8::1"),
        ("X-Real-IP", "127.0.0.1"),
        ("Origin", "http://localhost:3000"),
        ("Origin", "https://shop.example.com"),
        ("Origin", "null"),
        ("Forwarded", "for=192.0.2.60;proto=http;by=203.0.113.43"),
        ("Forwarded", "for=\"[2001:db8:cafe::17]:4711\""),
        ("True-Client-IP", "198.51.100.23"),
    ] {
        assert!(request_score(&w, &[(h, v)], None, b"") < 4.0, "{h}: {v}");
    }
}

/// Found by the pinned benign corpus: real browser user agents with the Indonesian locale
/// (`; id;`) looked like a chained `id` command. Attacks in the User-Agent still block.
#[test]
fn user_agent_locale_tokens_are_not_commands() {
    let w = Inspector::new();
    let ua = |v: &str| request_score(&w, &[("User-Agent", v)], None, b"");
    for benign in [
        "Mozilla/5.0 (Linux; U; Android 4.4.2; id; SM-G900 Build/KOT49H) AppleWebKit/534.30 (KHTML, like Gecko) Version/4.0 UCBrowser/9.9.2.467 U3/0.8.0 Mobile Safari/534.30",
        "UCWEB/2.0 (Symbian; U; S60 V3; id; NokiaE63) U2/1.0.0 UCBrowser/9.2.0.336 U2/1.0.0 Mobile",
        "Mozilla/5.0 (BlackBerry; U; BlackBerry 9220; id) AppleWebKit/534.11+ (KHTML, like Gecko) Version/7.1.0.746 Mobile Safari/534.11+",
        "Mozilla/5.0 (Linux; U; Android 9; pt-BR; SM-A105M) AppleWebKit/537.36",
    ] {
        assert!(ua(benign) < BLOCK, "{benign}");
    }
    for attack in [
        "() { :; }; /bin/bash -c 'id'",
        "Mozilla/5.0; id; uname -a",
        "Mozilla/5.0 $(id)",
    ] {
        assert!(ua(attack) >= BLOCK, "{attack}");
    }
}

/// CRS 932180 / 933110 / 944140 (development data): a server script or restricted file
/// named in an upload header (`X-Filename: a.php`), as in a multipart file name; and the
/// names that are none (`safe.phpinfo`, `abc.botox.jpg`). Also a Java class in a cookie's
/// name (944), and a command chained at a value's start only with a shell's arguments.
#[test]
fn upload_headers_cookie_names_and_leading_commands() {
    let w = Inspector::new();
    for (k, v) in [
        ("X-Filename", "a.php"),
        ("X-File-Name", "shell.jsp"),
        ("X.Filename", "a.php5"),
        ("X_Filename", ".htaccess"),
        ("Cookie", "java.lang.Runtime=test"),
    ] {
        assert!(request_score(&w, &[(k, v)], None, b"") >= BLOCK, "{k}: {v}");
    }
    for (k, v) in [
        ("X-Filename", "abc.botox.jpg"),
        ("X-Filename", "holiday photo.jpeg"),
        ("X-File-Name", "safe.phpinfo"),
        ("Cookie", "_ga=GA1.2.3; PHPSESSID=abc123; wp-settings-1=x"),
    ] {
        assert!(request_score(&w, &[(k, v)], None, b"") < BLOCK, "{k}: {v}");
    }
    for benign in [
        ";top Something else, “The Title”",
        ";stat space",
        "; see below",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}
