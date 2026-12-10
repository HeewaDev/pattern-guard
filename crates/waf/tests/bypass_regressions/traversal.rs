//! Path traversal and file reads: overlong UTF-8, disguised climbs, an OS file path as
//! the whole value.

use pattern_guard_waf::{HttpRequest, Inspector};

use crate::harness::*;

/// Overlong UTF-8 percent-encoding decodes to the ASCII it hides.
#[test]
fn overlong_utf8_traversal() {
    let w = Inspector::new();
    for attack in [
        "%e0%80%ae%e0%80%ae%e0%80%af%e0%80%ae%e0%80%ae%e0%80%afetc%e0%80%afpasswd",
        "%c0%ae%c0%ae%c0%af%c0%ae%c0%ae%c0%afetc%c0%afpasswd",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    assert!(value_score(&w, "caf%C3%A9 cr%C3%A8me") < BLOCK);
}

/// Traversal disguised with encoded dots, double encoding, overlong UTF-8, look-alike
/// characters or hex notation blocks; plain relative paths don't.
#[test]
fn disguised_traversal() {
    let w = Inspector::new();
    for attack in [
        "%uff0e%uff0e/%uff0e%uff0e/etc/passwd",
        "..%u2215..%u2215..%u2215etc%u2215passwd",
        "0x2e0x2e0x2f0x2e0x2e0x2fetc0x2fpasswd",
        "%2e%2e%2fconfig.php",
        "..%252f..%252fconfig.php",
        "%%32%65%%32%65/config.php",
        "/%c0%ae%c0%ae/config.php",
        "..&#x2f;..&#x2f;config.php",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "../img/logo.png",
        "../../assets/css/app.css",
        "..%2Fimg%2Flogo.png", // a browser encodes the slashes of a form field, not the dots
        "see ../README.md and ../../docs/",
        "version 1.2.3..1.2.4",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}

/// A value that is only the path of an OS file is a file-read attempt; the same path in
/// a sentence is not.
#[test]
fn os_file_path_as_the_whole_value() {
    let w = Inspector::new();
    for attack in [
        "/etc/passwd",
        "/proc/self/environ",
        ".ssh/id_rsa",
        "c:\\boot.ini",
        "/etc/shadow%00",
        "file:///etc/hosts",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "my key is in .ssh/id_rsa on the laptop", // the rule needs the whole value to be the path
        "copy it to /home/anna/notes.txt",
        "/products/42",
        "/static/css/app.css",
        "./build.sh",
        "c:\\users\\anna\\documents\\cv.docx",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}

/// `config.json` and `package.json`, data files that pages fetch by URL, pass in a site's
/// own directories. At the web root (an exposed project root), behind a climb and as the
/// target of a file parameter they block, and so do the files no site serves on purpose.
#[test]
fn served_data_files_in_the_path() {
    let w = Inspector::new();
    let score = |target: &str| {
        w.inspect(&HttpRequest {
            path_and_query: target,
            headers: &[],
            content_type: None,
            body: b"",
        })
        .max_score()
    };
    for benign in [
        "/api/config.json?key=AB12C-DE34F&d=www.example.com&v=1.2.3",
        "/settings/shop.example.com/config.json",
        "/js/player/config.json",
        "/o/config.json?eventType=2&attempt=1",
        "/tracker/static-config/web/config.json?_=1700000000",
        "/assets/ui/components/card/package.json",
        "/analytics.config.json",
    ] {
        assert!(score(benign) < BLOCK, "{benign}");
    }
    for attack in [
        "/.env",
        "/.git/config",
        "/app/.env",
        "/config.json",
        "/package.json",
        "/config.json.bak",
        "/static/../../config.json",
        "/assets/..%2f..%2fpackage.json",
        "/..%2fpackage.json",
        "/x/..;/config.json",
        "/js/..%5c..%5cconfig.json",
        "/c:%5cinetpub%5cconfig.json",
        "/static/%2e%2e/%2e%2e/package.json",
        "/download?file=../../config.json",
        "/download?file=..%2f..%2fpackage.json",
        "/download?file=/etc/passwd",
        "/download?file=../../../etc/passwd",
    ] {
        assert!(score(attack) >= BLOCK, "{attack}");
    }
}

/// A dot-name continued inside a longer file name, and a site's own `/sys/` directory,
/// pass; the dotfiles themselves, their copies, and sysfs behind a climb or by its own
/// directories block.
#[test]
fn dot_names_in_longer_names_and_a_sites_sys_directory() {
    let w = Inspector::new();
    let score = |target: &str| {
        w.inspect(&HttpRequest {
            path_and_query: target,
            headers: &[],
            content_type: None,
            body: b"",
        })
        .max_score()
    };
    for benign in [
        "/-2-assets.grid.profile_default.png-31-0a1b2c3d.png",
        "/scripts/123_App/vendor.ideas.runtime.js",
        "/_next/static/chunks/pages/me/%5B%5B...profile%5D%5D-0a1b2c3d.js?dpl=x",
        "/sys/avatar/item/0a1b2c3d4e5f.jpg",
    ] {
        assert!(score(benign) < BLOCK, "{benign}");
    }
    for attack in [
        "/.profile",
        "/~anna/.profile",
        "/old.htaccess",
        "/old.htaccess%20",
        "/old.htaccess::$DATA",
        "/.idea/workspace.xml",
        "/x/.idea/dataSources.xml",
        "/backup.sql.zip",
        "/sys/class/net/eth0/address",
        "/static/..%2f..%2fsys/power/state",
        "/static/../../sys/portrait",
        "/x/..;/sys/",
        "/download?file=../../../sys/class/net/eth0/address",
    ] {
        assert!(score(attack) >= BLOCK, "{attack}");
    }
}

/// An OS file's name inside a longer name, or in the path of an http(s) URL, is no file
/// read: a monitoring beacon that lists resource URLs (with its own `host/../id`
/// shorthand) and a JSON value naming `browserconfig.xml` pass. A climb out of a URL, a
/// file parameter in its query and plain file paths block.
#[test]
fn os_file_names_in_longer_names_and_web_urls() {
    let w = Inspector::new();
    let beacon = "$tvn=/cart$rt=4-1700000000000;https://cdn.example/api/config.json|b1e0m2|\
        https://tags.example/vendor/ab12cd-config.json|b2e0m4|\
        collect.example.com%2F..%2F0a1b2c3d4e5f%3Fcb%3D1|b3e0m5|\
        collect.example.com%2F..%2F0a1b2c3d4e5f%3Fcb%3D2|b4e0m6";
    let found = w.inspect(&HttpRequest {
        path_and_query: "/api",
        headers: &[],
        content_type: Some("text/plain"),
        body: beacon.as_bytes(),
    });
    assert!(found.max_score() < BLOCK, "{found:?}");
    let meta = br#"{"tags":[{"meta:msapplication-config":"/static/img/browserconfig.xml"}]}"#;
    assert!(request_score(&w, &[], Some("application/json"), meta) < BLOCK);
    for attack in [
        "file=https://x/../../../../etc/passwd",
        "file=http://x/..%2f..%2f..%2fetc/passwd",
        "file=https://x/a/..\\..\\..\\windows\\win.ini",
        "u=https://x/view?file=../../../etc/passwd",
        "file=/etc/passwd",
        "file=../../config.json",
        "file=file:///etc/passwd",
        "p=..%c1%afboot.ini",
        "p=..../%c1%af..../%c1%afboot.ini",
        "p=.?%c1%afboot.ini",
        "p=0x2e0x2e%c1%afboot.ini",
        "p=%uff0e%uff0e%c1%afboot.ini",
        "p=../usr/sbin/pure-config.pl",
    ] {
        assert!(
            request_score(
                &w,
                &[],
                Some("application/x-www-form-urlencoded"),
                attack.as_bytes()
            ) >= BLOCK,
            "{attack}"
        );
    }
    for attack in [
        &br#"{"path":"/etc/passwd"}"#[..],
        br#"{"path":"../../../../etc/shadow"}"#,
        br#"{"img":"https://x/../../../../etc/passwd"}"#,
    ] {
        assert!(request_score(&w, &[], Some("application/json"), attack) >= BLOCK);
    }
}
