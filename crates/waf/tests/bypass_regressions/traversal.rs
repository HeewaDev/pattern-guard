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
