use super::*;

fn names(l: &Lexicons, loc: &str, v: &str) -> Vec<&'static str> {
    l.scan(loc, v).into_iter().map(|(_, n, _)| n).collect()
}

#[test]
fn lists_load_and_match() {
    let l = Lexicons::new();
    assert!(
        (l.lists.iter()).all(|x| x.ac.patterns_len()
            > if x.name == "ai_assistant_file" {
                20
            } else {
                50
            }),
        "every list loaded"
    );
    assert!(names(&l, "query:f", "../../etc/passwd").contains(&"lfi_os_file"));
    assert!(names(&l, "path", "/.git/config").contains(&"restricted_file"));
    // OS files in the URL path too (a climb's target)
    assert!(names(&l, "path", "/static/../../etc/nginx/nginx.conf").contains(&"lfi_os_file"));
    for p in [
        "/.cursor/mcp.json",
        "/app/.claude/settings.local.json",
        "/.aider.chat.history.md",
    ] {
        assert!(names(&l, "path", p).contains(&"ai_assistant_file"), "{p}");
    }
    for p in [
        "/api/continue/session",
        "/blog/claude-tips",
        "/css/cursor.css",
    ] {
        assert!(!names(&l, "path", p).contains(&"ai_assistant_file"), "{p}");
    }
    assert!(
        !names(&l, "query:f", ".git/config").contains(&"restricted_file"),
        "path-only list"
    );
    assert!(names(&l, "body:cmd", "; /bin/bash -c id").contains(&"unix_shell"));
    assert!(names(&l, "body:x", "java.lang.Runtime").contains(&"java_class"));
}

/// A restricted file named in a path, also with a backup suffix or path parameters;
/// not a longer name that ends like one (served files of the recorded shapes: SDK and
/// widget configs, a JSONP endpoint).
#[test]
fn restricted_files_are_whole_names_in_a_path() {
    let l = Lexicons::new();
    for p in [
        "/.git/config",
        "/config.json",
        "/config.json.bak",
        "/config.json~",
        "/config.json;jsessionid=x",
        "/x/..;/config.json",
        "/c:\\inetpub\\config.json",
        "/wp-config.php",
        "/blog/wp-config.php.save",
        "/wp-config-sample.php",
        "/package.json",
        "/old.htaccess",
        "/proc/12345/environ",
        "/get/sys/class",
        "/backup.sql.zip",
        "/x.bash_history",
        "/home/u/.profile",
        "/old.profile",
        "/old.profile.bak",
        "/x.profile~",
        "/x.profile-2020",
        "/x.htaccess;a=1",
        "/x.htaccess::$data",
        "/x.htaccess ",
        "/.profile_default",
        "/.ideas/x",
        "/app/.idea/workspace.xml",
        "/sys/kernel/debug",
        "/static/../sys/portrait",
        "/x/..;/sys/",
    ] {
        assert!(names(&l, "path", p).contains(&"restricted_file"), "{p}");
    }
    // a dot-name continued inside a longer name, a site's own `/sys/` directory
    for p in [
        "/img/new_grid.profile_default.png",
        "/js/microsoft.ideas.runtime.js",
        "/pages/[[...profile]]-ab12.js",
        "/x.password.js",
        "/sys/portrait/item/a.jpg",
    ] {
        assert!(!names(&l, "path", p).contains(&"restricted_file"), "{p}");
    }
    for p in [
        "/chat/rest/embeddedservice/embeddedserviceconfig.jsonp",
        "/lt-address/shipping/queryformconfig.jsonp",
        "/web-sdk/config/runtime-config.json",
        "/content/dam/login/auth-config.json",
        "/config/playerconfig.json",
        "/scripts/onetagdefaultconfig.json",
        "/static/old_config.php",
    ] {
        assert!(!names(&l, "path", p).contains(&"restricted_file"), "{p}");
    }
}

/// `config.json` and `package.json`, data files that pages fetch, count at the web
/// root, behind a climb and after a drive letter, not in a site's own directories; the other names of the
/// list count in any directory.
#[test]
fn served_data_files_count_at_the_root_or_behind_a_climb() {
    let l = Lexicons::new();
    for p in [
        "/config.json",
        "//config.json",
        "/./config.json.old",
        "/config.prod.json",
        "/package.json;x=1",
        "\\config.json",
        "/static/../config.json",
        "/a/b/../../../package.json",
        "/x\\..\\config.json",
        "/x/..;/package.json",
        "/js/.../config.json",
        "/C:/inetpub/wwwroot/package.json",
        "/files/d:\\app\\config.json",
        // other names of the list stay restricted in any directory
        "/app/config/config.php",
        "/app/.env",
        "/shop/composer.json",
        "/node/package-lock.json",
        "/js/credentials.json",
    ] {
        assert!(names(&l, "path", p).contains(&"restricted_file"), "{p}");
    }
    for p in [
        "/api/config.json",
        "/js/widget/config.json",
        "/cache/app/shop.example/config.json",
        "/assets/config.prod.json",
        "/static/components/button/package.json",
        "/analytics.config.json",
        "/x/..config.json",
    ] {
        assert!(!names(&l, "path", p).contains(&"restricted_file"), "{p}");
    }
}

/// An OS file is a whole name, and in a value not a resource in an http(s) URL's path,
/// unless a climb, an escape or a query comes before it.
#[test]
fn os_files_are_whole_names_and_not_web_resources() {
    let l = Lexicons::new();
    let os = |v: &str| names(&l, "body:f", v).contains(&"lfi_os_file");
    for v in [
        "/etc/passwd",
        "../../etc/passwd",
        "c:\\windows\\win.ini",
        "config.json",
        "../app-data/config.json",
        "/app/config.json",
        "x|/etc/passwd",
        "https://x/../../../etc/passwd",
        "https://x/a/..\\..\\etc/passwd",
        "https://x/%2e%2e/etc/passwd",
        "https://x/view?file=/etc/passwd",
        "https://x/view?file=config.json",
        "file:///etc/passwd",
        "php://filter/resource=/etc/passwd",
        "a=https://x/a.js&f=/etc/passwd",
        "http:etc/passwd",
        // glued, where the value climbs or the longer name does not start a segment
        "..oboot.ini",
        "..../oboot.ini",
        "/x/../images/browserconfig.xml",
        ".?oboot.ini",
        "0x2e0x2eoboot.ini",
        "browserconfig.xml",
    ] {
        assert!(os(v), "{v}");
    }
    for v in [
        "/images/browserconfig.xml",
        "/js/abc12-config.json",
        "https://cdn.example/api/config.json",
        "a|https://cdn.example/live/config.json|b1e0",
        "https://x/etc/passwd",
        // the path reading of a URL (`//` read as `/`)
        "https:/cdn.example/api/config.json",
    ] {
        assert!(!os(v), "{v}");
    }
    // the URL path itself is a path, never a URL's
    assert!(names(&l, "path", "/static/../../etc/passwd").contains(&"lfi_os_file"));
}

#[test]
fn php_functions_need_a_call() {
    let l = Lexicons::new();
    assert!(
        names(&l, "query:x", "file_get_contents('/etc/passwd')").contains(&"php_function_call")
    );
    assert!(names(&l, "query:x", "file_get_contents ( $f )").contains(&"php_function_call"));
    assert!(!names(&l, "query:x", "please file_get_contents later").contains(&"php_function_call"));
    assert!(
        !names(&l, "query:x", "my_file_get_contents(1)").contains(&"php_function_call"),
        "word boundary"
    );
}
