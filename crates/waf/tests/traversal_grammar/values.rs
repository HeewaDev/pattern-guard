//! The values: targets of every kind, absolute paths and the encodings they are tried
//! in, and what legitimate traffic carries that looks like them.

use crate::dims::{Enc, Kind};

pub(crate) const TARGETS: &[(Kind, &str)] = &[
    (Kind::Unix, "etc/passwd"),
    (Kind::Unix, "etc/shadow"),
    (Kind::Unix, "etc/hosts"),
    (Kind::Unix, "etc/group"),
    (Kind::Unix, "etc/issue"),
    (Kind::Unix, "etc/crontab"),
    (Kind::Unix, "etc/nginx/nginx.conf"),
    (Kind::Unix, "etc/httpd/conf/httpd.conf"),
    (Kind::Unix, "etc/mysql/my.cnf"),
    (Kind::Unix, "etc/ssh/sshd_config"),
    (Kind::Unix, "proc/self/environ"),
    (Kind::Unix, "proc/self/cmdline"),
    (Kind::Unix, "proc/version"),
    (Kind::Unix, "var/log/apache2/access.log"),
    (Kind::Unix, "var/log/nginx/error.log"),
    (Kind::Unix, "var/log/auth.log"),
    (Kind::Unix, "root/.bash_history"),
    (Kind::Unix, "root/.ssh/id_rsa"),
    (Kind::Unix, "home/user/.ssh/authorized_keys"),
    (Kind::Windows, "windows/win.ini"),
    (Kind::Windows, "boot.ini"),
    (Kind::Windows, "windows/system.ini"),
    (Kind::Windows, "windows/system32/drivers/etc/hosts"),
    (Kind::Windows, "windows/system32/config/sam"),
    (Kind::Windows, "windows/repair/sam"),
    (Kind::Windows, "winnt/win.ini"),
    (Kind::Windows, "inetpub/wwwroot/web.config"),
    (
        Kind::Windows,
        "windows/system32/inetsrv/config/applicationhost.config",
    ),
    (Kind::Windows, "windows/panther/unattend.xml"),
    (Kind::Windows, "windows/debug/netsetup.log"),
    (Kind::Windows, "xampp/apache/conf/httpd.conf"),
    (Kind::App, "web-inf/web.xml"),
    (Kind::App, ".env"),
    (Kind::App, ".git/config"),
    (Kind::App, ".htpasswd"),
    (Kind::App, ".htaccess"),
    (Kind::App, "wp-config.php"),
    (Kind::App, "config/database.yml"),
    (Kind::App, "app/etc/env.php"),
    (Kind::Plain, "opt/app/data.txt"),
    (Kind::Plain, "srv/www/report.pdf"),
    (Kind::Plain, "home/user/notes.txt"),
    (Kind::Plain, "index.php"),
    (Kind::None, ""),
];

/// Absolute paths, with no climb: Unix and Windows files, drive-relative and UNC paths,
/// `file:` URLs, 8.3 short names, NTFS streams and paths a canonicaliser shortens.
pub(crate) const ABSOLUTE: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "/proc/self/environ",
    "/proc/self/fd/0",
    "/var/log/apache2/access.log",
    "/root/.ssh/id_rsa",
    "/etc/nginx/nginx.conf",
    "//etc/passwd",
    "/etc//passwd",
    "/./etc/./passwd",
    "/etc/../etc/passwd",
    "/var/www/../../etc/passwd",
    "\\etc\\passwd",
    "c:\\windows\\win.ini",
    "C:/Windows/win.ini",
    "c:\\boot.ini",
    "C:\\Windows\\System32\\drivers\\etc\\hosts",
    "C:\\Windows\\System32\\config\\SAM",
    "C:\\inetpub\\wwwroot\\web.config",
    "C:\\WINDOWS\\system32\\inetsrv\\config\\applicationHost.config",
    "C:..\\..\\windows\\win.ini",
    "C:\\WINDOW~1\\win.ini",
    "C:\\PROGRA~1\\xampp\\apache\\conf\\httpd.conf",
    "\\windows\\win.ini",
    "\\\\?\\C:\\Windows\\win.ini",
    "\\\\.\\C:\\Windows\\win.ini",
    "\\\\localhost\\c$\\windows\\win.ini",
    "\\\\127.0.0.1\\c$\\boot.ini",
    "file:///etc/passwd",
    "file://localhost/etc/shadow",
    "file:///c:/windows/win.ini",
    "file:/etc/passwd",
    "c:\\inetpub\\wwwroot\\web.config::$DATA",
    "/index.php::$DATA",
    "/admin::$INDEX_ALLOCATION/config.txt",
    "/var/www/html/wp-config.php",
    "/var/www/.env",
];

/// Paths from a top directory of the root without the separator before it.
pub(crate) const FROM_ROOT: &[&str] = &[
    "etc/passwd",
    "etc/shadow",
    "etc\\passwd",
    "etc/nginx/nginx.conf",
    "etc/mysql/my.cnf",
    "proc/self/environ",
    "proc/self/cmdline",
    "var/log/apache2/access.log",
    "usr/local/etc/php.ini",
    "boot/grub/grub.cfg",
    "root/.bash_history",
    "windows/win.ini",
    "windows\\system32\\drivers\\etc\\hosts",
    "inetpub\\wwwroot\\web.config",
];

pub(crate) const ABS_ENCS: [Enc; 6] = [
    Enc::Plain,
    Enc::Pct,
    Enc::Double,
    Enc::Overlong2,
    Enc::IisU,
    Enc::Fullwidth,
];

/// Values legitimate traffic carries that look like the above: relative links and
/// imports, dots in versions and text, Windows paths of the user's own files, base64,
/// URLs, full-width text, path and matrix parameters, PHP static properties. None may
/// block, in a query, a form or the URL path.
pub(crate) const BENIGN: &[&str] = &[
    "../img/logo.png",
    "../../assets/css/app.css",
    "../../../shared/header.html",
    "./docs/../README.md",
    "..%2Fimg%2Flogo.png",
    "..\\docs\\readme.txt",
    "1.2..3",
    "v1.0...v2.0",
    "main...feature",
    "wait... what",
    "Loading....",
    "....",
    "..",
    "a..b",
    "C:\\fakepath\\IMG_0001.jpg",
    "C:\\Users\\anna\\Documents\\cv.docx",
    "D:\\Projects\\report.xlsx",
    "Windows 11 Pro",
    "aGVsbG8vd29ybGQ/Li4v",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.ab/cd+ef",
    "https://example.com/a/b/../c",
    "https://cdn.example.com/lib/1.2.3/app.min.js",
    "//cdn.example.com/x.js",
    "2024/01/02",
    "%EF%BC%A1%EF%BC%A2%EF%BC%A3%EF%BC%8F%EF%BC%A4%EF%BC%A5", // ＡＢＣ／ＤＥ
    "%EF%BC%91%EF%BC%8E%EF%BC%92%EF%BC%8E%EF%BC%93",          // １．２．３
    "import x from '../../lib/x'",
    "[guide](../../docs/guide.md)",
    "%C2%AF%5C_(%E3%83%84)_/%C2%AF",
    "file.tar.gz",
    "/products/42/reviews",
    // Windows-style relative links and a share, path and matrix parameters
    "..\\..\\shared\\header.html",
    "\\\\fileserver\\share\\report.pdf",
    "cart;jsessionid=A1B2C3D4",
    "map;lat=50.1;lon=8.6/tiles",
    "text/html;charset=utf-8",
    // full-width text with slashes and dots, ellipses before separators
    "%E8%B3%87%E6%96%99%EF%BC%8F2024%EF%BC%8Epdf", // 資料／2024．pdf
    "Loading....//",
    "and so on.../next",
    // PHP static properties are no NTFS streams
    "return self::$data;",
    "static::$instance",
    "$rows = \\App\\Models\\User::$data;",
    "return Image::$bitmap;",
    "$dir = Storage::$index;",
];

/// More benign values, in a query or form only: in the URL path they are names the
/// restricted-files list covers.
pub(crate) const BENIGN_VALUES: &[&str] =
    &["config.json", "package.json", "manifest.json", "data.jsonp"];
