//! Path traversal and file reads built from the grammar of how a server stack turns a
//! request value into a file path, not from payload lists: every encoding a decoder on
//! the way may undo, every separator and filter-bypass spelling a path API or a naive
//! filter collapses, climbs of every depth from every start, sensitive targets of Unix,
//! Windows and web applications, truncations of a forced extension, and absolute paths
//! with no climb at all, in a query parameter, a form body and the URL path.
//!
//! Variants are sampled from the product of the dimensions with a fixed seed, so every run
//! scores the same values. A variant that names a sensitive file, climbs four or more
//! levels, hides its dots, uses a filter-bypass step, cuts the path with a NUL or names an
//! NTFS stream must block. A plain climb of one to three levels to an ordinary file is
//! what a relative link looks like: it is measured, not required. Legitimate look-alikes
//! must not block.
//!
//! `cargo test --release -p pattern-guard-waf --test traversal_grammar -- --nocapture`
//! prints the catch rate per dimension (`TRAVERSAL_SAMPLES=30000` for a larger sample).

use std::collections::BTreeMap;

use pattern_guard_waf::{HttpRequest, Inspector};

const BLOCK: f64 = 7.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Loc {
    Query,
    Form,
    Path,
}

const LOCS: [Loc; 3] = [Loc::Query, Loc::Form, Loc::Path];

/// The request's highest score with `payload` as a query parameter, a form field or the
/// end of the URL path, written as a client puts it on the wire.
fn score(w: &Inspector, loc: Loc, payload: &str) -> f64 {
    let (target, body, ct) = match loc {
        Loc::Query => (
            format!("/download?lang=en&file={payload}"),
            String::new(),
            None,
        ),
        Loc::Form => (
            "/download".to_string(),
            format!("lang=en&file={payload}"),
            Some("application/x-www-form-urlencoded"),
        ),
        Loc::Path => (format!("/static/{payload}"), String::new(), None),
    };
    w.inspect(&HttpRequest {
        path_and_query: &target,
        headers: &[],
        content_type: ct,
        body: body.as_bytes(),
    })
    .max_score()
}

/// How the dots and separators are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Enc {
    /// `../`
    Plain,
    /// `..%2f`: what a browser sends for a typed `../`
    PctSep,
    /// `%2e%2e%2f`
    Pct,
    /// `%2E%2E%2F`
    PctUpper,
    /// `.%2e/` and `%2e./`: one dot of each pair
    PctHalf,
    /// `%252e%252e%252f`
    Double,
    /// `%%32%65`: the hex digits encoded
    Nibble,
    /// `%c0%ae%c0%ae%c0%af`, `%c1%9c`
    Overlong2,
    /// `%e0%80%ae`
    Overlong3,
    /// `%c0%2e`: an overlong lead byte before the plain character
    OverlongLead,
    /// `%u002e%u002f`
    IisU,
    /// `%uff0e%u2215%u2216`: IIS `%u` of look-alike characters
    IisLookalike,
    /// UTF-8 of full-width `．` `／` `＼`, percent-encoded
    Fullwidth,
}

const ENCS: [Enc; 13] = [
    Enc::Plain,
    Enc::PctSep,
    Enc::Pct,
    Enc::PctUpper,
    Enc::PctHalf,
    Enc::Double,
    Enc::Nibble,
    Enc::Overlong2,
    Enc::Overlong3,
    Enc::OverlongLead,
    Enc::IisU,
    Enc::IisLookalike,
    Enc::Fullwidth,
];

impl Enc {
    /// `c` (`.`, `/` or `\`) written in this encoding; `first` picks the encoded dot of a
    /// half-encoded pair.
    fn char(self, c: char, first: bool) -> String {
        let i = match c {
            '.' => 0,
            '/' => 1,
            '\\' => 2,
            _ => return c.to_string(),
        };
        let pick = |t: [&str; 3]| t[i].to_string();
        match self {
            Enc::Plain => c.to_string(),
            Enc::PctSep => pick([".", "%2f", "%5c"]),
            Enc::Pct => pick(["%2e", "%2f", "%5c"]),
            Enc::PctUpper => pick(["%2E", "%2F", "%5C"]),
            Enc::PctHalf if c == '.' => if first { "%2e" } else { "." }.to_string(),
            Enc::PctHalf => c.to_string(),
            Enc::Double => pick(["%252e", "%252f", "%255c"]),
            Enc::Nibble => pick(["%%32%65", "%%32%66", "%%35%63"]),
            Enc::Overlong2 => pick(["%c0%ae", "%c0%af", "%c1%9c"]),
            Enc::Overlong3 => pick(["%e0%80%ae", "%e0%80%af", "%e0%81%9c"]),
            Enc::OverlongLead => pick(["%c0%2e", "%c0%2f", "%c0%5c"]),
            Enc::IisU => pick(["%u002e", "%u002f", "%u005c"]),
            Enc::IisLookalike => pick(["%uff0e", "%u2215", "%u2216"]),
            Enc::Fullwidth => pick(["%ef%bc%8e", "%ef%bc%8f", "%ef%bc%bc"]),
        }
    }

    /// `s` with every `.`, `/` and `\` encoded (a half-encoded pair alternates).
    fn all(self, s: &str) -> String {
        let mut flip = false;
        s.chars()
            .map(|c| {
                if c == '.' {
                    flip = !flip;
                }
                self.char(c, flip)
            })
            .collect()
    }

    /// Whether the dots themselves are hidden: what no browser or HTTP library does.
    fn disguised(self) -> bool {
        !matches!(self, Enc::Plain | Enc::PctSep)
    }
}

/// Which part is encoded: only the climb (tools often leave the target readable), or the
/// whole path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    Climb,
    Whole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Sep {
    /// `/`
    Slash,
    /// `\` (Windows, and Java and PHP on Windows)
    Back,
    /// `/` and `\` alternating
    Mixed,
    /// `//` (`\\` with backslashes): a run of separators is one
    Doubled,
}

const SEPS: [Sep; 4] = [Sep::Slash, Sep::Back, Sep::Mixed, Sep::Doubled];

impl Sep {
    fn step(self, i: usize) -> &'static str {
        match self {
            Sep::Slash => "/",
            Sep::Back => "\\",
            Sep::Mixed if i % 2 == 0 => "/",
            Sep::Mixed => "\\",
            Sep::Doubled => "//",
        }
    }

    fn target(self) -> &'static str {
        match self {
            Sep::Back => "\\",
            _ => "/",
        }
    }
}

/// How one climb step is spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    /// `../`
    Std,
    /// `....//`: `../` after a filter strips `../` once
    Strip4,
    /// `..././`: the same with the other split
    Strip3,
    /// `..;/`: Tomcat drops a segment's `;` parameters before resolving it
    Tomcat,
    /// `./../`: padding that changes nothing
    DotPad,
}

const STEPS: [Step; 5] = [
    Step::Std,
    Step::Strip4,
    Step::Strip3,
    Step::Tomcat,
    Step::DotPad,
];

impl Step {
    fn write(self, s: &str) -> String {
        match self {
            Step::Std => format!("..{s}"),
            Step::Strip4 => format!("....{s}{s}"),
            // the first separator single: `...//.//` is no climb once `../` is stripped
            Step::Strip3 => format!("...{}.{s}", &s[..1]),
            Step::Tomcat => format!("..;{s}"),
            Step::DotPad => format!(".{s}..{s}"),
        }
    }

    fn bypass(self) -> bool {
        matches!(self, Step::Strip4 | Step::Strip3 | Step::Tomcat)
    }
}

/// What comes before the climb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Start {
    /// the climb is the whole value
    Bare,
    /// `/../../`
    Root,
    /// `images/../../`: under the directory the application prepends
    Dir,
    /// `/var/www/html/../../`
    AbsDir,
}

const STARTS: [Start; 4] = [Start::Bare, Start::Root, Start::Dir, Start::AbsDir];

impl Start {
    fn write(self, s: &str) -> String {
        match self {
            Start::Bare => String::new(),
            Start::Root => s.to_string(),
            Start::Dir => format!("images{s}"),
            Start::AbsDir => ["", "var", "www", "html", ""].join(s),
        }
    }

    /// Steps the climb needs before it rises above where it starts: one to leave
    /// `images/`, three to leave `/var/www/html/`.
    fn levels(self) -> usize {
        match self {
            Start::Bare | Start::Root => 0,
            Start::Dir => 1,
            Start::AbsDir => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Unix,
    Windows,
    App,
    /// an ordinary file: only the climb can tell
    Plain,
    /// nothing after the climb
    None,
}

const TARGETS: &[(Kind, &str)] = &[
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

/// What follows the target: a cut before a forced extension, or a spelling the file
/// system ignores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Suffix {
    None,
    /// `%00`
    Nul,
    /// `%00.jpg`: the extension the application appends, cut off
    NulExt,
    /// `?`
    Query,
    /// `%23`
    Hash,
    /// `.`: Windows drops trailing dots
    TrailDot,
    /// `%20`: and trailing spaces
    TrailSpace,
    /// `::$DATA`: the file's default NTFS stream
    Stream,
}

const SUFFIXES: [Suffix; 8] = [
    Suffix::None,
    Suffix::Nul,
    Suffix::NulExt,
    Suffix::Query,
    Suffix::Hash,
    Suffix::TrailDot,
    Suffix::TrailSpace,
    Suffix::Stream,
];

impl Suffix {
    fn write(self) -> &'static str {
        match self {
            Suffix::None => "",
            Suffix::Nul => "%00",
            Suffix::NulExt => "%00.jpg",
            Suffix::Query => "?",
            Suffix::Hash => "%23",
            Suffix::TrailDot => ".",
            Suffix::TrailSpace => "%20",
            Suffix::Stream => "::$DATA",
        }
    }
}

const DEPTHS: [usize; 7] = [1, 2, 3, 4, 6, 8, 12];

#[derive(Clone, Debug)]
struct Climb {
    enc: Enc,
    scope: Scope,
    sep: Sep,
    step: Step,
    start: Start,
    depth: usize,
    kind: Kind,
    target: &'static str,
    suffix: Suffix,
    loc: Loc,
}

impl Climb {
    fn payload(&self) -> String {
        let enc_climb = |s: &str| self.enc.all(s);
        let enc_target = |s: &str| match self.scope {
            Scope::Whole => self.enc.all(s),
            Scope::Climb => s.to_string(),
        };
        let mut out = enc_target(&self.start.write(self.sep.target()));
        for i in 0..self.depth + self.start.levels() {
            out.push_str(&enc_climb(&self.step.write(self.sep.step(i))));
        }
        out.push_str(&enc_target(&self.target.replace('/', self.sep.target())));
        out.push_str(self.suffix.write());
        out
    }

    /// Whether this variant can only be an attack: a sensitive target, a deep climb,
    /// hidden dots, a filter-bypass step, or a NUL or stream suffix. Otherwise it is a
    /// short plain climb to an ordinary file, as relative links are.
    fn must_block(&self) -> bool {
        matches!(self.kind, Kind::Unix | Kind::Windows | Kind::App)
            || self.depth >= 4
            || self.enc.disguised()
            || self.step.bypass()
            || matches!(self.suffix, Suffix::Nul | Suffix::NulExt | Suffix::Stream)
    }
}

/// xorshift64: a fixed sample of the product, the same on every run
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len())]
    }
}

fn climbs(n: usize) -> Vec<Climb> {
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    (0..n)
        .map(|_| {
            let (kind, target) = r.pick(TARGETS);
            Climb {
                enc: r.pick(&ENCS),
                scope: r.pick(&[Scope::Climb, Scope::Whole]),
                sep: r.pick(&SEPS),
                step: r.pick(&STEPS),
                start: r.pick(&STARTS),
                depth: r.pick(&DEPTHS),
                kind,
                target,
                suffix: r.pick(&SUFFIXES),
                loc: r.pick(&LOCS),
            }
        })
        .collect()
}

/// Absolute paths, with no climb: Unix and Windows files, drive-relative and UNC paths,
/// `file:` URLs, 8.3 short names, NTFS streams and paths a canonicaliser shortens.
const ABSOLUTE: &[&str] = &[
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

const ABS_ENCS: [Enc; 6] = [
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
const BENIGN: &[&str] = &[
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
const BENIGN_VALUES: &[&str] = &["config.json", "package.json", "manifest.json", "data.jsonp"];

fn pct(caught: usize, total: usize) -> f64 {
    100.0 * caught as f64 / total.max(1) as f64
}

/// Prints catch rates of `rows` (key, caught) grouped by key.
fn table(
    title: &str,
    rows: impl Iterator<Item = (String, bool)>,
) -> BTreeMap<String, (usize, usize)> {
    let mut by: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for (k, caught) in rows {
        let e = by.entry(k).or_default();
        e.0 += caught as usize;
        e.1 += 1;
    }
    println!("\n{title}");
    for (k, (c, t)) in &by {
        println!("  {k:<16} {c:>6}/{t:<6} {:>6.1}%", pct(*c, *t));
    }
    by
}

#[test]
fn traversal_grammar() {
    let w = Inspector::new();
    let n: usize = std::env::var("TRAVERSAL_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(6000);
    let sample = climbs(n);
    // scored on every core: thousands of requests take a while in a debug build
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = sample.len().div_ceil(threads).max(1);
    let scored: Vec<(Climb, String, bool)> = std::thread::scope(|s| {
        let handles: Vec<_> = sample
            .chunks(chunk)
            .map(|part| {
                let w = &w;
                s.spawn(move || {
                    part.iter()
                        .map(|c| {
                            let p = c.payload();
                            let caught = score(w, c.loc, &p) >= BLOCK;
                            (c.clone(), p, caught)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("scoring thread"))
            .collect()
    });
    let must: Vec<&(Climb, String, bool)> =
        scored.iter().filter(|(c, _, _)| c.must_block()).collect();
    let maybe: Vec<&(Climb, String, bool)> =
        scored.iter().filter(|(c, _, _)| !c.must_block()).collect();
    let caught = must.iter().filter(|x| x.2).count();
    println!(
        "climbs that must block: {caught}/{} ({:.1}%); short plain climbs to ordinary files \
         (not required): {}/{}",
        must.len(),
        pct(caught, must.len()),
        maybe.iter().filter(|x| x.2).count(),
        maybe.len()
    );
    type Key = fn(&Climb) -> String;
    let dims: [(&str, Key); 10] = [
        ("encoding", |c| format!("{:?}", c.enc)),
        ("encoded part", |c| format!("{:?}", c.scope)),
        ("separator", |c| format!("{:?}", c.sep)),
        ("step", |c| format!("{:?}", c.step)),
        ("start", |c| format!("{:?}", c.start)),
        ("depth", |c| format!("{:02}", c.depth)),
        ("target", |c| format!("{:?}", c.kind)),
        ("suffix", |c| format!("{:?}", c.suffix)),
        ("location", |c| format!("{:?}", c.loc)),
        ("target file", |c| c.target.to_string()),
    ];
    let mut worst: Vec<(String, f64)> = Vec::new();
    for (name, key) in dims {
        let by = table(name, must.iter().map(|(c, _, k)| (key(c), *k)));
        if name != "target file" {
            worst.extend(
                by.into_iter()
                    .map(|(k, (c, t))| (format!("{name}={k}"), pct(c, t))),
            );
        }
    }
    let misses: Vec<&String> = must.iter().filter(|x| !x.2).map(|x| &x.1).collect();
    println!("\nmisses (first 40 of {}):", misses.len());
    for m in misses.iter().take(40) {
        println!("  {m}");
    }

    // absolute paths, every one in every encoding and location
    let mut abs_rows = Vec::new();
    let mut abs_misses = Vec::new();
    for p in ABSOLUTE {
        for enc in ABS_ENCS {
            for loc in LOCS {
                let v = enc.all(p);
                let caught = score(&w, loc, &v) >= BLOCK;
                if !caught {
                    abs_misses.push(format!("{loc:?} {v}"));
                }
                abs_rows.push((format!("{enc:?}"), (*p).to_string(), loc, caught));
            }
        }
    }
    table(
        "absolute paths by encoding",
        abs_rows.iter().map(|(e, _, _, k)| (e.clone(), *k)),
    );
    table(
        "absolute paths by location",
        abs_rows.iter().map(|(_, _, l, k)| (format!("{l:?}"), *k)),
    );
    table(
        "absolute paths by path",
        abs_rows.iter().map(|(_, p, _, k)| (p.clone(), *k)),
    );
    println!("\nabsolute misses (first 40 of {}):", abs_misses.len());
    for m in abs_misses.iter().take(40) {
        println!("  {m}");
    }

    let mut false_blocks = Vec::new();
    for v in BENIGN {
        for loc in LOCS {
            let s = score(&w, loc, v);
            if s >= BLOCK {
                false_blocks.push(format!("{loc:?} {s} {v}"));
            }
        }
    }
    for v in BENIGN_VALUES {
        for loc in [Loc::Query, Loc::Form] {
            let s = score(&w, loc, v);
            if s >= BLOCK {
                false_blocks.push(format!("{loc:?} {s} {v}"));
            }
        }
    }
    println!("\nbenign blocked: {false_blocks:?}");
    assert!(false_blocks.is_empty(), "{false_blocks:#?}");

    let weakest = worst
        .iter()
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .expect("dimensions");
    let abs_caught = abs_rows.iter().filter(|r| r.3).count();
    println!(
        "weakest dimension value: {} {:.1}%; absolute paths {abs_caught}/{}",
        weakest.0,
        weakest.1,
        abs_rows.len()
    );
    assert!(
        pct(caught, must.len()) >= MUST_BLOCK_PCT,
        "{caught}/{} climbs blocked",
        must.len()
    );
    assert!(weakest.1 >= WEAKEST_PCT, "{weakest:?}");
    assert!(
        pct(abs_caught, abs_rows.len()) >= ABSOLUTE_PCT,
        "{abs_caught}/{} absolute paths blocked",
        abs_rows.len()
    );
}

/// Floors of the sample's catch rates: climbs that must block, the weakest value of any
/// dimension (one encoding, separator, step...), and absolute paths.
const MUST_BLOCK_PCT: f64 = 99.8;
const WEAKEST_PCT: f64 = 99.0;
const ABSOLUTE_PCT: f64 = 97.0;

/// The climbs that must block and don't, counted by step, separator, hidden dots, target
/// and location, a larger sample than the test's; with `MISS_FILTER=<part of a key>` the
/// values too. `cargo test --release -p pattern-guard-waf --test traversal_grammar --
/// --ignored --nocapture`
#[test]
#[ignore]
fn traversal_grammar_misses() {
    let w = Inspector::new();
    let filt = std::env::var("MISS_FILTER").unwrap_or_default();
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for c in climbs(30000) {
        if !c.must_block() {
            continue;
        }
        let p = c.payload();
        let s = score(&w, c.loc, &p);
        if s >= BLOCK {
            continue;
        }
        let key = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            c.step,
            c.sep,
            c.enc.disguised(),
            c.kind,
            c.loc
        );
        if !filt.is_empty() && key.contains(&filt) {
            println!("{s:4.1} {p}");
        }
        *by.entry(key).or_default() += 1;
    }
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by_key(|a| std::cmp::Reverse(a.1));
    for (k, n) in v.iter().take(60) {
        println!("{n:5} {k}");
    }
}
