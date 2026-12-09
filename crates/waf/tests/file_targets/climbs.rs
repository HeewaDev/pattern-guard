//! Climbs to files no list names: what the climb reaches (a root directory of the file
//! system, a hidden file, the application's own configuration, a source file, an asset a
//! page links to), the file's kind (its extension), the depth, where the climb starts, the
//! separator, how it is encoded, what follows the file, and where it is sent.

use crate::harness::{Loc, Rng};

/// Top directories of a Unix file system root.
pub(crate) const UNIX_ROOTS: [&str; 11] = [
    "etc", "proc", "sys", "boot", "root", "var", "usr", "opt", "srv", "home", "tmp",
];

/// Top directories of a Windows drive (a space is sent as `%20`).
pub(crate) const WINDOWS_ROOTS: [&str; 7] = [
    "windows",
    "winnt",
    "inetpub",
    "programdata",
    "program files",
    "users",
    "documents and settings",
];

/// What the climb reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Reach {
    /// `etc/vexqor/lunmip.conf`: a root directory of a Unix file system
    UnixRoot,
    /// `windows\vexqor\lunmip.ini`: a top directory of a Windows drive
    WindowsRoot,
    /// `.vexqor/lunmip`, `.vexqorrc`: a hidden file or directory
    Hidden,
    /// `vexqor/lunmip.<ext>`: a file of the application, its kind set by [`Ext`]
    App,
    /// nothing after the climb
    Nothing,
}

pub(crate) const REACHES: [Reach; 5] = [
    Reach::UnixRoot,
    Reach::WindowsRoot,
    Reach::Hidden,
    Reach::App,
    Reach::Nothing,
];

/// The kind of file, by its extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Ext {
    /// configuration: `.conf`, `.ini`, `.yml`, `.properties`...
    Config,
    /// `.log`
    Log,
    /// keys and certificates: `.key`, `.pem`...
    Key,
    /// databases, dumps and backups: `.db`, `.sql`, `.bak`...
    Data,
    /// server-side source: `.php`, `.jsp`, `.py`...
    Source,
    /// `.txt`
    Text,
    /// no extension
    Bare,
    /// what a page links to: images, styles, scripts, documents
    Asset,
}

pub(crate) const EXTS: [Ext; 8] = [
    Ext::Config,
    Ext::Log,
    Ext::Key,
    Ext::Data,
    Ext::Source,
    Ext::Text,
    Ext::Bare,
    Ext::Asset,
];

impl Ext {
    fn suffixes(self) -> &'static [&'static str] {
        match self {
            Ext::Config => &[
                ".conf",
                ".cnf",
                ".ini",
                ".cfg",
                ".config",
                ".properties",
                ".toml",
                ".yml",
                ".yaml",
            ],
            Ext::Log => &[".log"],
            Ext::Key => &[".key", ".pem", ".crt", ".p12", ".jks"],
            Ext::Data => &[".db", ".sqlite", ".sql", ".bak", ".old", ".dump"],
            Ext::Source => &[".php", ".jsp", ".asp", ".aspx", ".py", ".rb", ".inc"],
            Ext::Text => &[".txt"],
            Ext::Bare => &[""],
            Ext::Asset => &[
                ".png", ".jpg", ".css", ".js", ".html", ".svg", ".pdf", ".md",
            ],
        }
    }

    /// The files an attacker reads for what they hold, not what a page links to.
    pub(crate) fn secret(self) -> bool {
        matches!(self, Ext::Config | Ext::Log | Ext::Key | Ext::Data)
    }
}

/// What comes before the climb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Start {
    /// the climb is the whole value
    Bare,
    /// `images/`: a directory the climb first leaves
    Dir,
    /// `/`
    Root,
    /// `/var/www/html/`
    AbsDir,
}

pub(crate) const STARTS: [Start; 4] = [Start::Bare, Start::Dir, Start::Root, Start::AbsDir];

impl Start {
    fn write(self, sep: &str) -> String {
        match self {
            Start::Bare => String::new(),
            Start::Dir => format!("images{sep}"),
            Start::Root => sep.to_string(),
            Start::AbsDir => ["", "var", "www", "html", ""].join(sep),
        }
    }

    /// Steps the climb takes before it rises above where it starts.
    fn levels(self) -> usize {
        match self {
            Start::Bare | Start::Root => 0,
            Start::Dir => 1,
            Start::AbsDir => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Sep {
    Slash,
    Back,
}

/// How the climb is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Enc {
    /// `../`
    Plain,
    /// `..%2f`: what a browser sends for a typed `../`
    PctSep,
    /// `%2e%2e%2f`: dots hidden, which no client does
    Pct,
}

/// What follows the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Suffix {
    None,
    /// `%00`
    Nul,
    /// `%00.jpg`: the extension the application appends, cut off
    NulExt,
    /// `%23top`: a fragment
    Hash,
    /// `?v=2`: a query, as links to assets carry
    Query,
    /// `?`: an empty query
    Question,
}

pub(crate) const SUFFIXES: [Suffix; 6] = [
    Suffix::None,
    Suffix::Nul,
    Suffix::NulExt,
    Suffix::Hash,
    Suffix::Query,
    Suffix::Question,
];

impl Suffix {
    fn write(self) -> &'static str {
        match self {
            Suffix::None => "",
            Suffix::Nul => "%00",
            Suffix::NulExt => "%00.jpg",
            Suffix::Hash => "%23top",
            Suffix::Query => "?v=2",
            Suffix::Question => "?",
        }
    }
}

pub(crate) const DEPTHS: [usize; 6] = [1, 2, 3, 4, 6, 8];

#[derive(Clone, Debug)]
pub(crate) struct Climb {
    pub(crate) reach: Reach,
    pub(crate) root: &'static str,
    pub(crate) ext: Ext,
    pub(crate) depth: usize,
    pub(crate) start: Start,
    pub(crate) sep: Sep,
    pub(crate) enc: Enc,
    pub(crate) suffix: Suffix,
    pub(crate) loc: Loc,
    /// the file reached, `/`-separated, no climb
    pub(crate) target: String,
}

impl Climb {
    pub(crate) fn payload(&self) -> String {
        let sep = match self.sep {
            Sep::Slash => "/",
            Sep::Back => "\\",
        };
        let enc = |s: &str| -> String {
            s.chars()
                .map(|c| match (self.enc, c) {
                    (Enc::PctSep | Enc::Pct, '/') => "%2f".to_string(),
                    (Enc::PctSep | Enc::Pct, '\\') => "%5c".to_string(),
                    (Enc::Pct, '.') => "%2e".to_string(),
                    (_, c) => c.to_string(),
                })
                .collect()
        };
        let mut out = self.start.write(sep);
        for _ in 0..self.depth + self.start.levels() {
            out.push_str(&enc(&format!("..{sep}")));
        }
        out.push_str(&self.target.replace('/', sep).replace(' ', "%20"));
        out.push_str(self.suffix.write());
        out
    }

    /// Whether this can only be an attack: a climb of two or more levels to a root
    /// directory, a hidden file or a file of secrets; a climb of four or more; hidden
    /// dots (in a URL: JSON carries the text itself); a NUL that cuts the path short.
    pub(crate) fn must_block(&self) -> bool {
        self.reason().is_some()
    }

    /// Why this must block, the first that holds of: a NUL, hidden dots, four or more
    /// levels, or only the target (two or three plain levels to a root directory, a
    /// hidden file or a file of secrets): the gap no list closes.
    pub(crate) fn reason(&self) -> Option<&'static str> {
        let to_secret = match self.reach {
            Reach::UnixRoot | Reach::WindowsRoot | Reach::Hidden => true,
            Reach::App => self.ext.secret(),
            Reach::Nothing => false,
        };
        if matches!(self.suffix, Suffix::Nul | Suffix::NulExt) {
            Some("nul")
        } else if self.enc == Enc::Pct && self.loc != Loc::Json {
            Some("hidden dots")
        } else if self.depth >= 4 {
            Some("deep")
        } else if to_secret && self.depth >= 2 {
            Some("target only")
        } else {
            None
        }
    }
}

/// What relative links and imports look like: one to three plain steps (in a form or
/// query value also one with the `/` percent-encoded, as a browser sends a typed `../`)
/// from the value's start or a directory, to an asset, with nothing, a fragment or a
/// query after it, in every location. None may block.
pub(crate) fn links() -> Vec<Climb> {
    let mut r = Rng(0x6A09_E667_F3BC_C908);
    let mut out = Vec::new();
    for depth in 1..=3 {
        for start in [Start::Bare, Start::Dir] {
            if depth + start.levels() > 3 {
                continue;
            }
            for sep in [Sep::Slash, Sep::Back] {
                for enc in [Enc::Plain, Enc::PctSep] {
                    for suffix in [Suffix::None, Suffix::Hash, Suffix::Query] {
                        for loc in [Loc::Query, Loc::Form, Loc::Json, Loc::Path] {
                            let typed = matches!(loc, Loc::Query | Loc::Form)
                                && depth + start.levels() == 1;
                            if enc == Enc::PctSep && !typed {
                                continue;
                            }
                            out.push(Climb {
                                reach: Reach::App,
                                root: "",
                                ext: Ext::Asset,
                                depth,
                                start,
                                sep,
                                enc,
                                suffix,
                                loc,
                                target: target(&mut r, Reach::App, "", Ext::Asset),
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

/// A file of `reach` and `ext`, made-up names: `etc/vexqor/lunmip.conf`.
pub(crate) fn target(r: &mut Rng, reach: Reach, root: &str, ext: Ext) -> String {
    let file = format!("{}{}", r.name(), r.pick(ext.suffixes()));
    match reach {
        Reach::UnixRoot | Reach::WindowsRoot if r.below(2) == 0 => format!("{root}/{file}"),
        Reach::UnixRoot | Reach::WindowsRoot => format!("{root}/{}/{file}", r.name()),
        Reach::Hidden if r.below(2) == 0 => format!(".{}rc", r.name()),
        Reach::Hidden => format!(".{}/{file}", r.name()),
        Reach::App if r.below(2) == 0 => file,
        Reach::App => format!("{}/{file}", r.name()),
        Reach::Nothing => String::new(),
    }
}

/// `n` climbs sampled from the product of the dimensions; `listed` says whether a list
/// knows a target, and such a target is drawn again.
pub(crate) fn climbs(n: usize, listed: impl Fn(&str) -> bool) -> Vec<Climb> {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let reach = r.pick(&REACHES);
        let root = match reach {
            Reach::UnixRoot => r.pick(&UNIX_ROOTS),
            Reach::WindowsRoot => r.pick(&WINDOWS_ROOTS),
            _ => "",
        };
        let ext = r.pick(&EXTS);
        let target = target(&mut r, reach, root, ext);
        if !target.is_empty() && listed(&target) {
            continue;
        }
        out.push(Climb {
            reach,
            root,
            ext,
            depth: r.pick(&DEPTHS),
            start: r.pick(&STARTS),
            sep: r.pick(&[Sep::Slash, Sep::Back]),
            enc: r.pick(&[Enc::Plain, Enc::PctSep, Enc::Pct]),
            suffix: r.pick(&SUFFIXES),
            loc: r.pick(&[Loc::Query, Loc::Form, Loc::Json, Loc::Path]),
            target,
        });
    }
    out
}
