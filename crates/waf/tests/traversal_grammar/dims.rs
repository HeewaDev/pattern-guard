//! The dimensions a variant is built from: how dots and separators are encoded, which
//! part is, the separator, the climb step, the start, the kind of target, the suffix
//! and the depth.

/// How the dots and separators are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Enc {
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

pub(crate) const ENCS: [Enc; 13] = [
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
    pub(crate) fn all(self, s: &str) -> String {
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
    pub(crate) fn disguised(self) -> bool {
        !matches!(self, Enc::Plain | Enc::PctSep)
    }
}

/// Which part is encoded: only the climb (tools often leave the target readable), or the
/// whole path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Scope {
    Climb,
    Whole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Sep {
    /// `/`
    Slash,
    /// `\` (Windows, and Java and PHP on Windows)
    Back,
    /// `/` and `\` alternating
    Mixed,
    /// `//` (`\\` with backslashes): a run of separators is one
    Doubled,
}

pub(crate) const SEPS: [Sep; 4] = [Sep::Slash, Sep::Back, Sep::Mixed, Sep::Doubled];

impl Sep {
    pub(crate) fn step(self, i: usize) -> &'static str {
        match self {
            Sep::Slash => "/",
            Sep::Back => "\\",
            Sep::Mixed if i % 2 == 0 => "/",
            Sep::Mixed => "\\",
            Sep::Doubled => "//",
        }
    }

    pub(crate) fn target(self) -> &'static str {
        match self {
            Sep::Back => "\\",
            _ => "/",
        }
    }
}

/// How one climb step is spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Step {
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

pub(crate) const STEPS: [Step; 5] = [
    Step::Std,
    Step::Strip4,
    Step::Strip3,
    Step::Tomcat,
    Step::DotPad,
];

impl Step {
    pub(crate) fn write(self, s: &str) -> String {
        match self {
            Step::Std => format!("..{s}"),
            Step::Strip4 => format!("....{s}{s}"),
            // the first separator single: `...//.//` is no climb once `../` is stripped
            Step::Strip3 => format!("...{}.{s}", &s[..1]),
            Step::Tomcat => format!("..;{s}"),
            Step::DotPad => format!(".{s}..{s}"),
        }
    }

    pub(crate) fn bypass(self) -> bool {
        matches!(self, Step::Strip4 | Step::Strip3 | Step::Tomcat)
    }
}

/// What comes before the climb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Start {
    /// the climb is the whole value
    Bare,
    /// `/../../`
    Root,
    /// `images/../../`: under the directory the application prepends
    Dir,
    /// `/var/www/html/../../`
    AbsDir,
}

pub(crate) const STARTS: [Start; 4] = [Start::Bare, Start::Root, Start::Dir, Start::AbsDir];

impl Start {
    pub(crate) fn write(self, s: &str) -> String {
        match self {
            Start::Bare => String::new(),
            Start::Root => s.to_string(),
            Start::Dir => format!("images{s}"),
            Start::AbsDir => ["", "var", "www", "html", ""].join(s),
        }
    }

    /// Steps the climb needs before it rises above where it starts: one to leave
    /// `images/`, three to leave `/var/www/html/`.
    pub(crate) fn levels(self) -> usize {
        match self {
            Start::Bare | Start::Root => 0,
            Start::Dir => 1,
            Start::AbsDir => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Unix,
    Windows,
    App,
    /// an ordinary file: only the climb can tell
    Plain,
    /// nothing after the climb
    None,
}

/// What follows the target: a cut before a forced extension, or a spelling the file
/// system ignores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Suffix {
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

pub(crate) const SUFFIXES: [Suffix; 8] = [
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
    pub(crate) fn write(self) -> &'static str {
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

pub(crate) const DEPTHS: [usize; 7] = [1, 2, 3, 4, 6, 8, 12];
