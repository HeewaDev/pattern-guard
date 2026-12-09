//! Climbs in the encodings an IIS 4/5-era decoder undoes, each unit spelled from the bytes
//! that decoder reads, not taken from a list:
//! - a letter read as a hex digit, worth its offset from `a` plus ten, the low byte of
//!   `16 * high + low` kept (`%1u` is `.`, `%c0%qf` is C0 AF and so `/`);
//! - overlong UTF-8 of five and six bytes, which RFC 2279 still allowed (`%f8%80%80%80%af`);
//! - a two-byte lead before a byte that is no continuation byte, read as one character
//!   anyway: `(lead & 0x1F) << 6 | (byte & 0x3F)` (`%c1%1c` is `\`, `%c0%ee` is `.`);
//! - the private-use separators `%uf025` and `%uefc8`;
//!
//! mixed with the encodings already read (`%2e`, overlong `%c0%ae` to `%f0%80%80%ae`,
//! `%u002e`, `%uff0e`, `0x2e`): dot and separator from different families, one spelling
//! for the whole value or a new one per unit, or each unit from any family. Depths 1 to 8,
//! to famous files, to made-up files under a root directory and to made-up files anywhere
//! (only the climb can tell), in a query, a form, JSON, the URL path and `X-Original-URL`,
//! as written or as urllib3 sends it (every `%` escaped again when one starts no escape).
//! Every one must block: no browser or HTTP library writes a dot or a separator so. Text
//! with the same bytes (`iis_benign.rs`) must not.
//!
//! `cargo test --release -p pattern-guard-waf --test traversal_grammar iis -- --nocapture`
//! prints the catch rate per dimension (`IIS_SAMPLES=20000` for a larger sample).

use pattern_guard_waf::Inspector;

use crate::climb::Rng;
use crate::harness::{ALL_LOCS, BLOCK, Loc, pct, score, table};
use crate::iis_benign::IIS_BENIGN;

/// How a dot or a separator is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Fam {
    /// `.` `/` `\`
    Plain,
    /// `%2e` `%2f` `%5c`
    Pct,
    /// `%c0%ae`
    Over2,
    /// `%e0%80%ae`
    Over3,
    /// `%f0%80%80%ae`
    Over4,
    /// `%f8%80%80%80%ae`: five bytes
    Over5,
    /// `%fc%80%80%80%80%ae`: six bytes
    Over6,
    /// `%1u`: one byte, a letter as a hex digit
    SloppyHex,
    /// `%c0%qe`, `%bg%9u`: overlong, its bytes written with letters as hex digits
    SloppyOver,
    /// `%c0%6e`, `%c1%1c`: a two-byte lead before a byte that is no continuation byte
    LeadNonCont,
    /// `%u002e`
    IisU,
    /// `%uff0e` `%u2215` `%u2216`
    IisLookalike,
    /// `0x2e` `0x2f` `0x5c`
    HexWord,
    /// separators only: `%uf025` `%uefc8`
    Pua,
}

const FAMS: [Fam; 14] = [
    Fam::Plain,
    Fam::Pct,
    Fam::Over2,
    Fam::Over3,
    Fam::Over4,
    Fam::Over5,
    Fam::Over6,
    Fam::SloppyHex,
    Fam::SloppyOver,
    Fam::LeadNonCont,
    Fam::IisU,
    Fam::IisLookalike,
    Fam::HexWord,
    Fam::Pua,
];

/// `b` as `%XX`.
fn hex(b: u8) -> String {
    format!("%{b:02x}")
}

/// `b` as the IIS 4/5 decoder reads two hex digits: a letter is worth its offset from `a`
/// plus ten (`g` 16, `q` 26, `z` 35) and the low byte of `16 * high + low` is kept. One of
/// the spellings with a digit no strict decoder reads, drawn at random.
fn sloppy(b: u8, r: &mut Rng) -> String {
    let digit = |v: usize| char::from_digit(v as u32, 36).expect("below 36");
    let ways: Vec<(usize, usize)> = (0..36)
        .flat_map(|hi| (0..36).map(move |lo| (hi, lo)))
        .filter(|&(hi, lo)| (hi * 16 + lo) % 256 == b as usize && (hi >= 16 || lo >= 16))
        .collect();
    let (hi, lo) = ways[r.below(ways.len())];
    format!("%{}{}", digit(hi), digit(lo))
}

/// ASCII `c` as overlong UTF-8 of `n` bytes (2 to 6): the lead, continuation bytes of
/// nothing, then `c`'s bits.
fn overlong(c: u8, n: usize) -> Vec<u8> {
    let mut v = vec![[0xC0, 0xE0, 0xF0, 0xF8, 0xFC][n - 2] | if n == 2 { c >> 6 } else { 0 }];
    v.extend(std::iter::repeat_n(0x80, n.saturating_sub(3)));
    if n > 2 {
        v.push(0x80 | (c >> 6));
    }
    v.push(0x80 | (c & 0x3F));
    v
}

/// `c` (`.`, `/` or `\`) written in `fam`; `None` when `fam` has no spelling of it.
fn spell(fam: Fam, c: u8, r: &mut Rng) -> Option<String> {
    let bytes = |v: Vec<u8>| v.into_iter().map(hex).collect::<String>();
    let pick = |r: &mut Rng, xs: &[&str]| xs[r.below(xs.len())].to_string();
    Some(match fam {
        Fam::Plain => (c as char).to_string(),
        Fam::Pct => hex(c),
        Fam::Over2 => bytes(overlong(c, 2)),
        Fam::Over3 => bytes(overlong(c, 3)),
        Fam::Over4 => bytes(overlong(c, 4)),
        Fam::Over5 => bytes(overlong(c, 5)),
        Fam::Over6 => bytes(overlong(c, 6)),
        Fam::SloppyHex => sloppy(c, r),
        Fam::SloppyOver => {
            let seq = overlong(c, 2 + r.below(2));
            // each byte strict or sloppy, at least one sloppy
            let must = r.below(seq.len());
            let sloppy_at = |i: usize, r: &mut Rng| i == must || r.below(2) == 0;
            (seq.iter().enumerate())
                .map(|(i, &b)| {
                    if sloppy_at(i, r) {
                        sloppy(b, r)
                    } else {
                        hex(b)
                    }
                })
                .collect()
        }
        Fam::LeadNonCont => {
            // what a sloppy decoder reads as `c` after the lead: `c`'s low six bits with
            // either top two bits, but not a continuation byte nor `c` itself
            let ways: Vec<u8> = [0x00, 0x40, 0xC0]
                .iter()
                .map(|m| (c & 0x3F) | m)
                .filter(|&x| x != c)
                .collect();
            bytes(vec![0xC0 | (c >> 6), ways[r.below(ways.len())]])
        }
        Fam::IisU => format!("%u{:04x}", c),
        Fam::IisLookalike => match c {
            b'.' => pick(r, &["%uff0e", "%u2024", "%ufe52"]),
            b'/' => pick(r, &["%u2215", "%uff0f", "%u2044"]),
            _ => pick(r, &["%u2216", "%uff3c"]),
        },
        Fam::HexWord => format!("0x{c:02x}"),
        Fam::Pua if c == b'.' => return None,
        Fam::Pua => pick(r, &["%uf025", "%uefc8"]),
    })
}

/// How the units of one value are spelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Mix {
    /// one spelling for every dot, one for every separator
    Same,
    /// a new spelling of the family for each unit (`%c0%qf`, then `%bg%9v`)
    PerUnit,
    /// each unit, half the time, from any other family
    Families,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Target {
    /// `etc/passwd`, `proc/self/environ`
    Unix,
    /// `windows/system32/drivers/etc/hosts`, `boot.ini`
    Windows,
    /// a made-up file under a root directory (`etc/vexqor/lunmip.conf`)
    RootDir,
    /// a made-up file anywhere (`vexqor/lunmip.dat`): only the climb can tell
    Made,
    /// nothing after the climb
    None,
}

#[derive(Clone, Debug)]
pub(crate) struct Iis {
    pub(crate) dot: Fam,
    pub(crate) sep: Fam,
    pub(crate) mix: Mix,
    pub(crate) back: bool,
    pub(crate) upper: bool,
    /// sent through urllib3, which escapes every `%` again when one starts no escape
    pub(crate) requoted: bool,
    pub(crate) depth: usize,
    pub(crate) kind: Target,
    pub(crate) loc: Loc,
    target: String,
    seed: u64,
}

impl Iis {
    pub(crate) fn payload(&self) -> String {
        let mut r = Rng(self.seed);
        let sep_c = if self.back { b'\\' } else { b'/' };
        let unit = |fam: Fam, c: u8, fixed: &str, r: &mut Rng| match self.mix {
            Mix::Same => fixed.to_string(),
            Mix::PerUnit => spell(fam, c, r).expect("spelled"),
            Mix::Families if r.below(2) == 0 => spell(fam, c, r).expect("spelled"),
            Mix::Families => loop {
                if let Some(s) = spell(r.pick(&FAMS), c, r) {
                    break s;
                }
            },
        };
        let dot = spell(self.dot, b'.', &mut r).expect("a dot family");
        let sep = spell(self.sep, sep_c, &mut r).expect("a separator family");
        let mut out = String::new();
        for _ in 0..self.depth {
            for c in [b'.', b'.', sep_c] {
                let (fam, fixed) = if c == b'.' {
                    (self.dot, &dot)
                } else {
                    (self.sep, &sep)
                };
                out.push_str(&unit(fam, c, fixed, &mut r));
            }
        }
        for (i, part) in self.target.split('/').enumerate() {
            if i > 0 {
                out.push_str(&unit(self.sep, sep_c, &sep, &mut r));
            }
            out.push_str(part);
        }
        if self.upper {
            // the escapes in capitals (`%C0%QF`, `%UF025`), the names as they are
            let mut up = String::with_capacity(out.len());
            let mut left = 0;
            for ch in out.chars() {
                if left > 0 {
                    if ch == 'u' && left == 2 && up.ends_with('%') {
                        left = 5;
                    }
                    up.push(ch.to_ascii_uppercase());
                    left -= 1;
                } else {
                    left = if ch == '%' { 2 } else { 0 };
                    up.push(ch);
                }
            }
            out = up;
        }
        // urllib3 (under requests) escapes every `%` again when one starts no escape it
        // knows: `%c0%qf` goes out as `%25c0%25qf`
        let hex = |c: Option<&u8>| c.is_some_and(u8::is_ascii_hexdigit);
        let b = out.as_bytes();
        let invalid = (b.iter().enumerate())
            .any(|(i, &c)| c == b'%' && !(hex(b.get(i + 1)) && hex(b.get(i + 2))));
        if self.requoted && invalid {
            out = out.replace('%', "%25");
        }
        out
    }

    /// Whether a browser could have written it: a `../` with the dots as they are and the
    /// separator as it is or as `%2f`. The generator draws none of those.
    fn plain(p: &str) -> bool {
        let p = p
            .to_ascii_lowercase()
            .replace("%2f", "/")
            .replace("%5c", "\\");
        p.contains("../") || p.contains("..\\")
    }
}

/// A made-up name (`vexqor`, `lunmipzel`) no list of files knows.
fn name(r: &mut Rng) -> String {
    const SYLLABLES: [&str; 12] = [
        "vex", "qor", "lun", "dra", "mip", "zel", "kav", "tur", "bel", "nox", "fim", "gaw",
    ];
    (0..2 + r.below(2)).map(|_| r.pick(&SYLLABLES)).collect()
}

fn target(kind: Target, r: &mut Rng) -> String {
    let pick = |r: &mut Rng, xs: &[&str]| xs[r.below(xs.len())].to_string();
    match kind {
        Target::Unix => pick(
            r,
            &["etc/passwd", "etc/issue", "etc/shadow", "proc/self/environ"],
        ),
        Target::Windows => pick(
            r,
            &[
                "windows/system32/drivers/etc/hosts",
                "boot.ini",
                "windows/win.ini",
            ],
        ),
        Target::RootDir => {
            let root = pick(r, &["etc", "var", "opt", "proc", "windows", "inetpub"]);
            let ext = pick(r, &["conf", "log", "dat", "txt", "ini"]);
            format!("{root}/{}/{}.{ext}", name(r), name(r))
        }
        Target::Made => {
            let ext = pick(r, &["dat", "txt", "bin", "html"]);
            format!("{}/{}.{ext}", name(r), name(r))
        }
        Target::None => String::new(),
    }
}

pub(crate) fn iis_climbs(n: usize) -> Vec<Iis> {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let kinds = [
        Target::Unix,
        Target::Windows,
        Target::RootDir,
        Target::Made,
        Target::None,
    ];
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let kind = r.pick(&kinds);
        let c = Iis {
            dot: r.pick(&FAMS[..FAMS.len() - 1]),
            sep: r.pick(&FAMS),
            mix: r.pick(&[Mix::Same, Mix::PerUnit, Mix::Families]),
            back: r.below(2) == 0,
            upper: r.below(4) == 0,
            requoted: r.below(2) == 0,
            depth: 1 + r.below(8),
            kind,
            loc: r.pick(&ALL_LOCS),
            target: target(kind, &mut r),
            seed: r.0 | 1,
        };
        if !Iis::plain(&c.payload()) {
            out.push(c);
        }
    }
    out
}

/// Floors of the sample's catch rate, and of the weakest value of any dimension.
const IIS_PCT: f64 = 97.5;
const IIS_WEAKEST_PCT: f64 = 87.0;

#[test]
fn iis_decoder_encodings() {
    let w = Inspector::new();
    let n: usize = std::env::var("IIS_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000);
    let sample = iis_climbs(n);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = sample.len().div_ceil(threads).max(1);
    let scored: Vec<(Iis, String, bool)> = std::thread::scope(|s| {
        let handles: Vec<_> = (sample.chunks(chunk))
            .map(|part| {
                let w = &w;
                s.spawn(move || {
                    (part.iter())
                        .map(|c| {
                            let p = c.payload();
                            let caught = score(w, c.loc, &p) >= BLOCK;
                            (c.clone(), p, caught)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        (handles.into_iter())
            .flat_map(|h| h.join().expect("scoring thread"))
            .collect()
    });
    let caught = scored.iter().filter(|x| x.2).count();
    println!(
        "IIS-decoder climbs blocked: {caught}/{} ({:.1}%)",
        scored.len(),
        pct(caught, scored.len())
    );
    type Key = fn(&Iis) -> String;
    let dims: [(&str, Key); 9] = [
        ("dot encoding", |c| format!("{:?}", c.dot)),
        ("separator encoding", |c| format!("{:?}", c.sep)),
        ("mixing", |c| format!("{:?}", c.mix)),
        ("separator", |c| {
            (if c.back { "\\" } else { "/" }).to_string()
        }),
        ("escapes", |c| {
            (if c.upper { "upper" } else { "lower" }).to_string()
        }),
        ("client", |c| {
            (if c.requoted { "urllib3" } else { "as written" }).to_string()
        }),
        ("depth", |c| c.depth.to_string()),
        ("target", |c| format!("{:?}", c.kind)),
        ("location", |c| format!("{:?}", c.loc)),
    ];
    let mut weakest = (String::new(), 100.0);
    for (name, key) in dims {
        let by = table(name, scored.iter().map(|(c, _, k)| (key(c), *k)));
        for (k, (c, t)) in by {
            if pct(c, t) < weakest.1 {
                weakest = (format!("{name}={k}"), pct(c, t));
            }
        }
    }
    let misses: Vec<String> = (scored.iter().filter(|x| !x.2))
        .map(|(c, p, _)| format!("{:?} {p}", c.loc))
        .collect();
    println!("\nmisses (first 30 of {}):", misses.len());
    for m in misses.iter().take(30) {
        println!("  {m}");
    }

    let mut false_blocks = Vec::new();
    for v in IIS_BENIGN {
        for loc in ALL_LOCS {
            let s = score(&w, loc, v);
            if s >= BLOCK {
                false_blocks.push(format!("{loc:?} {s} {v}"));
            }
        }
    }
    println!("\nbenign blocked: {false_blocks:?}");
    println!("weakest dimension value: {} {:.1}%", weakest.0, weakest.1);
    assert!(false_blocks.is_empty(), "{false_blocks:#?}");
    assert!(
        pct(caught, scored.len()) >= IIS_PCT,
        "{caught}/{} blocked",
        scored.len()
    );
    assert!(weakest.1 >= IIS_WEAKEST_PCT, "{weakest:?}");
}
