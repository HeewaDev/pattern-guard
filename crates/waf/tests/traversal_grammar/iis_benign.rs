//! What legitimate traffic carries with the bytes and characters of the IIS-decoder
//! encodings (`iis.rs`): Latin-1 text with the bytes C0, C1, F8 and FC (`À`, `Á`, `ø`,
//! `ü`) before letters, UTF-8 text with E0 and F0 leads, JavaScript `escape()` output
//! (`%u2019`, a Symbol-font character pasted from a word processor), a percent sign before
//! letters (`100%sure`, `%username%`), hex dumps, versions, ellipses and question marks.
//! None may block, in any location; written as a client puts them on the wire.

pub(crate) const IIS_BENIGN: &[&str] = &[
    // Latin-1 (ISO 8859-1, Windows-1252) text: `À` before `n` or `o`, `Á` before letters
    "%C0ngel%20Guimer%E0",
    "Pla%E7a%20de%20l%27%C0ngel",
    "fotos/%C0ngels/2024.jpg",
    "%C0%20la%20carte",
    "%C0o%20Vivo",
    "%C1LVAREZ%20GARC%CDA",
    "%C1ngel%2FMadrid",
    "%C1d%E1m%20%C9va",
    "K%F8benhavn",
    "S%F8ren%20Kierkegaard",
    "Bj%F8rn/Oslo/2024",
    "%DCbersicht%20%FCber%20M%FCnchen",
    "M%FCller%2C%20J%FCrgen",
    "Pr%F8ve%20%80%2010",
    // UTF-8 text with E0 and F0 leads, and the same letters in UTF-8
    "%E0%A4%A8%E0%A4%AE%E0%A4%B8%E0%A5%8D%E0%A4%A4%E0%A5%87",
    "%F0%9F%98%80%20ok",
    "%C3%80ngel%2F%C3%81lvarez",
    "K%C3%B8benhavn/%C3%BCbersicht",
    // JavaScript escape() output, Symbol-font characters from a word processor
    "%u201Cquoted%u201D%20%u2013%20text%u2026",
    "%E9t%E9%20%E0%20Paris/Lyon",
    "%uF0B7%20first%20item%20%uF0B7%20second",
    "Rabatt%2050%uF025",
    "50%uF025%20off",
    "%u00C0ngel%20%u00F8l",
    // a percent sign before letters: text, format strings, Windows variables
    "100%25sure",
    "50%25off%20everything",
    "printf(%22%25s/%25s%22)",
    "%25username%25%5CDocuments%5Creport.docx",
    "%25APPDATA%25%5CMicrosoft%5CWindows",
    "%25ProgramFiles%25/app/bin",
    "growth%3A%2012%25qoq",
    // hex dumps and byte lists
    "0x5c%200x2e%200x2f",
    "bytes%3D0x2e%2C0x2e%2C0x5c",
    "mask%200x5c0f%20shift%200x2e",
    "char%200x5c%20is%20a%20backslash",
    // versions, ellipses, question marks
    "1.0.0",
    "v2.3.4-beta.1",
    "release%201.0...2.0",
    "wait...%20what",
    "loading.../next",
    "what%3F%3F%20really%3F",
    "%3F%3F%3F",
    "a%3F/b%3F%3F/c",
    "why..%3F",
];
