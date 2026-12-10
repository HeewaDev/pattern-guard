//! Random text (bot-manager sensor strings, random tokens in cookies, binary bodies read
//! as text) is not SQL injection, and SQL or shell injection inside random text still is.
//! Every value here is made up: a header of numbers and a base64 run, then printable
//! noise, in places full of `"`.

use crate::indicators::AttackClass::{CommandInjection, SqlInjection};
use crate::inspect::Inspector;

/// A fixed-seed generator: every run scores the same values.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    /// `len` printable characters; with `quote`, every fourth or so a `"`; without
    /// quotes of the kind `skip` (the noise before an injection that is the first quote
    /// of its kind)
    fn noise(&mut self, len: usize, quoted: bool, skip: Option<char>) -> String {
        let mut s = String::new();
        while s.len() < len {
            let c = if quoted && self.below(4) == 0 {
                '"'
            } else {
                (b' ' + self.below(95) as u8) as char
            };
            if Some(c) != skip {
                s.push(c);
            }
        }
        s
    }

    fn base64(&mut self, n: usize) -> String {
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        (0..n).map(|_| B64[self.below(64)] as char).collect()
    }

    /// A sensor string: numbers separated by `;` and `,`, a base64 run, then noise.
    fn sensor(&mut self, quoted: bool, skip: Option<char>) -> String {
        let head = format!(
            "3;0;1;0;{};{}=;{},{},0,0,{},{};",
            4_000_000 + self.below(999_999),
            self.base64(43),
            self.below(200),
            self.below(200),
            self.below(40),
            self.below(1200)
        );
        let len = 800 + self.below(2500);
        head + &self.noise(len, quoted, skip)
    }
}

fn sql_score(w: &Inspector, loc: &str, v: &str) -> f64 {
    w.inspect_value(loc, v, false)
        .filter(|f| f.class == SqlInjection)
        .map_or(0.0, |f| f.score)
}

/// Sensor strings of both kinds and random cookie tokens: their quotes are followed by
/// comments, operators and brackets by chance, never by SQL.
#[test]
fn random_text_is_no_sql_injection() {
    let w = Inspector::new();
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let mut blocked = Vec::new();
    for i in 0..600 {
        let (loc, v) = match i % 3 {
            0 => ("json.sensor_data", r.sensor(false, None)),
            1 => ("json.sensor_data", r.sensor(true, None)),
            _ => {
                let len = 300 + r.below(1500);
                ("cookie:token", r.noise(len, false, None))
            }
        };
        let s = sql_score(&w, loc, &v);
        if s >= 7.0 {
            blocked.push(format!("{s} {:?}", w.inspect_value(loc, &v, false)));
        }
    }
    // Now and then random text spells what SQL does: the string before a first quote
    // holds four kinds of symbol or fewer, as a login does (`x{'#`, as `admin'#`; a
    // sensor header of `;`, `=`, `,` and one character of noise before a `"`), an
    // operator, a word and a comment follow a first quote (`"*abc#`, as `'|email--`), or
    // `"or<` stands as `' or x=`. 11 of these 600 (56 when every quote counted; 9 when a
    // value had to be shorter than 32 characters with three kinds of symbol, which let a
    // bypass after a long login through).
    assert!(
        blocked.len() <= 11,
        "{} blocked: {blocked:#?}",
        blocked.len()
    );
}

/// Injections inside random text: before it, after it, or in the middle, where the
/// injection's quote is the first of its kind (the one that closes the query's string).
/// Injections that carry SQL's words also block after quotes of the same kind.
#[test]
fn injections_in_random_text_still_block() {
    let w = Inspector::new();
    let mut r = Rng(0xD1B5_4A32_D192_ED03);
    let first_quote = [
        "' or 1=1--",
        "'/**/or/**/1=1--",
        "\"||1=1--",
        "';exec xp_cmdshell 'dir'--",
        "' union select null,version()--",
        "' and sleep(5)#",
        "'|email-- ",
        "x' or name like '%",
    ];
    let words = [
        "' or 1=1--",
        "'/**/or/**/1=1--",
        "';exec xp_cmdshell 'dir'--",
        "' union select null,version()--",
        "\" or \"a\"=\"a",
    ];
    for quoted in [false, true] {
        for p in first_quote {
            let q = p.chars().find(|c| matches!(c, '\'' | '"'));
            for v in [
                format!("{p}{}", r.noise(600, quoted, None)),
                format!("{}{p}", r.sensor(quoted, q)),
                format!("{}{p}{}", r.sensor(quoted, q), r.noise(600, quoted, None)),
            ] {
                let s = sql_score(&w, "json.sensor_data", &v);
                assert!(s >= 7.0, "{p} ({quoted}): {s} {v:?}");
            }
        }
        for p in words {
            let v = format!(
                "{}{p}{}",
                r.sensor(quoted, None),
                r.noise(600, quoted, None)
            );
            let s = sql_score(&w, "json.sensor_data", &v);
            assert!(s >= 7.0, "{p} ({quoted}): {s} {v:?}");
        }
    }
    // a comment after a value ends the query, whatever follows it: a name, a long
    // address, one with four kinds of symbol
    for p in [
        "admin'-- ",
        "admin'#",
        "admin\")#",
        "user@example.com'-- ",
        "firstname.lastname@companyname.com'-- ",
        "first.last-name+tag@example.com'#",
    ] {
        let v = format!("{p}{}", r.noise(1500, false, None));
        assert!(sql_score(&w, "cookie:user", &v) >= 7.0, "{v:?}");
    }
    // command substitution inside random text
    let v = format!(
        "{}$(id){}",
        r.sensor(false, None),
        r.noise(600, false, None)
    );
    let f = w.inspect_value("json.sensor_data", &v, false);
    assert!(
        f.as_ref()
            .is_some_and(|f| f.class == CommandInjection && f.score >= 7.0),
        "{f:?}"
    );
}
