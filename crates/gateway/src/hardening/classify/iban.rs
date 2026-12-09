//! IBANs: the country's length and the check digits (mod 97).

/// IBAN lengths by country (SWIFT IBAN registry).
pub(super) const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BG", 22),
    ("BH", 22),
    ("BR", 29),
    ("BY", 28),
    ("CH", 21),
    ("CR", 22),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DK", 18),
    ("DO", 28),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FO", 18),
    ("FR", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GR", 27),
    ("GT", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("LY", 25),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MK", 19),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("NL", 18),
    ("NO", 15),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("SA", 24),
    ("SC", 31),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("ST", 25),
    ("SV", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
];

/// An IBAN: a country's length, check digits, mod 97 = 1. Groups split by single spaces
/// are fine.
pub fn iban(v: &str) -> bool {
    if !(15..=42).contains(&v.len()) {
        return false;
    }
    let mut c: Vec<u8> = Vec::with_capacity(34);
    let mut after_space = true;
    for &b in v.as_bytes() {
        if b == b' ' {
            if after_space {
                return false;
            }
            after_space = true;
        } else if b.is_ascii_alphanumeric() {
            c.push(b.to_ascii_uppercase());
            after_space = false;
        } else {
            return false;
        }
    }
    if after_space || c.len() < 15 || !c[..2].iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    let country = [c[0], c[1]];
    let Some(&(_, len)) = IBAN_LENGTHS
        .iter()
        .find(|(k, _)| k.as_bytes() == country.as_slice())
    else {
        return false;
    };
    if c.len() != len || !c[2].is_ascii_digit() || !c[3].is_ascii_digit() {
        return false;
    }
    let mut r: u32 = 0;
    for &b in c[4..].iter().chain(&c[..4]) {
        r = if b.is_ascii_digit() {
            (r * 10 + u32::from(b - b'0')) % 97
        } else {
            (r * 100 + u32::from(b - b'A') + 10) % 97
        };
    }
    r == 1
}
