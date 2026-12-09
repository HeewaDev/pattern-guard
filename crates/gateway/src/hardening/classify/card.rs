//! Card numbers: written like one, Luhn, and a real scheme's prefix and length.

/// The digits of `v` when it is written like a card number: 13–19 digits, alone or in
/// groups split by single spaces or single hyphens (one kind). `true`: written in groups.
fn card_digits(v: &str) -> Option<(Vec<u8>, bool)> {
    let b = v.as_bytes();
    if !(13..=23).contains(&b.len()) {
        return None;
    }
    let mut digits = Vec::with_capacity(19);
    let mut sep: Option<u8> = None;
    let mut after_sep = true; // no leading separator
    for &c in b {
        if c.is_ascii_digit() {
            digits.push(c - b'0');
            after_sep = false;
        } else if matches!(c, b' ' | b'-') && !after_sep && sep.is_none_or(|s| s == c) {
            sep = Some(c);
            after_sep = true;
        } else {
            return None;
        }
    }
    if after_sep || !(13..=19).contains(&digits.len()) {
        return None;
    }
    Some((digits, sep.is_some()))
}

fn luhn(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = u32::from(x);
            match (i % 2, x * 2) {
                (0, _) => x,
                (_, y) if y > 9 => y - 9,
                (_, y) => y,
            }
        })
        .sum();
    sum % 10 == 0
}

/// Starts like a card of a real scheme, with a length that scheme issues: Visa,
/// Mastercard, American Express, Discover, JCB, Diners Club, UnionPay, Mir.
fn card_scheme(d: &[u8]) -> bool {
    let n = |k: usize| d[..k].iter().fold(0u32, |a, &x| a * 10 + u32::from(x));
    let len = d.len();
    let long = (16..=19).contains(&len);
    match d[0] {
        4 => matches!(len, 13 | 16 | 19),
        5 => (51..=55).contains(&n(2)) && len == 16,
        2 => {
            ((2221..=2720).contains(&n(4)) && len == 16) || ((2200..=2204).contains(&n(4)) && long)
        }
        3 => {
            (matches!(n(2), 34 | 37) && len == 15)
                || ((3528..=3589).contains(&n(4)) && long)
                || (((300..=305).contains(&n(3)) || matches!(n(2), 36 | 38 | 39))
                    && (14..=19).contains(&len))
        }
        6 => (n(4) == 6011 || (644..=649).contains(&n(3)) || matches!(n(2), 62 | 65)) && long,
        _ => false,
    }
}

/// A card number (Luhn and a real scheme): `Some(true)` when written in groups.
pub fn card(v: &str) -> Option<bool> {
    let (d, grouped) = card_digits(v)?;
    (luhn(&d) && card_scheme(&d)).then_some(grouped)
}
