//! What makes a path segment or a parameter name a value rather than a name, and the
//! per-parent collapsing of literal path segments.
//!
//! A route template must never carry a value: a share token, a username or a slug in a
//! path, a map key in a JSON body. Values that look generated (`V1StGXR8_Z5jdHi6B-myT`,
//! `aB3dE5fG7hI9`) are recognised by their shape ([`generated`]); values that look like
//! words (`alice`, `how-to-cook-rice`) are recognised by their number: once one parent
//! (`/users`) has had [`MAX_CHILDREN`] distinct literal children, further new ones become
//! `{param}` ([`Collapse`]).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;

use lru::LruCache;

/// Distinct literal children a parent keeps before new ones become `{param}`.
pub const MAX_CHILDREN: usize = 64;
/// The same for the root (`/about`, `/favicon-32x32.png`, `/api`, …): top-level segments
/// are rarely values, and a site has many, so a route family deployed later (`/graphql`,
/// `/api/v2`) keeps its name.
pub const MAX_ROOT_CHILDREN: usize = 256;
/// Parents whose children are tracked (least recently used ones are forgotten).
pub const MAX_PARENTS: usize = 4096;
/// Segments of a template that are tracked; deeper ones pass as they are, so one long path
/// can't push every other parent out.
pub const MAX_DEPTH: usize = 16;

/// The placeholder of a collapsed segment.
pub const PARAM: &str = "{param}";

/// Whether a template segment is one whole placeholder.
pub fn is_placeholder(seg: &str) -> bool {
    matches!(
        seg,
        "{n}" | "{uuid}" | "{hex}" | "{token}" | "{email}" | "{param}"
    )
}

/// An API version segment (`v1`, `V2`, `v10`): kept, never collapsed.
pub fn is_version(s: &str) -> bool {
    (2..=4).contains(&s.len())
        && s.starts_with(['v', 'V'])
        && s[1..].bytes().all(|b| b.is_ascii_digit())
}

/// Shannon entropy in bits per byte.
pub(crate) fn entropy(v: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in v.bytes() {
        counts[b as usize] += 1;
    }
    let n = v.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

/// A value that looks generated rather than named: 8–512 characters of letters, digits,
/// `_` and `-` (base64url, nanoid, ids of the `cus_NffrFeUfNV2Hib` kind) with letters and
/// digits mixed the way random strings mix them, either
///
/// - three or more runs of digits, with a letter–digit change at least every fourth
///   character (`aB3dE5fG7hI9`, `k3j5h2l9`, `V1StGXR8_Z5jdHi6B-myT`), or
/// - 16 characters or more of upper case, lower case and digits, ≥ 3.5 bits of entropy per
///   character, and at least two capitals not followed by a lower-case letter (so
///   `MyApp2024ReleaseNotes`, whose capitals each start a word, is a name).
///
/// Names with digits stay names: `v1beta1`, `oauth2callback`, `sha256sum`, `x86_64-v3`,
/// `chapter1-section2-part3`, `page2of10`.
pub fn generated(s: &str) -> bool {
    let b = s.as_bytes();
    if !(8..=512).contains(&b.len())
        || !b
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return false;
    }
    let digits = b.iter().filter(|c| c.is_ascii_digit()).count();
    let letters = b.iter().filter(|c| c.is_ascii_alphabetic()).count();
    if digits == 0 || letters == 0 {
        return false;
    }
    let mut digit_runs = 0;
    let mut changes = 0;
    let mut irregular_capitals = 0;
    for (i, &c) in b.iter().enumerate() {
        let next = b.get(i + 1).copied();
        if c.is_ascii_digit() && !b.get(i.wrapping_sub(1)).is_some_and(u8::is_ascii_digit) {
            digit_runs += 1;
        }
        if let Some(n) = next {
            if (c.is_ascii_digit() && n.is_ascii_alphabetic())
                || (c.is_ascii_alphabetic() && n.is_ascii_digit())
            {
                changes += 1;
            }
            if c.is_ascii_uppercase() && !n.is_ascii_lowercase() {
                irregular_capitals += 1;
            }
        }
    }
    let mixed = digit_runs >= 3 && changes * 4 >= b.len();
    let random = b.len() >= 16
        && b.iter().any(u8::is_ascii_uppercase)
        && b.iter().any(u8::is_ascii_lowercase)
        && irregular_capitals >= 2
        && entropy(s) >= 3.5;
    mixed || random
}

/// Letter prefixes of technical names with a number (`sha256`, `rfc3339`, `x509`,
/// `int128`, `p999`, `http404`): not ids.
const TECHNICAL: &[&str] = &[
    "aes", "argon", "base", "cp", "crc", "e", "ean", "ed", "float", "h", "http", "int", "ipv",
    "isbn", "iso", "mp", "p", "pbkdf", "rfc", "rsa", "secp", "sha", "tls", "ucs", "uint", "utf",
    "vp", "win", "x",
];

/// A short generated value that [`generated`] lets through: 8–15 letters and digits, upper
/// and lower case both, changing class (upper, lower, digit) at least every other
/// character, the way random base62 does (`9DbyByTvJ0`, `kHgTqWxZ`). Words in camel case
/// change class once per word (`getUserProfile`, `pageSize`, `iPhone15`); a name that
/// changes as often (`iPhone15ProMax`) is taken for a value, which costs a route its name,
/// never a value its secrecy.
pub fn short_token(s: &str) -> bool {
    let b = s.as_bytes();
    if !(8..=15).contains(&b.len())
        || !b.iter().all(u8::is_ascii_alphanumeric)
        || !b.iter().any(u8::is_ascii_uppercase)
        || !b.iter().any(u8::is_ascii_lowercase)
    {
        return false;
    }
    let class = |c: u8| (c.is_ascii_uppercase(), c.is_ascii_digit());
    let changes = b.windows(2).filter(|w| class(w[0]) != class(w[1])).count();
    changes * 2 >= b.len() - 1
}

/// A short id used as a name: one to five letters and then three or more digits (`abc123`,
/// `u10042`), unless the letters are a technical prefix (`sha`, `rfc`, `iso`, `x`, …).
pub fn short_id(s: &str) -> bool {
    let letters = s.bytes().take_while(u8::is_ascii_alphabetic).count();
    let rest = &s[letters..];
    (1..=5).contains(&letters)
        && rest.len() >= 3
        && rest.bytes().all(|b| b.is_ascii_digit())
        && !TECHNICAL.contains(&s[..letters].to_ascii_lowercase().as_str())
}

/// The literal children of one parent.
#[derive(Default)]
struct Children {
    /// Hashes of the first `MAX_CHILDREN` distinct children; they keep their names.
    kept: Vec<u64>,
    /// More children were seen: new ones become `{param}`.
    full: bool,
}

fn hash<T: Hash + ?Sized>(seed: u64, v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    seed.hash(&mut h);
    v.hash(&mut h);
    h.finish()
}

/// Per-parent cardinality of literal path segments (a parent is the template up to the
/// segment, `/users`), learned from **confirmed** routes only. Once a parent has had
/// [`MAX_CHILDREN`] distinct literal children in confirmed routes, other children of it
/// become `{param}`, so popular usernames, slugs and file names make one route, not
/// thousands. The children seen before keep their names. Bounded: [`MAX_PARENTS`] parents
/// (least recently used forgotten), [`MAX_CHILDREN`] hashes each, [`MAX_DEPTH`] segments.
///
/// Confirmation needs evidence from several clients (see `inventory`), so a scanner's
/// probes, which stay on probation, can't collapse anything, and a real route seen before
/// a parent filled keeps its name. The confirmed routes restored at startup teach it again.
pub struct Collapse {
    parents: LruCache<u64, Children>,
}

impl Default for Collapse {
    fn default() -> Self {
        Self {
            parents: LruCache::new(NonZeroUsize::new(MAX_PARENTS).expect("non-zero")),
        }
    }
}

/// A segment the collapser tracks: within [`MAX_DEPTH`], not empty, not a placeholder or a
/// version.
fn tracked(i: usize, seg: &str) -> bool {
    i <= MAX_DEPTH && !seg.is_empty() && !is_placeholder(seg) && !is_version(seg)
}

/// Children kept by the parent of segment `i` (1 is the first segment after the root).
fn limit(i: usize) -> usize {
    if i == 1 {
        MAX_ROOT_CHILDREN
    } else {
        MAX_CHILDREN
    }
}

impl Collapse {
    /// `template` with the literal segments its parents no longer keep as `{param}`.
    pub fn apply(&mut self, template: &str) -> String {
        let mut out = String::with_capacity(template.len());
        let mut parent = 0u64;
        for (i, seg) in template.split('/').enumerate() {
            if i > 0 {
                out.push('/');
            }
            let mut shown = seg;
            if tracked(i, seg) {
                if let Some(c) = self.parents.get_mut(&parent) {
                    if c.full && !c.kept.contains(&hash(0, seg)) {
                        shown = PARAM;
                    }
                }
            }
            out.push_str(shown);
            parent = hash(parent, shown);
        }
        out
    }

    /// Learns the shape of a confirmed template: its literal segments are children of their
    /// parents (the first [`MAX_CHILDREN`] are kept, one more fills the parent), and a
    /// `{param}` marks its parent as full.
    pub fn remember(&mut self, template: &str) {
        let mut parent = 0u64;
        for (i, seg) in template.split('/').enumerate().take(MAX_DEPTH + 1) {
            if seg == PARAM || tracked(i, seg) {
                if !self.parents.contains(&parent) {
                    self.parents.push(parent, Children::default());
                }
                let c = self.parents.get_mut(&parent).expect("just added");
                if seg == PARAM {
                    c.full = true;
                } else {
                    let child = hash(0, seg);
                    if c.kept.contains(&child) {
                    } else if c.kept.len() < limit(i) {
                        c.kept.push(child);
                    } else {
                        c.full = true;
                    }
                }
            }
            parent = hash(parent, seg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_values_and_names() {
        for v in [
            "V1StGXR8_Z5jdHi6B-myT",
            "aB3dE5fG7hI9",
            "k3j5h2l9m8n7b6v4",
            "a1b2c3d4",
            "abc123XYZ789def456",
            "cus_NffrFeUfNV2Hib",
            "Uakgb_J5m9g-0JDMbcJqLJ",
            "dGhpcyBpcyBhIGxvbmcgYmFzZTY0IGlk",
            "ckx7d1z0a0000qwe1234abcd",
        ] {
            assert!(generated(v), "{v}");
        }
        for v in [
            "v1beta1",
            "oauth2callback",
            "sha256sum",
            "x86_64-v3",
            "chapter1-section2-part3",
            "page2of10",
            "iPhone15ProMax",
            "MyApp2024ReleaseNotes",
            "getUserProfileSettings",
            "address_line2",
            "how-to-cook-rice",
            "2024-01-31",
            "12345678",
            "report.2024.pdf",
            "a1b2c3",
        ] {
            assert!(!generated(v), "{v}");
        }
    }

    #[test]
    fn short_tokens() {
        for v in ["9DbyByTvJ0", "kHgTqWxZ", "aZ3kQ9pLmX2", "Qw8ErT5yUi1oP"] {
            assert!(short_token(v), "{v}");
        }
        for v in [
            "getUserProfile",
            "pageSize",
            "firstName",
            "myHTTPClient",
            "Settings",
            "README",
            "v1beta1",
            "abcdefgh",
            "a1b2c3",
            "x-api-key",
            "userId42",
        ] {
            assert!(!short_token(v), "{v}");
        }
        // random base62 of 8 to 12 characters: most are caught (measured: 74 % at 8,
        // more when longer; before this rule 5-20 %). The rest stay until their parent
        // collapses
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        for len in [8usize, 10, 12] {
            let mut caught = 0;
            for _ in 0..1000 {
                let t: String = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        alphabet[(x % 62) as usize] as char
                    })
                    .collect();
                caught += usize::from(short_token(&t) || generated(&t));
            }
            assert!(caught >= 700, "{len}: {caught}/1000");
        }
    }

    #[test]
    fn the_root_keeps_more_children() {
        let mut c = Collapse::default();
        for i in 0..MAX_ROOT_CHILDREN {
            c.remember(&format!("/page-{}", "x".repeat(i + 1)));
        }
        assert_eq!(c.apply("/graphql"), "/graphql", "room is left at the root");
        c.remember("/one-too-many");
        assert_eq!(c.apply("/graphql"), "/{param}");
        assert_eq!(c.apply("/page-x"), "/page-x");
    }

    #[test]
    fn short_ids() {
        for v in ["abc123", "u10042", "ID9876", "item001"] {
            assert!(short_id(v), "{v}");
        }
        for v in [
            "sha256",
            "rfc3339",
            "iso8601",
            "x509",
            "int128",
            "p999",
            "http404",
            "sku2",
            "line2",
            "abc",
            "123",
            "abc123x",
            "longprefix123",
        ] {
            assert!(!short_id(v), "{v}");
        }
    }

    #[test]
    fn many_children_collapse_and_the_first_ones_keep_their_names() {
        let mut c = Collapse::default();
        c.remember("/users/me/orders");
        for i in 0..MAX_CHILDREN - 1 {
            let t = format!("/users/user-{}", "x".repeat(i + 1));
            c.remember(&t);
            assert_eq!(c.apply(&t), t, "{i}");
        }
        // room is left: a new child keeps its name
        assert_eq!(c.apply("/users/zed/orders"), "/users/zed/orders");
        // one more fills the parent: new children become `{param}`, kept ones stay
        c.remember("/users/one-too-many");
        assert_eq!(c.apply("/users/zed/orders"), "/users/{param}/orders");
        assert_eq!(c.apply("/users/me/orders"), "/users/me/orders");
        assert_eq!(c.apply("/users/me/x"), "/users/me/x");
        // placeholders and versions are never children
        assert_eq!(c.apply("/users/{n}"), "/users/{n}");
        assert_eq!(c.apply("/users/v2"), "/users/v2");
        // applying teaches nothing
        let mut c = Collapse::default();
        for i in 0..(MAX_CHILDREN * 2) {
            c.apply(&format!("/p/{i}x"));
        }
        assert_eq!(c.apply("/p/new"), "/p/new");
        assert!(c.parents.is_empty());
    }

    #[test]
    fn restored_templates_keep_their_shape() {
        let mut c = Collapse::default();
        c.remember("/users/{param}/orders");
        c.remember("/users/me");
        assert_eq!(c.apply("/users/bob/orders"), "/users/{param}/orders");
        assert_eq!(c.apply("/users/me"), "/users/me");
        assert_eq!(c.apply("/other/x"), "/other/x");
    }

    #[test]
    fn tracking_is_bounded() {
        let mut c = Collapse::default();
        for i in 0..(MAX_PARENTS * 2) {
            c.remember(&format!("/p{}/q{}/r", i / 64 % 64, i % 64));
        }
        assert_eq!(
            c.parents.len(),
            MAX_PARENTS,
            "least recently used parents forgotten"
        );
        assert!(
            c.parents
                .iter()
                .all(|(_, ch)| ch.kept.len() <= MAX_CHILDREN)
        );
        // one deep path tracks at most MAX_DEPTH parents
        let mut c = Collapse::default();
        let deep = "/a".repeat(1000);
        c.remember(&deep);
        assert_eq!(c.apply(&deep), deep);
        assert!(c.parents.len() <= MAX_DEPTH);
    }
}
