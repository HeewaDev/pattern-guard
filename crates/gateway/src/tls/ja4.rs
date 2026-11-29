//! JA4 TLS client fingerprints (FoxIO's JA4, BSD 3-Clause; not the JA4+ family) from the
//! raw ClientHello: `t13d1516h2_8daaf6152771_e5627efa2ab1`.
//!
//! - `t` (TCP), the TLS version (the highest of `supported_versions`, else the record's),
//!   `d` with an SNI (`i` without), the number of cipher suites and of extensions (GREASE
//!   values left out, at most 99), the first and last character of the first ALPN value
//!   (`00` without);
//! - the first 12 hex digits of SHA-256 of the cipher suites, sorted, as 4-digit hex
//!   joined by `,`;
//! - the first 12 hex digits of SHA-256 of the extensions, sorted, without SNI and ALPN,
//!   then `_` and the signature algorithms in their order.
//!
//! Browsers of one family and version share a fingerprint; a script or a headless tool
//! with another TLS stack does not, whatever User-Agent it sends.

use sha2::{Digest, Sha256};

/// What JA4 reads from a ClientHello.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub ciphers: Vec<u16>,
    /// Extension types in their order.
    pub extensions: Vec<u16>,
    pub sni: bool,
    /// The first ALPN protocol.
    pub alpn: Option<Vec<u8>>,
    pub supported_versions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
}

/// GREASE values (RFC 8701): `0x?a?a` with both bytes equal.
fn grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Parses a ClientHello handshake message's body (after the 4-byte handshake header).
pub fn parse(body: &[u8]) -> Option<ClientHello> {
    let mut h = ClientHello {
        legacy_version: u16_at(body, 0)?,
        ..ClientHello::default()
    };
    let mut i = 2 + 32; // version, random
    let sid = usize::from(*body.get(i)?);
    i += 1 + sid;
    let cs_len = usize::from(u16_at(body, i)?);
    i += 2;
    let cs = body.get(i..i + cs_len)?;
    h.ciphers = cs
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    i += cs_len;
    let comp = usize::from(*body.get(i)?);
    i += 1 + comp;
    let Some(ext_len) = u16_at(body, i) else {
        return Some(h); // no extensions (old clients)
    };
    i += 2;
    let exts = body.get(i..i + usize::from(ext_len))?;
    let mut j = 0;
    while j + 4 <= exts.len() {
        let ty = u16_at(exts, j)?;
        let len = usize::from(u16_at(exts, j + 2)?);
        let data = exts.get(j + 4..j + 4 + len)?;
        h.extensions.push(ty);
        match ty {
            0x0000 => h.sni = true,
            0x0010 => {
                // ALPN: list length (2), then length-prefixed protocol names
                if let Some(&n) = data.get(2) {
                    h.alpn = data.get(3..3 + usize::from(n)).map(<[u8]>::to_vec);
                }
            }
            0x002b => {
                // supported_versions: list length (1), then versions
                if let Some(&n) = data.first() {
                    let list = data.get(1..1 + usize::from(n)).unwrap_or(&[]);
                    h.supported_versions = list
                        .chunks_exact(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect();
                }
            }
            0x000d => {
                // signature_algorithms: list length (2), then algorithms
                let n = usize::from(u16_at(data, 0).unwrap_or(0));
                let list = data.get(2..2 + n).unwrap_or(&[]);
                h.signature_algorithms = list
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
            }
            _ => {}
        }
        j += 4 + len;
    }
    Some(h)
}

fn version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

fn hash12(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

fn hex_list(v: &[u16]) -> String {
    v.iter()
        .map(|x| format!("{x:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The JA4 fingerprint of a ClientHello.
pub fn ja4(h: &ClientHello) -> String {
    let v = (h.supported_versions.iter())
        .copied()
        .filter(|v| !grease(*v))
        .max()
        .unwrap_or(h.legacy_version);
    let mut ciphers: Vec<u16> = h.ciphers.iter().copied().filter(|c| !grease(*c)).collect();
    let exts: Vec<u16> = (h.extensions.iter())
        .copied()
        .filter(|e| !grease(*e))
        .collect();
    let alpn = match h.alpn.as_deref() {
        Some([first, .., last])
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() =>
        {
            format!("{}{}", *first as char, *last as char)
        }
        Some([only]) if only.is_ascii_alphanumeric() => format!("{0}{0}", *only as char),
        // not alphanumeric: the first hex digit of the first byte, the last of the last
        Some([first, .., last]) => format!("{:x}{:x}", first >> 4, last & 0x0f),
        Some([only]) => format!("{:x}{:x}", only >> 4, only & 0x0f),
        _ => "00".to_string(),
    };
    let a = format!(
        "t{}{}{:02}{:02}{alpn}",
        version(v),
        if h.sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        exts.len().min(99)
    );
    ciphers.sort_unstable();
    let b = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        hash12(&hex_list(&ciphers))
    };
    let mut sorted: Vec<u16> = exts
        .iter()
        .copied()
        .filter(|e| *e != 0x0000 && *e != 0x0010)
        .collect();
    sorted.sort_unstable();
    let sigs: Vec<u16> = (h.signature_algorithms.iter())
        .copied()
        .filter(|s| !grease(*s))
        .collect();
    let c = if sorted.is_empty() {
        "000000000000".to_string()
    } else if sigs.is_empty() {
        hash12(&hex_list(&sorted))
    } else {
        hash12(&format!("{}_{}", hex_list(&sorted), hex_list(&sigs)))
    };
    format!("{a}_{b}_{c}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello body built from its parts (the inverse of `parse`).
    pub(crate) fn hello(ciphers: &[u16], extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend([0u8; 32]);
        b.push(0); // session id
        b.extend(((ciphers.len() * 2) as u16).to_be_bytes());
        for c in ciphers {
            b.extend(c.to_be_bytes());
        }
        b.extend([1, 0]); // compression: null
        let mut ext = Vec::new();
        for (ty, data) in extensions {
            ext.extend(ty.to_be_bytes());
            ext.extend((data.len() as u16).to_be_bytes());
            ext.extend(data);
        }
        b.extend((ext.len() as u16).to_be_bytes());
        b.extend(ext);
        b
    }

    fn sni(name: &str) -> (u16, Vec<u8>) {
        let mut d = ((name.len() + 3) as u16).to_be_bytes().to_vec();
        d.push(0);
        d.extend((name.len() as u16).to_be_bytes());
        d.extend(name.as_bytes());
        (0x0000, d)
    }

    fn alpn(protos: &[&str]) -> (u16, Vec<u8>) {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend(p.as_bytes());
        }
        let mut d = (list.len() as u16).to_be_bytes().to_vec();
        d.extend(list);
        (0x0010, d)
    }

    fn u16s(ty: u16, prefix_bytes: usize, v: &[u16]) -> (u16, Vec<u8>) {
        let mut d = if prefix_bytes == 1 {
            vec![(v.len() * 2) as u8]
        } else {
            ((v.len() * 2) as u16).to_be_bytes().to_vec()
        };
        for x in v {
            d.extend(x.to_be_bytes());
        }
        (ty, d)
    }

    #[test]
    fn fingerprint_of_a_modern_client() {
        // GREASE first, as Chrome does; TLS 1.3 offered in supported_versions
        let body = hello(
            &[0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f],
            &[
                (0x0a0a, vec![]),
                sni("shop.example"),
                (0x0017, vec![]),
                u16s(0x000d, 2, &[0x0403, 0x0804, 0x0401]),
                alpn(&["h2", "http/1.1"]),
                u16s(0x002b, 1, &[0x2a2a, 0x0304, 0x0303]),
                (0x000a, vec![0, 2, 0, 0x1d]),
            ],
        );
        let h = parse(&body).unwrap();
        assert!(h.sni);
        assert_eq!(h.alpn.as_deref(), Some(&b"h2"[..]));
        let j = ja4(&h);
        // part a: TLS 1.3, SNI, 5 ciphers and 6 extensions without GREASE, ALPN h2
        assert!(j.starts_with("t13d0506h2_"), "{j}");
        // parts b and c, computed independently (sha256 of the documented strings)
        let b = hash12("1301,1302,1303,c02b,c02f");
        let c = hash12("000a,000d,0017,002b_0403,0804,0401");
        assert_eq!(j, format!("t13d0506h2_{b}_{c}"));
        assert_eq!(b.len(), 12);
    }

    #[test]
    fn a_script_without_sni_or_alpn() {
        let body = hello(&[0xc02f, 0x009c], &[(0x000b, vec![1, 0])]);
        let j = ja4(&parse(&body).unwrap());
        assert!(j.starts_with("t12i0201") && j.contains("00_"), "{j}");
        assert_eq!(&j[..10], "t12i020100");
    }

    #[test]
    fn grease_and_truncated_hellos() {
        assert!(grease(0x0a0a) && grease(0xfafa) && !grease(0x0a0b) && !grease(0x1301));
        let body = hello(&[0x1301], &[sni("x")]);
        for cut in [0, 1, 10, 34, 36, 40] {
            let _ = parse(&body[..cut.min(body.len())]); // no panic on a short hello
        }
        let h = parse(&hello(&[], &[])).unwrap();
        assert_eq!(ja4(&h), "t12i000000_000000000000_000000000000");
    }
}
