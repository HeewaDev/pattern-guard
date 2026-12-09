//! Unit tests: the decoys, touches, and the marks; the helpers they share.

use super::*;
use crate::config::GatewayConfig;
use crate::observability::metrics::Metrics;
use hyper::Request;
use std::time::Duration;

const SECRET: &str = "00112233445566778899aabbccddeeff";

fn compiled(extra: &str) -> Compiled {
    let cfg = GatewayConfig::from_toml_str(&format!(
        "upstream = \"http://127.0.0.1:1\"\n{extra}\n[deception]\nenabled = true\nsecret = \"{SECRET}\"\n"
    ))
    .unwrap();
    Compiled::compile(cfg).unwrap()
}

fn learned(c: &Compiled) -> Learned {
    Learned::new(
        &c.cfg,
        pattern_guard::Guard::from_toml_str("").unwrap(),
        &Metrics::default(),
    )
}

fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> Parts {
    let mut b = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    b.body(()).unwrap().into_parts().0
}

fn decoys() -> Decoys {
    Decoys::derive(&unhex(SECRET).unwrap())
}

/// What `touched` finds with the payload inspected and nothing excluded.
fn kind(d: &Decoys, p: &Parts, body: &[u8]) -> Option<DecoyKind> {
    d.touched(p, body, true, &[]).map(|t| t.kind)
}

fn encode_base64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

mod decoys;
mod marks;
mod touches;
