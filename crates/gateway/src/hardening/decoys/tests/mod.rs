//! Unit tests: the markup and robots.txt, and whole responses; the decoys they share.

use crate::policy::deception::Decoys;

use super::*;
use crate::challenge::Challenger;
use crate::config::DeceptionConfig;
use crate::policy::deception::{CommentAt, Deception};

fn decoys() -> &'static Decoys {
    static D: std::sync::OnceLock<Deception> = std::sync::OnceLock::new();
    let d = D.get_or_init(|| {
        Deception::compile(&DeceptionConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap()
    });
    d.decoys(&Challenger::new("00112233445566778899aabbccddeeff", 16, 60))
}

fn inject(html: &str) -> Option<String> {
    inject_html(html, decoys())
}

const PAGE: &str = "<!doctype html><html><head><title>Shop</title></head><body><h1>O'Brien's</h1>\
        <form method=post action=\"/login\"><input name=user><button>Sign in</button></form>\
        <form action=/search><input name=q></form></body></html>";

/// Decoys whose comment goes `at`, from the first key that puts it there.
fn decoys_with(at: CommentAt) -> Decoys {
    (0u8..=255)
        .map(|i| Decoys::derive(&[i; 16]))
        .find(|d| d.comment_at == at)
        .unwrap()
}

mod markup;
mod responses;
