//! The simulator's random numbers: a seeded xorshift generator, and the addresses, browsers
//! and words drawn from it.

use super::Profile;
use super::clients::{BROWSERS, CHROME_WIN};

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn f(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    pub fn range(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.f()
    }
    pub fn int(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next_u64() % (hi - lo + 1)
    }
    pub fn chance(&mut self, p: f64) -> bool {
        self.f() < p
    }
    pub fn exp(&mut self, mean: f64) -> f64 {
        -mean * (1.0 - self.f()).ln()
    }
    pub(super) fn browser(&mut self) -> Profile {
        let total: u32 = BROWSERS.iter().map(|b| b.1).sum();
        let mut x = self.int(0, total as u64 - 1) as u32;
        for (p, w) in BROWSERS {
            if x < w {
                return p;
            }
            x -= w;
        }
        CHROME_WIN
    }
    pub(super) fn public_ip(&mut self) -> String {
        loop {
            let a = self.int(1, 223);
            if a != 10 && a != 127 && a != 100 && a != 203 && a != 198 && a != 192 {
                return format!(
                    "{}.{}.{}.{}",
                    a,
                    self.int(0, 255),
                    self.int(0, 255),
                    self.int(1, 254)
                );
            }
        }
    }
    pub(super) fn carrier_ip(&mut self) -> String {
        format!("100.70.12.{}", self.int(1, 254))
    }
    pub(super) fn word(&mut self) -> String {
        const W: [&str; 12] = [
            "shoes",
            "red+dress",
            "laptop",
            "usb+c+cable",
            "coffee",
            "lamp",
            "desk",
            "phone+case",
            "jacket",
            "headphones",
            "book",
            "watch",
        ];
        W[self.int(0, 11) as usize].to_string()
    }
}
