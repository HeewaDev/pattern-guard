//! What `[waf] inspect_body_bytes` costs per request: the time and the heap one inspection
//! takes at 64, 128, 256 and 512 KiB, for bodies that fill the inspected size, and for
//! twice as long ones (a longer body of parameters is inspected as far as the size, then
//! flagged: its cut JSON no longer parses, and is read as text).
//!
//! `cargo bench -p pattern-guard-waf --bench body_size_bench [-- FILTER]`. Each case is
//! timed one inspection at a time on 32 bodies of its shape that weren't inspected before
//! (random content differs in each, as an attacker's would): the table gives the fastest,
//! the median, the 90th percentile and the slowest, wall clock, one thread. On a loaded
//! machine the median and the fastest are the figures to compare; the slowest is mostly
//! the scheduler. `heap` is the most one inspection had allocated at once beyond what was
//! allocated before it, the largest of eight (after two rounds of warm-up on them, so the
//! inspector's regex caches, kept between requests, have grown and aren't counted).

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Write as _;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use pattern_guard_waf::{HttpRequest, InspectLimits, Inspector};

/// The system allocator, counting the bytes allocated now and the most at once.
struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = NOW.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(now, Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        NOW.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                let now =
                    NOW.fetch_add(new_size - layout.size(), Relaxed) + new_size - layout.size();
                PEAK.fetch_max(now, Relaxed);
            } else {
                NOW.fetch_sub(layout.size() - new_size, Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// The levels measured, in KiB.
const LEVELS: [usize; 4] = [64, 128, 256, 512];

/// Bodies per case for the warm-up and the heap, inspected in turn.
const BODIES: usize = 8;

/// Other bodies per case for the timing, inspected in turn.
const TIMED: usize = 32;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    /// `len` random printable ASCII characters, none of `avoid`.
    fn printable(&mut self, len: usize, avoid: &[u8]) -> String {
        (0..len)
            .map(|_| {
                let c = b' ' + (self.next() % 95) as u8;
                if avoid.contains(&c) { '.' } else { c as char }
            })
            .collect()
    }

    fn pick<'a>(&mut self, words: &[&'a str]) -> &'a str {
        words[(self.next() % words.len() as u64) as usize]
    }

    /// English-looking prose: common words in sentences of 6 to 20 words.
    fn prose(&mut self, len: usize) -> String {
        const WORDS: [&str; 64] = [
            "the", "of", "and", "to", "in", "is", "you", "that", "it", "he", "was", "for", "on",
            "are", "as", "with", "his", "they", "at", "be", "this", "have", "from", "or", "one",
            "had", "by", "word", "but", "not", "what", "all", "were", "we", "when", "your", "can",
            "said", "there", "use", "an", "each", "which", "she", "do", "how", "their", "if",
            "will", "up", "other", "about", "out", "many", "then", "them", "these", "so", "some",
            "her", "would", "make", "like", "time",
        ];
        let mut s = String::with_capacity(len + 32);
        while s.len() < len {
            let n = 6 + (self.next() % 15) as usize;
            for i in 0..n {
                let w = self.pick(&WORDS);
                if i == 0 {
                    let mut c = w.chars();
                    s.extend(c.next().map(|c| c.to_ascii_uppercase()));
                    s.push_str(c.as_str());
                } else {
                    s.push(' ');
                    s.push_str(w);
                }
            }
            s.push_str(if self.next() % 4 == 0 { ", " } else { ". " });
        }
        s.truncate(len);
        s
    }

    fn base64(&mut self, len: usize) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        (0..len)
            .map(|_| A[(self.next() % 64) as usize] as char)
            .collect()
    }
}

/// A body shape: its content type and a body of `len` bytes.
struct Shape {
    name: &'static str,
    content_type: &'static str,
    make: fn(&mut Rng, usize) -> String,
}

/// `head`, `body` of the room left and `tail`: `len` bytes in all.
fn fill(head: &str, tail: &str, len: usize, body: impl FnOnce(usize) -> String) -> String {
    let room = len.saturating_sub(head.len() + tail.len());
    format!("{head}{}{tail}", body(room))
}

/// A JSON object of short random strings (each a value to inspect), `len` bytes.
fn random_strings(r: &mut Rng, len: usize) -> String {
    let mut s = String::from("{");
    let mut i = 0;
    while s.len() + 48 < len {
        let _ = write!(s, "\"k{i}\":\"{}\",", r.printable(24, b"\"\\"));
        i += 1;
    }
    fill(&s, "\"}", len, |n| {
        format!("\"end\":\"{}", r.printable(n.saturating_sub(7), b"\"\\"))
    })
}

/// A JSON array of product records with prose in them, as an API takes a batch: at
/// most `len` bytes.
fn records(r: &mut Rng, len: usize) -> String {
    let mut s = String::from("[");
    let mut id = 1000;
    loop {
        let mut rec = String::new();
        let _ = write!(
            rec,
            "{{\"id\":{id},\"sku\":\"SKU-{:05}\",\"name\":\"{}\",\"price\":{}.{:02},\
             \"qty\":{},\"tags\":[\"{}\",\"{}\"],\"note\":\"{}\"}}",
            r.next() % 100_000,
            r.prose(24).trim(),
            r.next() % 500,
            r.next() % 100,
            1 + r.next() % 9,
            r.prose(8).trim(),
            r.prose(8).trim(),
            r.prose(80).trim()
        );
        if s.len() + rec.len() + 2 > len {
            break;
        }
        if id > 1000 {
            s.push(',');
        }
        s.push_str(&rec);
        id += 1;
    }
    s.push(']');
    s
}

fn shapes() -> Vec<Shape> {
    vec![
        // the slow case: random-looking text, as an attacker would send it
        Shape {
            name: "random form, one value",
            content_type: "application/x-www-form-urlencoded",
            make: |r, len| fill("f=", "", len, |n| r.printable(n, b"&")),
        },
        Shape {
            name: "random JSON, one string",
            content_type: "application/json",
            make: |r, len| fill("{\"f\":\"", "\"}", len, |n| r.printable(n, b"\"\\")),
        },
        Shape {
            name: "random JSON, 24-byte strings",
            content_type: "application/json",
            make: random_strings,
        },
        Shape {
            name: "random JSON, 24-byte strings, 2x",
            content_type: "application/json",
            make: |r, len| random_strings(r, 2 * len),
        },
        Shape {
            name: "shell/URL-like form, one value",
            content_type: "application/x-www-form-urlencoded",
            make: |r, len| {
                fill("f=", "", len, |n| {
                    let mut s = String::with_capacity(n + 64);
                    while s.len() < n {
                        let _ = write!(
                            s,
                            "a;b|c.d(e)f{{g}}h http://x@y{}/ ${{ifs}} [s] 0x7f.{} ",
                            r.next() % 1000,
                            r.next() % 100
                        );
                    }
                    s.truncate(n);
                    s
                })
            },
        },
        // what real clients send
        Shape {
            name: "prose JSON (an article)",
            content_type: "application/json",
            make: |r, len| {
                fill("{\"title\":\"Notes\",\"body\":\"", "\"}", len, |n| {
                    r.prose(n)
                })
            },
        },
        Shape {
            name: "prose form (a comment)",
            content_type: "application/x-www-form-urlencoded",
            make: |r, len| fill("comment=", "", len, |n| r.prose(n).replace(' ', "+")),
        },
        Shape {
            name: "JSON records (an API batch)",
            content_type: "application/json",
            make: records,
        },
        Shape {
            name: "JSON records, 2x",
            content_type: "application/json",
            make: |r, len| records(r, 2 * len),
        },
        Shape {
            name: "base64 image in JSON",
            content_type: "application/json",
            make: |r, len| {
                fill("{\"avatar\":\"data:image/png;base64,", "\"}", len, |n| {
                    r.base64(n)
                })
            },
        },
    ]
}

/// The inspector's caps at `inspect_body_bytes` = `n`, as the gateway sets them
/// (`WafConfig::inspect_limits`: values may be as long as the body, 64 KiB at least).
fn limits(n: usize) -> InspectLimits {
    let d = InspectLimits::default();
    d.with_max_value_len(d.max_value_len.max(n))
        .with_max_body_len(n)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn main() {
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let w = Inspector::new();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    println!(
        "{:<34} {:>4} {:>8} {:>5} {:>8} {:>8} {:>8} {:>8} {:>7} {:>8} {:>8}",
        "body",
        "KiB",
        "bytes",
        "runs",
        "min ms",
        "p50 ms",
        "p90 ms",
        "max ms",
        "ms/64K",
        "req/s",
        "heap KiB"
    );
    for shape in shapes() {
        if filter
            .as_ref()
            .is_some_and(|f| !shape.name.contains(f.as_str()))
        {
            continue;
        }
        for kib in LEVELS {
            let n = kib * 1024;
            let bodies: Vec<String> = (0..BODIES).map(|_| (shape.make)(&mut rng, n)).collect();
            let lim = limits(n);
            let inspect = |body: &str| {
                w.inspect_with(
                    &HttpRequest {
                        path_and_query: "/submit",
                        headers: &[],
                        content_type: Some(shape.content_type),
                        body: body.as_bytes(),
                    },
                    lim,
                )
            };
            // warm up (the regex caches grow to their size), then the heap one inspection
            // takes beyond what is allocated already
            for b in bodies.iter().chain(&bodies) {
                black_box(inspect(b));
            }
            let mut heap = 0;
            for b in &bodies {
                let before = NOW.load(Relaxed);
                PEAK.store(before, Relaxed);
                black_box(inspect(b));
                heap = heap.max(PEAK.load(Relaxed) - before);
            }
            // timed one by one, on bodies not inspected before: at least 16 and 1.5 s, at
            // most 400
            let fresh: Vec<String> = (0..TIMED).map(|_| (shape.make)(&mut rng, n)).collect();
            let mut times = Vec::new();
            let started = Instant::now();
            while times.len() < 400
                && (times.len() < 16 || started.elapsed() < Duration::from_millis(1500))
            {
                let b = &fresh[times.len() % TIMED];
                let t = Instant::now();
                black_box(inspect(b));
                times.push(t.elapsed());
            }
            times.sort_unstable();
            let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
            let p50 = ms(at(0.5));
            println!(
                "{:<34} {:>4} {:>8} {:>5} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>7.2} {:>8.0} {:>8}",
                shape.name,
                kib,
                bodies[0].len(),
                times.len(),
                ms(times[0]),
                p50,
                ms(at(0.9)),
                ms(times[times.len() - 1]),
                p50 / kib as f64 * 64.0,
                1e3 / p50,
                heap / 1024
            );
        }
    }
}
