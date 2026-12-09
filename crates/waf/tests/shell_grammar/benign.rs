//! Legitimate values that read like a command line, made up in the shapes of recorded
//! traffic (open-appsec benchmark, development half); none is copied from it. Bot-manager
//! sensor strings (a header of numbers, then printable noise, in places full of `"`),
//! binary bodies sent as text, analytics records (breadcrumbs with `&` and `>`, product
//! lists, activity maps), category names with `&`.

use crate::harness::Loc;
use crate::inject::Rng;

/// Values made up in the shapes of legitimate traffic, scored in every location.
pub(crate) const BENIGN: &[&str] = &[
    // category names and breadcrumbs (`a & b`, `a > b`)
    "shoes, bags & more",
    "home > garden & outdoor > grills",
    "kids & baby > toys > puzzles",
    // an analytics cookie: page name, then scroll depths
    "category: men's shoes: boots, trainers, sandals & more > makers' pick,12,12,480",
    // analytics: a product list
    ";20817346.p;1;3.50;event20=3.50|event22=7.00|evar33=a lovely little bath soap trio\
     |evar41=3.5 > 7 > 3.5|evar45=not-set > y > n > not-set > n",
    // an analytics beacon: a query string sent as the body, field names with dots
    "v=2&tid=g-x1y2z3&en=tap&ep.menu_area=top links&ep.button_label=read more\
     &ep.page_kind=help pages&ep.panel_area=side links&ep.signed_in=false",
    // a product list beacon: fields whose text ends in a command's name
    "v=1&t=event&ec=tile view&pr1nm=blue harbour nights (cassette)&pr1br=north local\
     &pr1cd7=few left&pr2nm=blue harbour nights (white cassette)&pr2br=north local\
     &c15=card view&c35=sdk ready",
    // a stack trace of minified script
    "error: loading failed at https://cdn.example.com/build/static.min.js:1:5127 at f \
     (/_/js/k=app.en_us.x2mf7tq0lkz.es5.o/am=aqa/d=1/m=module_loader,loader_js) at s \
     (https://www.example.com/s/desktop/dispatch.js:31:7)",
    // random characters (a sensor string) that spell two-letter commands between
    // punctuation
    "2;0;k3]p&sh&o4{q~z;ls)sd]w7|e%a~sysc3z&id;pxs]o,>9",
];

/// `n` generated look-alikes with a fixed seed, (shape, location, value): sensor strings
/// of both kinds in a JSON field, binary bodies as text.
pub(crate) fn look_alikes(n: usize) -> Vec<(&'static str, Loc, String)> {
    let mut r = Rng(0x5DEE_CE66_D1CE_4E5B);
    (0..n)
        .map(|i| match i % 3 {
            0 => ("sensor", Loc::Json, sensor(&mut r, false)),
            1 => ("quoted sensor", Loc::Json, sensor(&mut r, true)),
            _ => ("binary", Loc::Body, binary(&mut r)),
        })
        .collect()
}

/// A bot-manager sensor string: a header of numbers, then printable noise. With
/// `quoted`, a quote between every few characters of the noise, as one version writes it.
fn sensor(r: &mut Rng, quoted: bool) -> String {
    let mut s = if quoted {
        format!(
            "3;0;1;0;{};{};{},{},0,0,{},{};",
            4_000_000 + r.below(999_999),
            base64ish(r, 44),
            r.below(200),
            r.below(200),
            r.below(40),
            r.below(1200)
        )
    } else {
        format!(
            "2;0;{};{};{},{},0,1,{},{};",
            3_000_000 + r.below(1_999_999),
            3_000_000 + r.below(1_999_999),
            r.below(70),
            r.below(130),
            r.below(12),
            r.below(100)
        )
    };
    let len = 1500 + r.below(4500);
    for _ in 0..len {
        if quoted && r.below(4) == 0 {
            s.push('"');
        } else {
            s.push((b' ' + r.below(95) as u8) as char);
        }
    }
    s
}

fn base64ish(r: &mut Rng, n: usize) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s: String = (0..n - 1).map(|_| B64[r.below(64)] as char).collect();
    s.push('=');
    s
}

/// A binary body sent as text: every byte a character of its own (U+0000 to U+00FF).
fn binary(r: &mut Rng) -> String {
    let len = 1500 + r.below(4500);
    (0..len)
        .map(|_| char::from_u32(r.below(256) as u32).unwrap_or(' '))
        .collect()
}
