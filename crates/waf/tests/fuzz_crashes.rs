//! Inputs the fuzz targets crashed on, run the way the targets run them
//! (`fuzz/fuzz_targets/waf_value.rs`, `waf_multipart.rs`). Each was a panic on the request
//! path; they stay here so a regression fails `cargo test`, not only the nightly fuzzer.

use pattern_guard_waf::{HttpRequest, Inspector};

const LOCATIONS: &[&str] = &[
    "path",
    "query:q",
    "body:comment",
    "json.user.name",
    "header:user-agent",
    "header:referer",
    "cookie:sid",
    "filename:file",
];

fn value_target(w: &Inspector, data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let value = String::from_utf8_lossy(rest);
    // every location and both decodings, not only the one the first byte picks
    for location in LOCATIONS {
        for form in [false, true] {
            let _ = pattern_guard_waf::decode(&value, form);
            if let Some(f) = w.inspect_value(location, &value, form) {
                assert!((0.0..=10.0).contains(&f.score));
            }
        }
    }
    let _ = pick;
}

fn multipart_target(w: &Inspector, data: &[u8]) {
    let ct = "multipart/form-data; boundary=b";
    let headers = vec![("content-type".to_string(), ct.to_string())];
    let inspection = w.inspect(&HttpRequest {
        path_and_query: "/upload",
        headers: &headers,
        content_type: Some(ct),
        body: data,
    });
    for f in &inspection.findings {
        assert!((0.0..=10.0).contains(&f.score));
    }
}

/// `0x` and U+FFFD (an invalid byte decoded) in a URL's host: `parse_ipv4_lenient` cut
/// the last 8 bytes of the hex part through the character (ssrf.rs, 2026-11-28 24 h run).
#[test]
fn ssrf_hex_part_through_a_character() {
    let w = Inspector::new();
    value_target(
        &w,
        include_bytes!("fuzz_crashes/waf_value-ssrf-hex-boundary.bin"),
    );
    multipart_target(
        &w,
        include_bytes!("fuzz_crashes/waf_multipart-ssrf-hex-boundary.bin"),
    );
}
