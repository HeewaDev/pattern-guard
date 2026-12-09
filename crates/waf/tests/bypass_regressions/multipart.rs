//! Multipart uploads: both file names, empty file names, many files, bounded part
//! names, and delimiters matched as parsers match them.

use pattern_guard_waf::{HttpRequest, Inspector};

use crate::harness::*;

/// With both `filename` and `filename*`, both names are checked.
#[test]
fn both_upload_file_names_are_checked() {
    let w = Inspector::new();
    let ct = Some("multipart/form-data; boundary=X");
    let attack = b"--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php\"; filename*=UTF-8''ok.txt\r\n\r\njust some data\r\n--X--\r\n";
    assert!(request_score(&w, &[], ct, attack) >= BLOCK);
    let attack = b"--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"ok.txt\"; filename*=UTF-8''shell%2Ephp\r\n\r\njust some data\r\n--X--\r\n";
    assert!(request_score(&w, &[], ct, attack) >= BLOCK);
    let benign = b"--X\r\nContent-Disposition: form-data; name=\"cv\"; filename=\"resume.pdf\"; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf\r\n\r\nplain text cv\r\n--X--\r\n";
    assert!(request_score(&w, &[], ct, benign) < BLOCK);
}

/// A part with `filename=""` is an ordinary value to Go and ASP.NET Core. It used to be a
/// file: past the text-file budget it was not inspected at all, and a leading NUL made it
/// binary (only server code was looked for).
#[test]
fn empty_file_names_are_inspected_as_fields() {
    let w = Inspector::new();
    let doc = prose(66_000);
    let text_file = "Content-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\nContent-Type: text/plain";
    let empty = "Content-Disposition: form-data; name=\"q\"; filename=\"\"";
    let (ct, body) = multipart_raw(&[(text_file, doc.as_bytes()), (empty, SQLI.as_bytes())]);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "after a text file"
    );
    let padded = format!("{}{SQLI}", "a".repeat(70_000));
    let (ct, body) = multipart_raw(&[(empty, padded.as_bytes())]);
    assert!(request_score(&w, &[], Some(&ct), &body) >= BLOCK, "padded");
    let (ct, body) = multipart_raw(&[(empty, b"\0<script>alert(document.cookie)</script>")]);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "leading NUL"
    );
    let star = "Content-Disposition: form-data; name=\"q\"; filename*=UTF-8''; filename=\"a.txt\"";
    let (ct, body) = multipart_raw(&[(text_file, doc.as_bytes()), (star, SQLI.as_bytes())]);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "empty filename*"
    );
    // a text file with a stray NUL is still text, so a payload in it is found
    let file = "Content-Disposition: form-data; name=\"f\"; filename=\"x.html\"\r\nContent-Type: text/html";
    let (ct, body) = multipart_raw(&[(file, b"\0<script>alert(document.cookie)</script>")]);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "NUL in a text file"
    );
    // benign: an empty file input (what a browser sends), and a text file with a NUL
    let (ct, body) = multipart_raw(&[
        (
            "Content-Disposition: form-data; name=\"title\"",
            b"O'Brien's notes",
        ),
        (
            "Content-Disposition: form-data; name=\"attachment\"; filename=\"\"\r\nContent-Type: application/octet-stream",
            b"",
        ),
    ]);
    assert!(
        request_score(&w, &[], Some(&ct), &body) < BLOCK,
        "empty file input"
    );
    let mut notes = prose(3000).into_bytes();
    notes.insert(100, 0);
    let file = "Content-Disposition: form-data; name=\"f\"; filename=\"notes.txt\"\r\nContent-Type: text/plain";
    let (ct, body) = multipart_raw(&[(file, &notes)]);
    assert!(
        request_score(&w, &[], Some(&ct), &body) < BLOCK,
        "text file with a NUL"
    );
}

/// Uploads of many files: files don't count against the 256-field cap (300 photos used
/// to be flagged); past 1 024 parts, or 256 fields, the body is flagged.
#[test]
fn many_files_in_one_upload() {
    let w = Inspector::new();
    let photos = |n: usize| {
        let heads: Vec<String> = (0..n)
            .map(|i| format!("Content-Disposition: form-data; name=\"photos[]\"; filename=\"IMG_{i:04}.jpg\"\r\nContent-Type: image/jpeg"))
            .collect();
        let images: Vec<Vec<u8>> = (0..n).map(|i| noise(1500, i as u64)).collect();
        let parts: Vec<(&str, &[u8])> = heads
            .iter()
            .zip(&images)
            .map(|(h, c)| (h.as_str(), c.as_slice()))
            .collect();
        multipart_raw(&parts)
    };
    for n in [300, 1000] {
        let (ct, body) = photos(n);
        assert!(
            request_score(&w, &[], Some(&ct), &body) < BLOCK,
            "{n} photos"
        );
    }
    let (ct, body) = photos(1100);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "1 100 parts"
    );
    // a payload after 300 photos is inspected
    let heads: Vec<String> = (0..300)
        .map(|i| format!("Content-Disposition: form-data; name=\"p\"; filename=\"{i}.jpg\""))
        .collect();
    let image = noise(500, 1);
    let mut parts: Vec<(&str, &[u8])> = heads
        .iter()
        .map(|h| (h.as_str(), image.as_slice()))
        .collect();
    parts.push((
        "Content-Disposition: form-data; name=\"q\"",
        SQLI.as_bytes(),
    ));
    let (ct, body) = multipart_raw(&parts);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "after 300 photos"
    );
}

/// Part names and file names come from the part's header block, which is read up to
/// 8 KiB, and they count against the field budget: a body of huge names used to cost
/// seconds of CPU (86 parts with 60 KB names: 5.4 s) and a 10 MiB name ~122 MiB.
#[test]
fn part_names_are_bounded() {
    let w = Inspector::new();
    // a header block of megabytes is cut and flagged; the next part is still inspected
    let mut body = b"--b\r\nContent-Disposition: form-data; name=\"".to_vec();
    body.extend(std::iter::repeat_n(0xFFu8, 2 << 20));
    body.extend_from_slice(
        b"\"\r\n\r\nx\r\n--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n",
    );
    body.extend_from_slice(SQLI.as_bytes());
    body.extend_from_slice(b"\r\n--b--\r\n");
    let headers: Vec<(String, String)> = Vec::new();
    let r = w.inspect(&HttpRequest {
        path_and_query: "/upload",
        headers: &headers,
        content_type: Some("multipart/form-data; boundary=b"),
        body: &body,
    });
    assert!(
        r.findings
            .iter()
            .any(|f| f.indicators == ["inspection_limit"]),
        "{:?}",
        r.findings
    );
    assert!(
        r.findings
            .iter()
            .any(|f| f.location == "body:q" && f.score >= BLOCK)
    );
    // long names fill the field budget: flagged, and the rest isn't parsed
    let name = "n".repeat(8000);
    let heads: Vec<String> = (0..20)
        .map(|i| {
            format!("Content-Disposition: form-data; name=\"{name}{i}\"; filename=\"{name}.txt\"")
        })
        .collect();
    let parts: Vec<(&str, &[u8])> = heads.iter().map(|h| (h.as_str(), &b"x"[..])).collect();
    let (ct, body) = multipart_raw(&parts);
    assert!(
        request_score(&w, &[], Some(&ct), &body) >= BLOCK,
        "names past the budget"
    );
    // ordinary names are fine
    let (ct, body) = multipart_raw(&[(
        "Content-Disposition: form-data; name=\"résumé\"; filename=\"John O'Brien - CV (final).pdf\"",
        &b"%PDF-1.7\n\x00\x01\x02"[..],
    )]);
    assert!(request_score(&w, &[], Some(&ct), &body) < BLOCK, "a CV");
}

/// RFC 2046: a delimiter is `--boundary` at the start of a line, followed by `--` or by
/// transport padding and a line break. The WAF used to take `--boundary` anywhere, so it
/// disagreed with the application's parser (Go, PHP, Werkzeug, busboy) about where parts
/// begin and end, and each of these scored 0.
#[test]
fn multipart_delimiters_are_matched_as_parsers_match_them() {
    let w = Inspector::new();
    let ct = Some("multipart/form-data; boundary=B");
    let part = |name: &str, value: &str| {
        format!("--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
    };
    // `--B--` in the middle of a value: parsers keep going and see the next part
    let body = format!("{}{}--B--\r\n", part("a", "x--B--"), part("q", SQLI));
    assert!(
        request_score(&w, &[], ct, body.as_bytes()) >= BLOCK,
        "mid-line close"
    );
    // `--Bx` is no delimiter: the payload is in the value, not in a header block
    let body = format!(
        "{}--B--\r\n",
        part("q", &format!("hello\r\n--Bx\r\nx: {SQLI}"))
    );
    assert!(request_score(&w, &[], ct, body.as_bytes()) >= BLOCK, "--Bx");
    // PHP parses a part after the closing delimiter
    let body = format!("{}--B--\r\n{}--B--\r\n", part("a", "x"), part("q", SQLI));
    assert!(
        request_score(&w, &[], ct, body.as_bytes()) >= BLOCK,
        "after close"
    );
    // a bare `\n--B` in a CRLF body: Go reads it as content, PHP as a part, so a payload
    // in its "header block" reaches Go uninspected, and a field hidden in a file part
    // reaches PHP; it is flagged
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--B\r\nX: {SQLI}\r\n\r\ny\r\n--B--\r\n"
    );
    assert!(
        request_score(&w, &[], ct, body.as_bytes()) >= BLOCK,
        "bare LF delimiter"
    );
    let file = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\x02\n--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nhidden\r\n--B--\r\n";
    assert!(
        request_score(&w, &[], ct, file) >= BLOCK,
        "a field hidden in a file"
    );
    // LF lines throughout are fine
    let lf = "--B\nContent-Disposition: form-data; name=\"a\"\n\nO'Brien\n--B\nContent-Disposition: form-data; name=\"b\"\n\nprose and more prose\n--B--\n";
    assert!(request_score(&w, &[], ct, lf.as_bytes()) < BLOCK, "LF body");
    // benign: dashes, signatures and the boundary inside lines
    let body = format!(
        "{}{}{}--B--\r\n",
        part(
            "comment",
            "Thanks O'Brien!\r\n-- \r\nBob\r\n----------\r\nsee --B in the docs"
        ),
        part("code", "x--; // decrement, then --B-- is just text"),
        part(
            "md",
            "Title\r\n-----\r\n- item\r\n--B is not at the start here: a--B"
        )
    );
    assert!(
        request_score(&w, &[], ct, body.as_bytes()) < BLOCK,
        "benign"
    );
}
