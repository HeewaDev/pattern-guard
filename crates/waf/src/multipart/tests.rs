use super::*;

/// Every part and the anomalies of `body`.
fn parse_all<'a>(body: &'a [u8], boundary: &str) -> (Vec<Part<'a>>, Vec<&'static str>) {
    let mut m = parse(body, boundary).unwrap();
    let parts: Vec<Part> = m.by_ref().collect();
    (parts, m.anomalies.iter().map(|(n, _)| *n).collect())
}

#[test]
fn entities_in_quoted_parameters_and_long_values() {
    let (_, confusing) = params("form-data; name=\"f\"; filename=\"caf&eacute;.txt\"");
    assert!(!confusing, "an HTML entity's `;` is not a trick");
    let (_, confusing) = params("form-data; name=\"f\"; filename=\"a;b.txt\"");
    assert!(confusing);
    let (_, confusing) = params("form-data; name=\"f\"; filename=\"&;.txt\"");
    assert!(confusing, "`&;` names no entity");
    // used to rescan the value at every `;`: quadratic (64 KiB took ~100 ms)
    let long = format!("form-data; name=\"f\"; filename=\"{}\"", ";".repeat(65_536));
    let (ps, confusing) = params(&long);
    assert!(confusing && ps.iter().any(|(k, _)| k == "filename"));
}

#[test]
fn parses_fields_files_and_anomalies() {
    let body = b"--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nalice\r\n--b\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\x01\r\n--b\r\nContent-Disposition: form-data; name=\"bio\"\r\nContent-Type: text/plain; charset=utf-7\r\n\r\n+ADw-script+AD4-\r\n--b--\r\n";
    let (parts, anomalies) = parse_all(body, "b");
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].name, "user");
    assert_eq!(parts[0].body, b"alice");
    assert_eq!(parts[1].filename.as_deref(), Some("me.png"));
    assert!(is_binary(parts[1].body));
    assert!(anomalies.contains(&"multipart_part_charset"));
    assert_eq!(
        boundary("multipart/form-data; boundary=\"b\"").as_deref(),
        Some("b")
    );
}

#[test]
fn invalid_header_names_and_charset_field() {
    let body = b"--b\r\n\x0eContent-Disposition: form-data; name=\"f\"\r\n\r\nx\r\n--b\nContent-disposition: form-data; name=\"_charset_\"\n\nutf-7\n--b--\n";
    let (_, names) = parse_all(body, "b");
    assert!(names.contains(&"multipart_header_invalid"), "{names:?}");
    assert!(names.contains(&"multipart_charset_field"), "{names:?}");
    // quotes and separators inside parameter values confuse parsers
    let tricky =
        b"--b\nContent-Disposition: form-data; name=\"f\"; filename=\"te;st.txt\"\n\nx\n--b--\n";
    let (parts, anomalies) = parse_all(tricky, "b");
    assert_eq!(parts[0].filename.as_deref(), Some("te;st.txt"));
    assert!(anomalies.contains(&"multipart_parameter_evasion"));
    // `!` and `~` are valid token characters
    let ok = b"--b\nContent~Disposition: form-data; name=\"f\"\n\nx\n--b--\n";
    assert!(parse_all(ok, "b").1.is_empty());
}

/// A part's header block is read up to 8 KiB: names are bounded, and a header block
/// of megabytes (one huge `name`) costs no more than 8 KiB of parsing.
#[test]
fn header_blocks_are_cut_at_8_kib() {
    let mut body = b"--b\r\nContent-Disposition: form-data; name=\"".to_vec();
    body.extend(std::iter::repeat_n(0xFFu8, 1 << 20));
    body.extend_from_slice(b"\"\r\n\r\nafter the headers\r\n--b\r\n");
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"q\"\r\n\r\nnext\r\n--b--\r\n");
    let mut m = parse(&body, "b").unwrap();
    let first = m.next().unwrap();
    // 8 KiB of header, each invalid byte read as U+FFFD (3 bytes)
    assert!(
        first.name.len() <= 3 * MAX_HEADER_BYTES,
        "{}",
        first.name.len()
    );
    assert_eq!(
        first.body, b"after the headers",
        "content found past the cut"
    );
    assert!(m.headers_cut);
    let second = m.next().unwrap();
    assert_eq!((second.name.as_str(), second.body), ("q", &b"next"[..]));
    assert!(m.next().is_none());
    assert!(
        m.anomalies
            .iter()
            .any(|(n, _)| *n == "multipart_header_too_large")
    );
    // an ordinary header block is not cut
    let (parts, anomalies) = parse_all(
        b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n",
        "b",
    );
    assert_eq!(parts[0].body, b"x");
    assert!(anomalies.is_empty());
    // a part without headers starts with the empty line
    let (parts, _) = parse_all(b"--b\r\n\r\nno headers\r\n--b--\r\n", "b");
    assert_eq!(
        (parts[0].name.as_str(), parts[0].body),
        ("", &b"no headers"[..])
    );
    // LF-only headers end at the first empty line, not at a CRLF CRLF in the content
    let (parts, _) = parse_all(
        b"--b\nContent-Disposition: form-data; name=\"a\"\n\nline\r\n\r\nmore\n--b--\n",
        "b",
    );
    assert_eq!(parts[0].body, b"line\r\n\r\nmore");
}

/// Files don't count against the 256-field cap: a few hundred photos parse whole.
#[test]
fn fields_and_parts_are_capped_separately() {
    let body = |n: usize, file: bool| {
        let mut b = String::new();
        for i in 0..n {
            let f = if file {
                format!("; filename=\"p{i}.jpg\"")
            } else {
                String::new()
            };
            b.push_str(&format!(
                "--b\r\nContent-Disposition: form-data; name=\"f\"{f}\r\n\r\nx\r\n"
            ));
        }
        b.push_str("--b--\r\n");
        b
    };
    let count = |b: &str| {
        let mut m = parse(b.as_bytes(), "b").unwrap();
        let n = m.by_ref().count();
        (n, m.truncated)
    };
    assert_eq!(count(&body(300, true)), (300, false));
    assert_eq!(count(&body(MAX_PARTS, true)), (MAX_PARTS, false));
    assert_eq!(count(&body(MAX_PARTS + 1, true)), (MAX_PARTS, true));
    assert_eq!(count(&body(MAX_FIELDS, false)), (MAX_FIELDS, false));
    assert_eq!(count(&body(MAX_FIELDS + 1, false)), (MAX_FIELDS, true));
}

#[test]
fn empty_file_names_are_fields() {
    let part = |disposition: &str| {
        let body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"q\"{disposition}\r\n\r\nx\r\n--b--\r\n"
        );
        let (parts, _) = parse_all(body.as_bytes(), "b");
        parts[0].is_file()
    };
    assert!(part("; filename=\"a.txt\""));
    assert!(part("; filename*=UTF-8''a.txt"));
    assert!(!part(""));
    assert!(!part("; filename=\"\""));
    // `filename*` and `filename` disagree: the stricter reading (a field) wins
    assert!(!part("; filename*=UTF-8''; filename=\"a.txt\""));
    assert!(!part("; filename*=UTF-8''a.txt; filename=\"\""));
}

#[test]
fn parameters_with_escapes_and_multibyte_text() {
    let (ps, confusing) = params("form-data; name=\"Grüße\"; filename=\"a\\\"b é.txt\"");
    assert!(confusing, "an escaped quote");
    assert_eq!(param(&ps, "name").as_deref(), Some("Grüße"));
    assert_eq!(param(&ps, "filename").as_deref(), Some("a\"b é.txt"));
    let (ps, confusing) = params("form-data; name=plain ; filename=\"\\é\"");
    assert!(confusing);
    assert_eq!(param(&ps, "name").as_deref(), Some("plain"));
    assert_eq!(param(&ps, "filename").as_deref(), Some("é"));
}

#[test]
fn a_stray_nul_does_not_make_text_binary() {
    assert!(!is_binary(b"\0<script>alert(document.cookie)</script>"));
    assert!(!is_binary("Grüße, O'Brien\n".repeat(400).as_bytes()));
    assert!(is_binary(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\x01\0"));
    assert!(is_binary(&[0u8; 64]));
    assert!(is_binary(b"\0\0\x01\0\x01\0\x10\x10\0\0\x01\0\x18\0"));
    // UTF-16 text without a byte-order mark: half its bytes are NUL
    let utf16: Vec<u8> = "plain text"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(is_binary(&utf16));
}

#[test]
fn a_bare_lf_delimiter_in_a_crlf_body_is_an_evasion() {
    // Go reads `\n--b` in a CRLF body as content, PHP as a new part
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b\r\nX-Hide: ' OR 1=1 --\r\n\r\ny\r\n--b--\r\n";
    let (_, anomalies) = parse_all(body, "b");
    assert!(
        anomalies.contains(&"multipart_bare_lf_delimiter"),
        "{anomalies:?}"
    );
    // the same before the closing delimiter
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n--b--\r\n";
    assert!(
        parse_all(body, "b")
            .1
            .contains(&"multipart_bare_lf_delimiter")
    );
    // a body of LF lines throughout, or of CRLF lines throughout, is fine
    let lf = b"--b\nContent-Disposition: form-data; name=\"a\"\n\nx\n--b\nContent-Disposition: form-data; name=\"c\"\n\ny\n--b--\n";
    let crlf = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b--\r\n";
    for body in [&lf[..], &crlf[..]] {
        assert!(
            !parse_all(body, "b")
                .1
                .contains(&"multipart_bare_lf_delimiter")
        );
    }
}

#[test]
fn delimiters_only_at_the_start_of_a_line() {
    let field = |name: &str, value: &str| {
        format!("--b\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
    };
    // `--b--` in the middle of a line is content: the part after it is still parsed
    let body = format!("{}{}--b--\r\n", field("a", "x--b--"), field("q", "payload"));
    let (parts, anomalies) = parse_all(body.as_bytes(), "b");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].body, b"x--b--");
    assert_eq!(
        (parts[1].name.as_str(), parts[1].body),
        ("q", &b"payload"[..])
    );
    assert!(anomalies.is_empty(), "{anomalies:?}");
    // `--bx` at the start of a line is not a delimiter: no header block starts there
    let body = format!("{}--b--\r\n", field("q", "hello\r\n--bx\r\nx: payload"));
    let (parts, _) = parse_all(body.as_bytes(), "b");
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].body, b"hello\r\n--bx\r\nx: payload");
    // transport padding after the boundary is allowed (RFC 2046), and LF line ends too
    let body = b"preamble --b\r\n--b \t\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--b\nContent-Disposition: form-data; name=\"c\"\n\ny\n--b--\n";
    let (parts, _) = parse_all(body, "b");
    let got: Vec<(&str, &[u8])> = parts.iter().map(|p| (p.name.as_str(), p.body)).collect();
    assert_eq!(got, [("a", &b"x"[..]), ("c", &b"y"[..])]);
    // a part after the closing delimiter: PHP parses it, so it is inspected
    let body = format!(
        "{}--b--\r\n{}--b--\r\n",
        field("a", "x"),
        field("q", "payload")
    );
    let (parts, anomalies) = parse_all(body.as_bytes(), "b");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[1].body, b"payload");
    assert!(anomalies.contains(&"multipart_part_after_close"));
    // an epilogue without a delimiter line is ignored, and is no anomaly
    let body = format!("{}--b--\r\nthe end --b\r\n", field("a", "x"));
    let (parts, anomalies) = parse_all(body.as_bytes(), "b");
    assert_eq!(parts.len(), 1);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    // a delimiter at the very end, and a body with no delimiter line at all
    let body = format!("{}--b", field("a", "x"));
    let (parts, _) = parse_all(body.as_bytes(), "b");
    assert_eq!(parts[0].body, b"x");
    assert!(parse(b"text with --b in it", "b").is_none());
}

#[test]
fn upload_names() {
    let n = |f: &str| -> Vec<&str> { filename_indicators(f).into_iter().map(|(n, _)| n).collect() };
    assert!(n("shell.php").contains(&"upload_server_script"));
    assert!(n("shell.PhTmL").contains(&"upload_server_script"));
    assert!(n("shell.php.jpg").contains(&"upload_double_extension"));
    assert!(n("shell.php%00.jpg").contains(&"upload_null_byte"));
    assert!(n(".htaccess").contains(&"upload_server_config"));
    assert!(n("../../etc/cron.d/x").contains(&"upload_path_traversal"));
    assert!(n("holiday photo.jpg").is_empty());
    assert!(n("report.final.pdf").is_empty());
    assert!(n("photo. php").contains(&"upload_server_script"));
    assert!(n("1.j\\s\\p").contains(&"upload_server_script"));
    assert!(n("something/dangerous.php/").contains(&"upload_server_script"));
    assert!(n("/tmp/sess_d8ew88tqmabdcokhumchy8htqm").contains(&"upload_php_session_file"));
    assert!(n("John's CV.pdf").is_empty());
    assert_eq!(
        embedded_code(b"\xff\xd8\xff GIF89a <?php system($_GET[c]); ?>"),
        Some("upload_embedded_php")
    );
    assert_eq!(embedded_code(b"\xff\xd8\xff\xe0 plain jpeg"), None);
}
