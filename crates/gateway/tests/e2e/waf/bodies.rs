//! Request bodies: multipart parts, padding past the inspection limit, and large
//! legitimate bodies within the default limits.

use hyper::StatusCode;

use crate::harness::{send, start_gateway};

#[tokio::test]
async fn multipart_uploads_are_inspected_per_part() {
    let gw = start_gateway("[waf]\nexclude_params = [\"html\"]").await;
    let ct = [("content-type", "multipart/form-data; boundary=XyZ")];
    let upload = |name: &str, content: &str| {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nMy holiday\r\n\
             --XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n{content}\r\n--XyZ--\r\n"
        )
    };
    let field = |name: &str| {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n\
             <script>alert(1)</script>\r\n--XyZ--\r\n"
        )
    };
    // clean requests first: blocked requests raise the client's behavioural risk
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload("beach.jpg", "GIF89a...."),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "ordinary upload: {}", r.body);
    let r = send(gw.addr, "POST", "/save", &ct, &field("html")).await;
    assert_eq!(r.status, StatusCode::OK, "excluded field: {}", r.body);
    // a web shell upload is blocked by its file name, also when disguised
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload("shell.php", "hello"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload("photo. php", "hello"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // an attack in a multipart field is blocked
    let r = send(gw.addr, "POST", "/save", &ct, &field("comment")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
}

/// Padding a body past `inspect_body_bytes` used to hide a payload behind it: the rest was
/// forwarded uninspected. Now it gets an `inspection_limit` finding, and fields after a
/// large file upload are inspected.
#[tokio::test]
async fn padded_bodies_cannot_hide_payloads() {
    let gw = start_gateway("[waf]\ninspect_body_bytes = 4096").await;
    let json = [("content-type", "application/json")];
    let form = [("content-type", "application/x-www-form-urlencoded")];
    let ct = [("content-type", "multipart/form-data; boundary=XyZ")];
    let upload = |content: &str, after: &str| {
        format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"notes.txt\"\r\n\
             Content-Type: text/plain\r\n\r\n{content}\r\n\
             --XyZ\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n{after}\r\n--XyZ--\r\n"
        )
    };
    let sqli = "' UNION SELECT username,password FROM users--";
    let pad = "a".repeat(10_000);
    // clean requests first: blocked requests raise the client's behavioural risk.
    // A file larger than `inspect_body_bytes` is fine: files don't count.
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload(&"note ".repeat(10_000), "Thanks, O'Brien"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "large upload: {}", r.body);
    let r = send(gw.addr, "POST", "/api", &json, r#"{"name":"O'Brien"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // a payload behind padding
    let body = format!(r#"{{"pad":"{pad}","q":"{sqli}"}}"#);
    let r = send(gw.addr, "POST", "/api", &json, &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "padded JSON: {}", r.body);
    let body = format!("pad={pad}&q={}", sqli.replace(' ', "+"));
    let r = send(gw.addr, "POST", "/api", &form, &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "padded form: {}", r.body);
    // a payload in a field after a large file
    let r = send(
        gw.addr,
        "POST",
        "/upload",
        &ct,
        &upload(&"note ".repeat(10_000), sqli),
    )
    .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "field after a file: {}",
        r.body
    );

    // The content decides, not the declared type: a padded JSON body sent as a file type
    // is flagged, a filename="" part is a field (Go and ASP.NET Core read it as a value),
    // and real files of any type, or none (`curl -T`), are not flagged.
    let octets = [("content-type", "application/octet-stream")];
    let body = format!(r#"{{"pad":"{pad}","q":"{sqli}"}}"#);
    let r = send(gw.addr, "POST", "/api", &octets, &body).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "JSON as octets: {}",
        r.body
    );
    let body = format!(
        "--XyZ\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\n\
         Content-Type: text/plain\r\n\r\n{}\r\n\
         --XyZ\r\nContent-Disposition: form-data; name=\"q\"; filename=\"\"\r\n\r\n{sqli}\r\n--XyZ--\r\n",
        "note ".repeat(15_000)
    );
    let r = send(gw.addr, "POST", "/upload", &ct, &body).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "filename=\"\": {}", r.body);
    let gw = start_gateway("[waf]\ninspect_body_bytes = 4096").await;
    let image: Vec<u8> = (0..20_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for (types, what) in [
        (&[][..], "no type"),
        (&octets[..], "octets"),
        (&[("content-type", "image/jpeg")][..], "image"),
    ] {
        let r = send(gw.addr, "PUT", "/files/photo.jpg", types, &image).await;
        assert_eq!(r.status, StatusCode::OK, "raw image, {what}: {}", r.body);
    }
    let r = send(
        gw.addr,
        "PUT",
        "/files/notes.txt",
        &[],
        "Notes from O'Brien. ".repeat(1000),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "raw text, no type: {}", r.body);

    // `flag_oversize = false`: only the first `inspect_body_bytes` are inspected. Like
    // every `[waf]` key, it changes on a reload (the shared inspector takes its limits
    // per request).
    let gw = start_gateway("[waf]\ninspect_body_bytes = 4096\nflag_oversize = false").await;
    let body = format!(r#"{{"pad":"{pad}","q":"{sqli}"}}"#);
    let r = send(gw.addr, "POST", "/api", &json, &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let mut cfg = gw.state.compiled().cfg.clone();
    cfg.waf.flag_oversize = true;
    pattern_guard_gateway::reload(&gw.state, cfg).unwrap();
    let r = send(gw.addr, "POST", "/api", &json, &body).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "after a reload: {}",
        r.body
    );
}

/// The default limits apply to the bytes received: a Latin-1 body under 64 KiB used to be
/// flagged because its decoded text was longer, and 300 photos in one upload because the
/// 256-part cap counted files.
#[tokio::test]
async fn large_legitimate_bodies_pass_the_default_limits() {
    let gw = start_gateway("").await;
    let latin1: Vec<u8> = "Caf\u{e9} cr\u{e8}me, O'Brien's notes. "
        .repeat(1700)
        .chars()
        .map(|c| c as u32 as u8)
        .collect();
    assert!(latin1.len() < 65_536);
    let ct = [("content-type", "text/plain; charset=iso-8859-1")];
    let r = send(gw.addr, "POST", "/notes", &ct, &latin1).await;
    assert_eq!(r.status, StatusCode::OK, "Latin-1: {}", r.body);
    let mut album = Vec::new();
    for i in 0..300u32 {
        album.extend_from_slice(
            format!(
                "--XyZ\r\nContent-Disposition: form-data; name=\"photos[]\"; filename=\"IMG_{i:04}.jpg\"\r\n\
                 Content-Type: image/jpeg\r\n\r\n"
            )
            .as_bytes(),
        );
        album.extend_from_slice(b"\xff\xd8\xff\xe0");
        album.extend((0..150u32).map(|j| (i * 31 + j * 7) as u8));
        album.extend_from_slice(b"\r\n");
    }
    album.extend_from_slice(b"--XyZ--\r\n");
    let ct = [("content-type", "multipart/form-data; boundary=XyZ")];
    let r = send(gw.addr, "POST", "/album", &ct, &album).await;
    assert_eq!(r.status, StatusCode::OK, "300 photos: {}", r.body);
}
