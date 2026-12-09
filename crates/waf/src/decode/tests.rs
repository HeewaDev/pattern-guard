use super::*;

#[test]
fn utf7_payloads_are_revealed() {
    assert_eq!(
        utf7_decode("+ADw-script+AD4-alert(1)+ADw-/script+AD4-").as_deref(),
        Some("<script>alert(1)</script>")
    );
    assert_eq!(utf7_decode("c++ and 1+1=2"), None);
    assert_eq!(
        utf7_decode("price +ADA-"),
        None,
        "decodes to a digit, no HTML"
    );
}

#[test]
fn base64_payloads_are_revealed() {
    // "processbuilder" and an unaligned fragment of a longer encoding
    assert!(
        base64_variants("cHJvY2Vzc2J1aWxkZXI")
            .iter()
            .any(|v| v.contains("processbuilder"))
    );
    // an unaligned fragment loses its first character: "…nstantiatefactory"
    assert!(
        base64_variants("BpbnN0YW50aWF0ZWZhY3Rvcnk")
            .iter()
            .any(|v| v.contains("nstantiatefactory"))
    );
    assert!(
        base64_variants("PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==")
            .iter()
            .any(|v| v.contains("<script>"))
    );
    assert!(
        base64_variants("internationalization").is_empty(),
        "plain words are skipped"
    );
    assert!(base64_variants("short").is_empty());
}

#[test]
fn path_lookalikes_fold_to_ascii() {
    assert_eq!(
        fold_path_lookalikes("\u{ff0e}\u{ff0e}\u{2215}x").as_deref(),
        Some("../x")
    );
    assert_eq!(
        fold_path_lookalikes("0x2e0x2e0x2fetc").as_deref(),
        Some("../etc")
    );
    assert_eq!(
        fold_path_lookalikes("\u{ff0e}\u{ff0e}\u{ff3c}").as_deref(),
        Some("..\\")
    );
    assert_eq!(fold_path_lookalikes("plain ../path"), None);
    assert_eq!(fold_path_lookalikes("café"), None);
}

#[test]
fn paths_read_as_a_file_api_reads_them() {
    let c = |s: &str| canonical_path(s);
    assert_eq!(
        c("..\\..\\etc\\passwd").as_deref(),
        Some("../../etc/passwd")
    );
    assert_eq!(
        c("..;/..;/web-inf/web.xml").as_deref(),
        Some("../../web-inf/web.xml")
    );
    assert_eq!(c("/x/..;jsessionid=1/a").as_deref(), Some("/x/../a"));
    assert_eq!(c("/etc//passwd").as_deref(), Some("/etc/passwd"));
    assert_eq!(c("/./etc/./passwd").as_deref(), Some("/etc/passwd"));
    assert_eq!(c("..//..//x/").as_deref(), Some("../../x/"));
    assert_eq!(c("..\\.").as_deref(), Some("../"));
    assert_eq!(c("..;/.").as_deref(), Some("../"));
    assert_eq!(
        c("\u{ff0e}\u{ff0e}\u{ff0f}\u{ff45}\u{ff54}\u{ff43}/passwd").as_deref(),
        Some("../etc/passwd")
    );
    // nothing a canonicaliser changes, a URL's `//`, full-width text without a path,
    // random punctuation after a `;` (a sensor string), which is no parameter
    // the private-use separators where they join two parts
    assert_eq!(
        c("..\u{f025}..\u{efc8}etc\u{f025}passwd").as_deref(),
        Some("../../etc/passwd")
    );
    assert_eq!(
        c("??\u{f025}etc\u{efc8}issue").as_deref(),
        Some("??/etc/issue")
    );
    assert_eq!(c("rabatt 50\u{f025}"), None);
    assert_eq!(c("\u{f025} off"), None);
    assert_eq!(c("../../etc/passwd"), None);
    assert_eq!(c("..;7^x/b"), None);
    assert_eq!(c("https://example.com/a/b"), None);
    assert_eq!(c("\u{ff21}\u{ff22}\u{ff23}\u{ff01}"), None);
}

#[test]
fn climbs_left_by_a_filter_that_strips_dot_dot_slash() {
    assert_eq!(
        stripped_climb("....//....//etc/passwd").as_deref(),
        Some("../../etc/passwd")
    );
    assert_eq!(stripped_climb("..././..././x").as_deref(), Some("../../x"));
    assert_eq!(stripped_climb("....\\\\x").as_deref(), Some("../x"));
    // plain climbs, doubled separators and dots in text leave no more steps
    assert_eq!(stripped_climb("../../etc/passwd"), None);
    assert_eq!(stripped_climb("..//../x"), None);
    assert_eq!(stripped_climb("wait.../ what..../"), None);
    assert_eq!(stripped_climb("1.2..3"), None);
}

#[test]
fn overlong_utf8_folds_to_ascii() {
    assert_eq!(percent_decode("%c0%ae%c0%ae%c0%af", false), "../");
    assert_eq!(percent_decode("%e0%80%ae%e0%80%ae%e0%80%af", false), "../");
    assert_eq!(percent_decode("%f0%80%80%ae%c1%9c", false), ".\\");
    // five and six bytes, as RFC 2279 allowed
    assert_eq!(
        percent_decode("%f8%80%80%80%ae%fc%80%80%80%80%ae%f8%80%80%81%9c", false),
        "..\\"
    );
    // a lead with bits of its own (no ASCII), one byte short, Latin-1 `ø`: left
    assert!(!percent_decode("%f8%88%80%80%ae", false).contains('.'));
    assert!(!percent_decode("%fc%80%80%80%ae", false).contains('.'));
    assert_eq!(percent_decode("K%F8benhavn", false), "K\u{fffd}benhavn");
    // a lead byte before plain ASCII: the byte a lenient decoder skips
    assert_eq!(
        percent_decode("..%c0%2f%c0%2e%c0%2e%c1%5c", false),
        "../..\\"
    );
    assert_eq!(percent_decode("%c0x", false), "\u{fffd}x");
    // valid UTF-8 is unchanged
    assert_eq!(
        percent_decode("caf%c3%a9 %e2%82%ac %f0%9f%98%80", false),
        "café € 😀"
    );
}

#[test]
fn decoding() {
    assert_eq!(decode("%3Cscript%3E", false), "<script>");
    assert_eq!(decode("%253Cscript%253E", false), "<script>");
    assert_eq!(decode("&lt;img&#x20;src=x&#62;", false), "<img src=x>");
    assert_eq!(decode("\\u003cscript\\x3e", false), "<script>");
    assert_eq!(decode("a+b", true), "a b");
    assert_eq!(decode("a+b", false), "a+b");
    assert_eq!(decode("%u003Csvg", false), "<svg");
    assert_eq!(decode("A \t\n B", false), "a b");
    assert_eq!(decode("100%", false), "100%");
    assert_eq!(decode("%zz%4", false), "%zz%4");
}

#[test]
fn iis_reads_any_letter_as_a_hex_digit() {
    let iis = |s: &str| decode_iis(s, false, &decode(s, false));
    // C0 AF, C1 9C and C0 written with letters: `/`, `\`, `/`
    assert_eq!(
        iis("..%c0%qf..%c0%9vetc%bg%qfpasswd").as_deref(),
        Some("../../etc/passwd")
    );
    assert_eq!(
        iis("..%C1%PC..%c1%8sboot.ini").as_deref(),
        Some("..\\..\\boot.ini")
    );
    // one byte: `%1u` is `.`, `%1v` is `/`, `%4s` is `\`
    assert_eq!(iis("%1u%1u%1vx%4sy").as_deref(), Some("../x\\y"));
    // escaped once more, as a client does with a `%` that starts no escape it knows
    assert_eq!(iis("..%25c0%25qf..%25C0%25QFx").as_deref(), Some("../../x"));
    // nothing past `f`: a strict decoder reads it the same; and what every analyser
    // reads is left as it was
    assert_eq!(iis("..%2f..%c0%afx"), None);
    assert_eq!(decode("..%c0%qf", false), "..\u{fffd}%qf");
    // only where that makes a dot or separator, and no longer than a path can be
    assert_eq!(iis("100%sure %username%"), None);
    assert_eq!(iis(&format!("..%c0%qf{}", "x".repeat(4100))), None);
    assert_eq!(iis(&format!("..%c0%qf{}", "x".repeat(9000))), None);
    // a long value of escapes can still be a short path
    let long = "..%fc%80%80%80%80%qf".repeat(300);
    assert_eq!(iis(&long), Some("../".repeat(300)));
}

#[test]
fn iis_reads_a_lead_before_any_byte() {
    let iis = |s: &str| decode_iis(s, false, &decode(s, false));
    // `(lead & 0x1F) << 6 | (byte & 0x3F)`: `\`, `.`, `/`
    assert_eq!(
        iis("%c0%ee%c0%6e%c1%1cetc%c1%dcpasswd").as_deref(),
        Some("..\\etc\\passwd")
    );
    assert_eq!(iis("%c0%6e%c0%ee%c0%6fx").as_deref(), Some("../x"));
    // what is no `.`, `/` or `\` is left: `%c1%af` is `o`, Latin-1 `Àlvaro`
    assert_eq!(iis("%c0%5e%c0%5e"), None);
    assert_eq!(iis("%C0lvaro"), None);
    // and what every analyser reads is left as it was
    assert_eq!(decode("%c1%1c", false), "\u{fffd}\u{1c}");
}
