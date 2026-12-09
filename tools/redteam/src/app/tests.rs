use super::*;

#[test]
fn form_decoding() {
    assert_eq!(form_decode("a+b%27c%2"), "a b'c%2");
    assert_eq!(form_decode("%2e%2e%2f"), "../");
    assert_eq!(form_decode("%252e"), "%2e", "decoded once");
    assert_eq!(form_decode("%zz"), "%zz");
}

#[test]
fn parameters_come_from_body_query_and_cookies() {
    let p = Params::parse("id=1&id=2&q=x", "", b"", "id=9; c=a%20b");
    assert_eq!(p.get("id"), Some("2"), "last query value wins");
    assert_eq!(p.get("c"), Some("a b"));
    let p = Params::parse("id=1", "application/x-www-form-urlencoded", b"id=3", "");
    assert_eq!(p.get("id"), Some("3"), "body before query");
    let p = Params::parse("", "text/plain", br#"{"id": "1 OR 1=1", "n": 5}"#, "");
    assert_eq!(p.get("id"), Some("1 OR 1=1"), "JSON sniffed");
    assert_eq!(p.get("n"), Some("5"));
    let mp =
        "--b\r\nContent-Disposition: form-data; name=\"host\"\r\n\r\n127.0.0.1;id\r\n--b--\r\n";
    let p = Params::parse("", "multipart/form-data; boundary=b", mp.as_bytes(), "");
    assert_eq!(p.get("host"), Some("127.0.0.1;id"));
    assert_eq!(p.get("missing"), None);
}
