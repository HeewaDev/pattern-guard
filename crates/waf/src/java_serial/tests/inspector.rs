//! The inspector on serialized objects: gadgets block, ordinary objects pass.

use super::*;
use crate::Inspector;

#[test]
fn the_inspector_blocks_gadgets_and_passes_ordinary_objects() {
    let waf = Inspector::new();
    let java = |f: Option<crate::Finding>| {
        f.filter(|f| f.class == crate::AttackClass::JavaInjection)
            .map(|f| (f.score, f.indicators))
    };
    let site = base64(&site_object(), false);
    // a cookie (form-decoded: `+` is a space) and a form field (`+` escaped)
    let cookie = waf.inspect_value("cookie:prefs", &site, true);
    assert_eq!(java(cookie), None);
    let field = waf.inspect_value("body:state", &site.replace('+', "%2B"), true);
    assert_eq!(java(field), None);
    // paranoia 2 keeps the old rule: any serialized object
    let strict = crate::InspectLimits::default().with_paranoia(2);
    let f = waf.inspect_value_with("cookie:prefs", &site, true, strict);
    assert_eq!(java(f), Some((8.0, vec!["java_serialized_object"])));
    // a gadget chain blocks; a stream that can't be read keeps the old score
    let chain = base64(&commons_collections_proxy(), false);
    let f = waf.inspect_value("cookie:prefs", &chain, true);
    assert_eq!(java(f), Some((9.0, vec!["java_serialized_gadget"])));
    let f = waf.inspect_value("query:test", "rO0ABQ", true);
    assert_eq!(java(f), Some((8.0, vec!["java_serialized_object"])));
    // a signature that only a base64 decoding shows (encoded twice) is not read
    let twice = base64(site.as_bytes(), false);
    let f = waf.inspect_value("body:state", &twice, false);
    assert_eq!(java(f).map(|(s, _)| s), Some(8.0));
    // a value inspected in several windows is read whole: an ordinary object of over
    // 16 KiB passes, a gadget after it is found
    let mut o = Out::new();
    let entries: Vec<(String, String)> = (0..600)
        .map(|i| (format!("key{i}"), format!("value number {i}")))
        .collect();
    let entries: Vec<(&str, &str)> = (entries.iter())
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    o.hash_map(&entries);
    let big = base64(&o.b, false);
    assert!(big.len() > 16 * 1024);
    assert_eq!(java(waf.inspect_value("body:state", &big, false)), None);
    let both = format!("{big} {chain}");
    let f = waf.inspect_value("body:state", &both, false);
    assert_eq!(java(f).map(|(s, _)| s), Some(9.0));
    // the regression tests' shapes: the signature alone, in names and values
    for (location, v) in [
        ("body:test", "KztAAU"),
        ("query-name", "Cs7QAF"),
        ("cookie:test", "rO0ABQ"),
        ("header:x-anything", "rO0ABQ"),
    ] {
        let f = waf.inspect_value(location, v, true);
        assert!(f.is_some_and(|f| f.score >= 8.0), "{location} {v}");
    }
}
