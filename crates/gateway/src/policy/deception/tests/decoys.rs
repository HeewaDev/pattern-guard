use super::*;

#[test]
fn decoys_are_per_deployment_and_look_ordinary() {
    let a = decoys();
    let b = decoys();
    assert_eq!((&a.link, &a.key, &a.field), (&b.link, &b.key, &b.field));
    assert_eq!(
        (a.link_html(false), a.field_html()),
        (b.link_html(false), b.field_html())
    );
    let other = Decoys::derive(b"another deployment's key");
    assert_ne!(a.link, other.link);
    assert_ne!(a.key, other.key);
    assert_ne!(a.field, other.field);
    for d in [&a, &other] {
        let all = format!(
            "{} {} {} {} {} {} {} {} {} {}",
            d.link,
            d.link_text,
            d.endpoint,
            d.robots[0],
            d.robots[1],
            d.comment,
            d.field,
            d.form_id,
            d.link_html(true),
            d.field_html(),
        )
        .to_ascii_lowercase();
        for giveaway in ["decoy", "honeypot", "trap", "pattern", "guard", "fake"] {
            assert!(!all.contains(giveaway), "{giveaway} in {all}");
        }
        assert!(!d.comment.contains("--"), "{}", d.comment);
        assert!(d.comment.contains(&d.endpoint) && d.comment.contains(&d.key));
        assert!(d.link.starts_with('/') && d.endpoint.contains("api"));
        assert!(d.key.len() >= 30, "{}", d.key);
        // the leak signatures must not see the key (response inspection runs first)
        assert!(!d.key.starts_with("AKIA") && !d.key.starts_with("ASIA"));
        assert!(
            d.field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        );
        // the link and the field keep every attribute that hides them
        let link = d.link_html(false);
        let field = d.field_html();
        for attr in [
            "hidden",
            "aria-hidden=\"true\"",
            "tabindex=\"-1\"",
            "rel=\"nofollow\"",
        ] {
            assert!(link.contains(attr), "{link}");
        }
        assert!(link.contains(&format!("href=\"{}\"", d.link)));
        assert!(link.ends_with(&format!(">{}</a>", d.link_text)), "{link}");
        for attr in ["hidden", "aria-hidden=\"true\"", "autocomplete=\"off\""] {
            assert!(field.contains(attr), "{field}");
        }
        assert!(field.contains(&format!("form=\"{}\"", d.form_id)));
        assert!(field.contains(&format!("name=\"{}\"", d.field)));
        assert!(field.starts_with("<input ") && field.ends_with('>'));
        assert!(
            d.link_html(true)
                .contains(" data-astro-prefetch=\"false\">")
        );
    }
    // the shape varies too, not only the values: path layout, key prefix and length,
    // comment wording and place, attribute order
    let many: Vec<Decoys> = (0u8..40).map(|i| Decoys::derive(&[i; 16])).collect();
    let distinct = |f: &dyn Fn(&Decoys) -> String| {
        let mut v: Vec<String> = many.iter().map(f).collect();
        v.sort();
        v.dedup();
        v.len()
    };
    let layout = |d: &Decoys| {
        let last = d.link.rsplit('/').next().unwrap_or("");
        if d.link.contains('-') {
            "word-id"
        } else if last.bytes().all(|b| b.is_ascii_hexdigit()) {
            "word/id"
        } else {
            "id/word"
        }
        .to_string()
    };
    assert_eq!(distinct(&layout), 3);
    assert!(distinct(&|d| d.key.len().to_string()) >= 5);
    assert!(
        distinct(&|d| d.key[..d.key.len() - 24]
            .chars()
            .filter(|c| !c.is_ascii_alphanumeric())
            .collect())
            >= 2
    );
    assert!(distinct(&|d| format!("{:?}", d.comment_at)) == 3);
    assert!(distinct(&|d| d.comment.split(' ').next().unwrap().to_string()) >= 4);
    assert!(distinct(&|d| d.link_html(false).replace(&d.link, "")) >= 10);
    assert!(distinct(&|d| d.field_html().replace(&d.field, "").replace(&d.form_id, "")) >= 10);
}

#[test]
fn the_default_key_comes_from_the_challenger_and_follows_it() {
    let cfg = crate::config::DeceptionConfig {
        enabled: true,
        ..Default::default()
    };
    let ch = Challenger::new(SECRET, 16, 60);
    let d = Deception::compile(&cfg).unwrap();
    let same = Deception::compile(&cfg).unwrap();
    assert_eq!(
        d.decoys(&ch).link,
        same.decoys(&Challenger::new(SECRET, 16, 60)).link
    );
    let random = Deception::compile(&cfg).unwrap();
    assert_ne!(
        d.decoys(&ch).link,
        random.decoys(&Challenger::new("", 16, 60)).link
    );
    assert!(Deception::compile(&crate::config::DeceptionConfig::default()).is_none());
}
