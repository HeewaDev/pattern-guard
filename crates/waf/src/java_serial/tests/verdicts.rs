//! Ordinary objects, gadget chains, every encoding, and what cannot be read whole.

use super::*;

#[test]
fn ordinary_objects_parse_whole() {
    for stream in [map_of_strings(), site_object()] {
        let mut p = Parser::new(&stream);
        assert_eq!(p.stream(), Ok(()));
        assert!(!p.gadget);
        assert_eq!(read(&stream), Verdict::Ordinary);
    }
}

#[test]
fn gadget_chains_are_named() {
    let chain = commons_collections_proxy();
    let mut p = Parser::new(&chain);
    // read to its end, not only searched for a name
    assert_eq!(p.stream(), Ok(()));
    assert!(p.gadget);
    assert_eq!(read(&chain), Verdict::Gadget);
    assert_eq!(read(&unknown_proxy()), Verdict::Gadget, "any dynamic proxy");
    // a class of each family, as the chains name them
    for gadget in [
        "org.apache.commons.collections.functors.InvokerTransformer",
        "org.apache.commons.collections4.functors.InstantiateTransformer",
        "org.apache.commons.collections.keyvalue.TiedMapEntry",
        "org.apache.commons.collections4.comparators.TransformingComparator",
        "org.apache.commons.beanutils.BeanComparator",
        "com.sun.org.apache.xalan.internal.xsltc.trax.TemplatesImpl",
        "sun.reflect.annotation.AnnotationInvocationHandler",
        "javax.management.BadAttributeValueExpException",
        "com.sun.rowset.JdbcRowSetImpl",
        "com.sun.jndi.rmi.registry.ReferenceWrapper",
        "java.rmi.server.RemoteObjectInvocationHandler",
        "sun.rmi.server.UnicastRef",
        "org.codehaus.groovy.runtime.MethodClosure",
        "org.codehaus.groovy.runtime.ConvertedClosure",
        "org.springframework.core.SerializableTypeWrapper$MethodInvokeTypeProvider",
        "org.springframework.aop.framework.JdkDynamicAopProxy",
        "com.mchange.v2.c3p0.PoolBackedDataSource",
        "com.sun.syndication.feed.impl.ObjectBean",
        "com.rometools.rome.feed.impl.ToStringBean",
        "org.hibernate.engine.spi.TypedValue",
        "org.python.core.PyFunction",
        "bsh.XThis$Handler",
        "clojure.core$comp$fn__4727",
        "com.vaadin.data.util.NestedMethodProperty",
        "org.apache.wicket.util.upload.DiskFileItem",
        "org.mozilla.javascript.NativeJavaObject",
        "org.apache.myfaces.view.facelets.el.ValueExpressionMethodExpression",
        "java.net.URL",
        "[Lorg.apache.commons.collections.functors.InvokerTransformer;",
    ] {
        assert_eq!(read(&holding(gadget)), Verdict::Gadget, "{gadget}");
    }
    // names that only start like a dangerous class
    for ordinary in [
        "java.net.URLish",
        "com.example.TemplatesImplementation",
        "org.apache.commons.collections.map.LazyMapper",
    ] {
        assert_eq!(read(&holding(ordinary)), Verdict::Ordinary, "{ordinary}");
    }
}

#[test]
fn every_encoding_is_read() {
    for (stream, want) in [
        (site_object(), Verdict::Ordinary),
        (commons_collections_proxy(), Verdict::Gadget),
    ] {
        let b64 = base64(&stream, false);
        assert!(b64.starts_with("rO0AB"));
        assert_eq!(assess(&b64, false), want, "base64");
        assert_eq!(assess(&base64(&stream, true), false), want, "URL-safe");
        // a form value: `+` arrives as a space
        assert!(b64.contains('+'));
        assert_eq!(assess(&b64.replace('+', " "), true), want, "form");
        let mime: Vec<&str> = (b64.as_bytes().chunks(76))
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        assert_eq!(assess(&mime.join("\r\n"), false), want, "MIME");
        assert_eq!(assess(&hex(&stream), false), want, "hex");
        let upper = hex(&stream).to_uppercase();
        assert_eq!(assess(&upper, false), want, "upper-case hex");
        // the two other alignments: the stream after one or two bytes, the base64 of
        // those cut off (`KztAAV…`, `Cs7QAF…`) or not (`+KztAAV…`, `A/Cs7QAF…`)
        for (prefix, signature) in [(&[0xF8u8][..], "KztAAV"), (&[0x03, 0xF0], "Cs7QAF")] {
            let shifted = base64(&[prefix, &stream].concat(), false);
            let at = shifted.find(signature).unwrap();
            assert!(at > 0);
            assert_eq!(assess(&shifted, false), want, "{signature} inside");
            assert_eq!(assess(&shifted[at..], false), want, "{signature}");
        }
        let json = format!("{{\"note\":\"x\",\"state\":\"{b64}\"}}");
        assert_eq!(assess(&json, false), want, "in JSON");
    }
}

#[test]
fn what_cannot_be_read_whole_is_unreadable() {
    // the signature alone (the CRS regression tests), or with nothing after it
    for v in [
        "rO0ABQ",
        "rO0ABQ==",
        "KztAAU",
        "Cs7QAF",
        "aced0005",
        "x rO0AB y",
    ] {
        assert_eq!(assess(v, false), Verdict::Unreadable, "{v}");
    }
    // no signature here (a decoding showed it to the caller)
    assert_eq!(assess("r%4F0AB", false), Verdict::Unreadable);
    let site = site_object();
    for cut in [5, 20, site.len() / 2, site.len() - 1] {
        assert_eq!(verdict(&site[..cut]), Verdict::Unreadable, "cut at {cut}");
    }
    let trailing = [&site[..], &[0x01, 0x02]].concat();
    assert_eq!(verdict(&trailing), Verdict::Unreadable, "bytes after it");
    // an unknown type code, an unknown field type, a reference to nothing
    let mut o = Out::new();
    o.u8(0x42);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
    let mut o = Out::new();
    o.object("com.example.A", SER, &[(b'Q', "q", "")]);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
    let mut o = Out::new();
    o.reference(BASE_WIRE_HANDLE + 3);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
    // a class name Java's readUTF refuses (a lone continuation byte)
    let mut o = Out::new();
    o.u8(TC_OBJECT).u8(TC_CLASSDESC).u16(2).raw(&[b'a', 0x80]);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
    // externalizable without block data: only the class's readExternal knows more
    let mut o = Out::new();
    o.object("com.example.Ext", SC_EXTERNALIZABLE, &[]);
    o.raw(&[1, 2, 3]);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
    // ...with block data it reads
    let mut o = Out::new();
    o.object("com.example.Ext", SC_EXTERNALIZABLE | SC_BLOCK_DATA, &[]);
    o.u8(TC_BLOCKDATA).u8(3).raw(&[1, 2, 3]).end();
    assert_eq!(verdict(&o.b), Verdict::Ordinary);
    // a primitive field after an object field: Java refuses the class
    let mut o = Out::new();
    let f: &[Field] = &[(b'L', "o", "Ljava/lang/Object;"), (b'I', "i", "")];
    o.object("com.example.B", SER, f);
    assert_eq!(verdict(&o.b), Verdict::Unreadable);
    // more streams in one value than are read
    let one = base64(&map_of_strings(), false);
    assert_eq!(
        assess(&vec![one.as_str(); MAX_STREAMS].join(" "), false),
        Verdict::Ordinary
    );
    let many = vec![one.as_str(); MAX_STREAMS + 1].join(" ");
    assert_eq!(assess(&many, false), Verdict::Unreadable);
}
