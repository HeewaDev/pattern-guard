//! The classes of known gadget chains, and whether a class name is one of them.

/// Classes that act while being deserialized, or lead to classes that do: the classes of
/// known gadget chains, lower-cased. An entry ending in `.` or `$` is a package or an outer
/// class (every class in it); any other is one class and its nested classes (`name$…`).
pub(super) const DANGEROUS: &[&str] = &[
    // Commons Collections 3 and 4: transformers, factories and closures that call any
    // method, and the maps, entries and comparators that call them
    "org.apache.commons.collections.functors.",
    "org.apache.commons.collections4.functors.",
    "org.apache.commons.collections.keyvalue.tiedmapentry",
    "org.apache.commons.collections4.keyvalue.tiedmapentry",
    "org.apache.commons.collections.map.lazymap",
    "org.apache.commons.collections4.map.lazymap",
    "org.apache.commons.collections.map.transformedmap",
    "org.apache.commons.collections4.map.transformedmap",
    "org.apache.commons.collections.map.defaultedmap",
    "org.apache.commons.collections4.map.defaultedmap",
    "org.apache.commons.collections.comparators.transformingcomparator",
    "org.apache.commons.collections4.comparators.transformingcomparator",
    // Commons BeanUtils: a comparator that calls any getter (`getOutputProperties`)
    "org.apache.commons.beanutils.beancomparator",
    // XSLT templates that define a class from bytecode in the stream
    "com.sun.org.apache.xalan.internal.xsltc.trax.templatesimpl",
    "com.sun.org.apache.xalan.internal.xsltc.trax.traxfilter",
    "org.apache.xalan.xsltc.trax.templatesimpl",
    "org.apache.xalan.xsltc.trax.traxfilter",
    "com.sun.org.apache.bcel.internal.util.classloader",
    "org.apache.bcel.util.classloader",
    // JDK invocation handlers and the classes that start a chain from `readObject`
    "sun.reflect.annotation.annotationinvocationhandler",
    "javax.management.badattributevalueexpexception",
    "javax.management.openmbean.compositedatainvocationhandler",
    "java.beans.eventhandler",
    "java.beans.beancontext.beancontextsupport",
    "javax.swing.event.eventlistenerlist",
    "javax.swing.uidefaults",
    "sun.swing.swinglazyvalue",
    "com.sun.org.apache.xpath.internal.objects.xstring",
    "java.security.signedobject",
    "java.rmi.marshalledobject",
    // a Class object for the classes the chains call
    "java.lang.runtime",
    "java.lang.processbuilder",
    "java.net.urlclassloader",
    "javax.script.",
    // `URL.hashCode` resolves the host: the blind probe for this vulnerability (URLDNS)
    "java.net.url",
    // JNDI lookups
    "com.sun.rowset.jdbcrowsetimpl",
    "com.sun.jndi.",
    "javax.naming.",
    "org.apache.naming.resourceref",
    "org.apache.naming.factory.",
    "org.apache.xbean.naming.",
    "org.springframework.jndi.",
    "org.springframework.transaction.jta.jtatransactionmanager",
    // RMI: remote references that connect out (JRMP)
    "sun.rmi.",
    "java.rmi.server.remoteobjectinvocationhandler",
    "java.rmi.server.unicastremoteobject",
    "java.rmi.activation.",
    "javax.management.remote.rmi.",
    // Groovy
    "org.codehaus.groovy.runtime.methodclosure",
    "org.codehaus.groovy.runtime.convertedclosure",
    "org.codehaus.groovy.runtime.conversionhandler",
    // Spring
    "org.springframework.core.serializabletypewrapper$",
    "org.springframework.beans.factory.objectfactory",
    "org.springframework.beans.factory.support.autowireutils$",
    "org.springframework.beans.factory.config.propertypathfactorybean",
    "org.springframework.aop.framework.jdkdynamicaopproxy",
    "org.springframework.aop.support.defaultbeanfactorypointcutadvisor",
    // C3P0: a data source that loads a class from a URL
    "com.mchange.v2.c3p0.",
    "com.mchange.v2.naming.",
    // ROME: beans whose `toString` / `hashCode` call every getter
    "com.sun.syndication.feed.impl.",
    "com.rometools.rome.feed.impl.",
    // Hibernate: getters called through component types
    "org.hibernate.tuple.component.",
    "org.hibernate.engine.spi.typedvalue",
    "org.hibernate.type.componenttype",
    "org.hibernate.property.basicpropertyaccessor$",
    "org.hibernate.property.access.spi.gettermethodimpl",
    // script engines: Jython, BeanShell, Clojure, Mozilla Rhino
    "org.python.core.",
    "bsh.xthis",
    "bsh.namespace",
    "bsh.interpreter",
    "bsh.bshmethod",
    "clojure.core$",
    "clojure.main$",
    "clojure.inspector.",
    "org.mozilla.javascript.",
    // Vaadin, Wicket and Commons FileUpload (file writes), MyFaces (EL), JBoss / Weld
    // interceptors, AspectJ (file writes), Click
    "com.vaadin.data.util.nestedmethodproperty",
    "com.vaadin.data.util.propertysetitem",
    "org.apache.wicket.util.upload.diskfileitem",
    "org.apache.commons.fileupload.disk.diskfileitem",
    "org.apache.myfaces.view.facelets.el.valueexpressionmethodexpression",
    "org.jboss.interceptor.",
    "org.jboss.weld.interceptor.",
    "org.aspectj.weaver.tools.cache.simplecache$",
    "org.apache.click.control.column$columncomparator",
    // JSON libraries whose `toString` calls every getter
    "com.fasterxml.jackson.databind.node.pojonode",
    "com.alibaba.fastjson.jsonarray",
    "com.alibaba.fastjson.jsonobject",
    "com.alibaba.fastjson2.jsonarray",
    "com.alibaba.fastjson2.jsonobject",
];

/// Whether `name` (lower-cased; an array class's element class counts) is dangerous.
pub(super) fn dangerous(name: &str) -> bool {
    let mut n = name;
    if n.starts_with('[') {
        n = n.trim_start_matches('[');
        n = n
            .strip_prefix('l')
            .and_then(|s| s.strip_suffix(';'))
            .unwrap_or(n);
    }
    DANGEROUS.iter().any(|e| {
        if e.ends_with('.') || e.ends_with('$') {
            n.starts_with(e)
        } else {
            n.starts_with(e) && matches!(n.as_bytes().get(e.len()), None | Some(b'$'))
        }
    })
}
