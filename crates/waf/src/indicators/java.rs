//! Java: JNDI lookups (Log4Shell), serialized objects, expression and class abuse.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn jndi() -> Vec<Indicator> {
    vec![
        // ---- JNDI / Log4Shell ----
        i(JndiInjection, "jndi_lookup", 10.0, r"\$\{\s*jndi\s*:"),
        i(
            JndiInjection,
            "nested_lookup",
            6.0,
            r"\$\{[^}]{0,40}\$\{|\$\{\s*(lower|upper|env|sys|date|main|ctx|base64|::-)",
        ),
        i(
            JndiInjection,
            "jndi_protocol",
            3.0,
            r"\b(ldaps?|rmi|iiop|corba|nds|nis)://",
        ),
    ]
}

pub(super) fn java() -> Vec<Indicator> {
    vec![
        // ---- Java attacks (deserialization, expression / class abuse) ----
        // A Java serialized object: AC ED 00 05 in base64 at each of its three alignments,
        // or in hex. The stream is read by `java_serial.rs` (`inspect.rs` scores it by the
        // classes it names). `KztAA`, not CRS's `KztAAU`: the sixth character holds the top
        // bits of the next byte, and every object's first byte (0x70–0x7E) makes it `V`.
        i(
            JavaInjection,
            "java_serialized_object",
            8.0,
            r"\b(ro0ab|kztaa|cs7qaf|aced0005)",
        ),
        i(
            JavaInjection,
            "java_gadget",
            7.0,
            r"(rocessbuilder|nvokertransformer|nstantiatetransformer|nstantiatefactory|lonetransformer|hainedtransformer|onstanttransformer|\bforclosure|hileclosure|rototypeclonefactory|rototypeserializationfactory|emplatesimpl|\bxmldecoder)|runtime\s*\.\s*getruntime\s*\(|\bclass\.module\.classloader|\bjava\.lang\.reflect\.|\bjavax\.script\.scriptenginemanager",
        ),
        i(
            JavaInjection,
            "java_dotted_exec",
            7.0,
            r"\bjava\.[a-z0-9_.]{0,60}\b(runtime|processbuilder)\b",
        ),
    ]
}
