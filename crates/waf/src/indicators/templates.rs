//! Server-side template injection, and expression language / Velocity.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn templates() -> Vec<Indicator> {
    vec![
        // ---- server-side template injection ----
        i(
            TemplateInjection,
            "template_math",
            7.0,
            r#"\{\{\s*\d+\s*[*+\-/]\s*['"]?\d+['"]?\s*\}\}|\$\{\s*\d+\s*[*+\-/]\s*['"]?\d+['"]?\s*\}|<%=\s*\d+\s*[*+]\s*\d+\s*%>|#\{\s*\d+\s*[*+]\s*\d+\s*\}"#,
        ),
        i(
            TemplateInjection,
            "template_dangerous_name",
            7.0,
            r"(\{\{|\{%|\$\{|<%|#\{)[^}%>]{0,300}(\bself\b|\brequest\b|\bconfig\b|\bapp\.|getclass\s*\(|\|\s*attr\b|\bos\.(system|popen)|\bpopen\b|subprocess|forname\s*\(|newinstance\s*\(|scriptengine|\.iteritems\s*\(|\bimport\s+os\b|\bsystem\s*\()",
        ),
        i(
            TemplateInjection,
            "template_object_access",
            8.0,
            r"(\{\{|\{%|\$\{|<%)[^}%>]{0,200}(__class__|__globals__|__builtins__|__mro__|__subclasses__|config\.items|request\.application|self\._|lipsum|cycler|joiner|getruntime|processbuilder|freemarker\.template|\bexec\s*\()",
        ),
    ]
}

pub(super) fn expression_language() -> Vec<Indicator> {
    vec![
        // ---- expression language / Velocity ----
        i(
            TemplateInjection,
            "velocity_directive",
            4.0,
            r"#\s*(set|foreach|if|elseif|macro|evaluate|define|parse|include)\s*\(\s*[$\[]",
        ),
        i(
            TemplateInjection,
            "reflection_call",
            4.0,
            r"\.\s*(getmethod|getdeclaredmethod|getdeclaredfield|invoke|forname|getclass|newinstance|getconstructor|getruntime)\s*\(",
        ),
        i(
            TemplateInjection,
            "expression_language_exec",
            7.0,
            r"[#$]\{[^}]{0,200}\b(runtime|processbuilder|\.exec\s*\(|invoke\s*\(|getclass\s*\(|forname\s*\()",
        ),
        i(
            TemplateInjection,
            "template_control_block",
            5.0,
            r"\{%-?\s*(if|for|set|import|include|macro|raw|debug)\b[^%]{0,200}%\}[\s\S]{0,300}\{%-?\s*end|<%=?\s*(if|for|each|unless)\b[^%]{0,200}%>[\s\S]{0,300}<%\s*end",
        ),
    ]
}
