//! Cross-site scripting.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn xss() -> Vec<Indicator> {
    vec![
        // ---- cross-site scripting ----
        i(CrossSiteScripting, "script_tag", 8.0, r"<\s*/?\s*script\b"),
        i(
            CrossSiteScripting,
            "js_uri",
            3.0,
            r"\b(java|vb|live)script\s*:",
        ),
        // A script URI whose script is code: a browser runs the URI's whole text as one
        // script. After the scheme, JavaScript skips white space and comments (a `//`
        // comment ends at a line break, `javascript://%0aalert(1)`; decoded values have
        // their line breaks as spaces, and the comment doesn't run past a quote or `<`
        // `>`, which end an attribute's value or a tag); a call may come after one
        // statement or operand (`1;alert(1)`, `0,alert(1)`), behind unary operators, a
        // block, parentheses or an arrow function's head (`!alert(1)`, `{alert(1)}`,
        // `(()=>alert(1))()`) or `void`, `typeof`, `await`, `new`, `delete`, with its
        // callee in parentheses (`(alert)(1)`) or optional (`alert?.(1)`); an assignment
        // of a value (`location=name`, `a=alert;a(1)`) runs as well. `javascript:void(0)`
        // and the like are let through where the indicator is scored.
        i(
            CrossSiteScripting,
            "js_uri_call",
            7.0,
            r#"\b(java|vb)script\s*:(\s|//[^"'<>]*?\s|/\*([^*]|\*+[^*/])*\*+/)*(([\w.$'\[\]=]+|'[^'\n]*'|\x22[^\x22\n]*\x22)\s*[;,]\s*)?[!~+\-({\s]*((\(\s*\)|[\w$]+)\s*=>\s*[({\s]*)?((void|typeof|await|new|delete)\s+)?([\w.$\[\]]+\s*\)*\s*(\?\.\s*)?[(`]|[\w$]+(\.[\w$]+|\[[^\]\n]*\])*=\s*[\w$'"`(\[!~+\-])"#,
        ),
        // a script URI as a link or form target: the browser runs it on a click
        // (`<a href="vbscript:MsgBox 1">`: VBScript calls take no parentheses)
        i(
            CrossSiteScripting,
            "script_uri_attribute",
            7.0,
            r#"\b(href|src|action|formaction|data|background|lowsrc|dynsrc)\s*=\s*['"]?\s*(java|vb|live)script\s*:"#,
        ),
        i(
            CrossSiteScripting,
            "tag_event_handler",
            8.0,
            r"<[a-z][\w-]*[^>]*?[\s/]on[a-z]{3,}\s*=",
        ),
        i(
            CrossSiteScripting,
            "event_handler",
            4.0,
            r"\bon(error|load|mouseover|mouseenter|focus|blur|click|toggle|animationstart|transitionend|pointerover|begin|start|unload|beforeunload|message|hashchange|input|change|submit|keydown|keyup|wheel)\s*=",
        ),
        // `<meta>` and `<link>` count only when they set something of the page; the
        // markup reading (`markup::indicators`) gives this indicator for them
        i(
            CrossSiteScripting,
            "dangerous_tag",
            4.0,
            r"<\s*(iframe|frame|object|embed|svg|math|base|form|img|video|audio|body|details|marquee|isindex|applet|style|template)\b",
        ),
        i(
            CrossSiteScripting,
            "dom_sink",
            4.0,
            r"\b(document\s*\.\s*(cookie|domain|write|location)|window\s*\.\s*location|localstorage|sessionstorage|innerhtml|outerhtml)\b",
        ),
        i(
            CrossSiteScripting,
            "js_string_breakout",
            5.0,
            r#"['"]\s*[-+*/;,|&]\s*(alert|prompt|confirm|eval)\s*(\.\s*(call|apply|bind)\s*)?[(`]"#,
        ),
        i(
            CrossSiteScripting,
            "js_exec_call",
            3.0,
            r"\b(alert|prompt|confirm|eval|settimeout|setinterval|atob)\s*(\.\s*(call|apply|bind)\s*)?(\(|`)",
        ),
        // `xlink:href` with a value that isn't a fragment: `#icon` refers to an element of
        // the same document (an SVG sprite's `<use>`), which loads and runs nothing
        i(
            CrossSiteScripting,
            "srcdoc",
            5.0,
            r##"\b(srcdoc|formaction)\s*=|\bxlink:href\s*=\s*(['"]\s*)?[^\s'"#]"##,
        ),
        i(
            CrossSiteScripting,
            "css_expression",
            4.0,
            r"expression\s*\(|-moz-binding|\bbehavior\s*:",
        ),
        i(
            CrossSiteScripting,
            "data_uri_html",
            5.0,
            r"data\s*:\s*(text/html|text/javascript|application/javascript)",
        ),
        i(
            CrossSiteScripting,
            "html_breakout",
            4.0,
            r#"['"]\s*/?>\s*<"#,
        ),
        i(
            CrossSiteScripting,
            "attribute_breakout_handler",
            7.0,
            r##"["'`]\s*/?\s*(on[a-z]{3,40}|formaction|srcdoc)\s*=|["'`]\s*/?\s*xlink:href\s*=\s*(['"]\s*)?[^\s'"#]"##,
        ),
        i(
            CrossSiteScripting,
            "generic_event_handler",
            4.0,
            r#"(^|[\s"'/;])on[a-z]{3,40}\s*="#,
        ),
        i(
            CrossSiteScripting,
            "js_bracket_global",
            7.0,
            r#"\b(window|self|top|parent|globalthis|frames|document|content|opener)\s*\)?\s*\[\s*['"`]"#,
        ),
        // `top[/al/.source+/ert/.source](1)`, `self[8680439..tostring(30)](1)`: a global
        // function called by a name the payload computes, so that no name shows
        i(
            CrossSiteScripting,
            "js_computed_global_call",
            7.0,
            r#"\b(window|self|top|parent|globalthis|frames)\s*\)?\s*\[[^\[\]\s]*[+(/'"`][^\[\]\s]*\]\s*\("#,
        ),
        // `48e71;alert(1)//x`, `}alert(1);{//`: a value that starts by ending the page's
        // script statement or block (one token, then `;` or `}`), calls, and comments out
        // or opens a block for the rest of the page's line. Code (`f(){ x(); } alert(…);
        // // done`) opens what it closes, so it doesn't start that way.
        i(
            CrossSiteScripting,
            "js_statement_breakout",
            4.0,
            r"^[^\s(){};]{0,40}[;}]\s*(alert|prompt|confirm)\s*(\.\s*(call|apply)\s*)?\([^()]{0,100}\)\s*;?\s*(//|<!--|\{)",
        ),
        i(
            CrossSiteScripting,
            "js_cookie_domain",
            3.0,
            r"\bdocument\s*\.\s*(cookie|domain)\b",
        ),
        i(
            CrossSiteScripting,
            "js_call_without_parens",
            7.0,
            r"\.\s*(call|apply|bind)\s*`[^`]*\$\{|`[^`]*\$\{\s*(alert|prompt|confirm|eval|navigation\s*\.\s*navigate|fetch|import)\b",
        ),
        i(
            CrossSiteScripting,
            "js_call_value",
            4.0,
            r"^\s*(alert|prompt|confirm|eval|settimeout|setinterval|execscript)\s*(\.\s*(call|apply|bind)\s*)?[(`]",
        ),
        i(
            CrossSiteScripting,
            "jsfuck",
            7.0,
            r"!\s*!\s*\[\s*\]|\(\s*!\s*\[\s*\]\s*\+?\s*\[\s*\]\s*\)|\[\s*\]\s*\[\s*\(",
        ),
        i(
            CrossSiteScripting,
            "namespaced_tag",
            8.0,
            r"<\s*[a-z][\w-]*\s*:\s*(script|vmlframe|iframe|object|embed|svg|img|style|link|meta|base|form|image|animate|set|handler)\b",
        ),
        i(
            CrossSiteScripting,
            "xhtml_namespace",
            5.0,
            r#"xmlns(:[\w-]+)?\s*=\s*['"]?\s*https?://www\.w3\.org/1999/xhtml"#,
        ),
        i(
            CrossSiteScripting,
            "css_script_url",
            7.0,
            r#"url\s*\(\s*['"]?\s*(javascript|vbscript|livescript)\b"#,
        ),
    ]
}
