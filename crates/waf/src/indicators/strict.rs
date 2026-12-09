//! The strict indicators: they count from paranoia level 2 (`[waf] paranoia = 2`).

use super::AttackClass::*;
use super::{Indicator, strict};

pub(super) fn level_2() -> Vec<Indicator> {
    vec![
        // `$a(1)`, `$f('x')`: a PHP variable function call (jQuery's `$(` has no name)
        strict(
            PhpInjection,
            "php_variable_call",
            7.0,
            r"\$[a-z_]\w*(\s*\[[^\]]{0,40}\])*\s*\(",
        ),
        // `opcache.jit=…`, `allow_url_include=1`: a PHP ini directive being set
        strict(
            PhpInjection,
            "php_ini_directive",
            7.0,
            r"\b(allow_url_include|allow_url_fopen|auto_prepend_file|auto_append_file|disable_functions|open_basedir|safe_mode|opcache\.[a-z_]+|zend\.[a-z_]+|session\.save_path)\s*=",
        ),
        // `<(cmd)`, `>(cmd)`: Bash process substitution
        strict(
            CommandInjection,
            "shell_process_substitution",
            7.0,
            r"[<>]\(\s*[a-z]",
        ),
        // `cat<<<ifconfig`: a here-string feeding a command (and PHP's heredoc)
        strict(CommandInjection, "shell_here_string", 7.0, r"[a-z]\s*<<<"),
        // `function() {`, `module.exports=`, `require(`: Node.js code
        strict(
            CodeInjection,
            "node_code",
            7.0,
            r"\bfunction\s*\([^)]{0,40}\)\s*\{|\bmodule\.exports\s*=|\bprocess\.(env|mainmodule|binding)\b|\brequire\s*\(\s*['\x22]",
        ),
        // `[php]…[/php]`: BBCode in forums, PHP for some template engines
        strict(PhpInjection, "php_bbcode_tag", 7.0, r"\[/?php\]"),
        // `~+`, `~-1`: Bash's directory stack and working directories
        strict(
            CommandInjection,
            "shell_tilde_expansion",
            7.0,
            r"(^|[\s;|&(])~[+-]\d*(\s|$|[;|&)])",
        ),
        // `{l,-lh}s`, `{cat,/etc/passwd}`: brace expansion builds a command
        strict(
            CommandInjection,
            "shell_brace_expansion",
            7.0,
            r"\{[^\s{}]*,[^\s{}]*\}",
        ),
        // `${cmd}`, `${IFS}`: a shell parameter expansion (and a JS template literal)
        strict(
            CommandInjection,
            "shell_parameter_expansion",
            7.0,
            r"\$\{[a-z_][a-z0-9_]*\}",
        ),
        // `onabc=` anywhere: an event handler attribute outside a tag (query names too)
        strict(
            CrossSiteScripting,
            "event_attribute_anywhere",
            7.0,
            r#"(^|[\s"'/;])on[a-z]{3,40}\s*="#,
        ),
        // `window.location`, `document.cookie`: a DOM property on its own
        strict(
            CrossSiteScripting,
            "dom_property",
            7.0,
            r"\b(window\.location|document\.cookie|document\.domain|document\.write|localstorage\.|sessionstorage\.)",
        ),
        // `<style>@import 'http://…'`: a stylesheet fetched into the page
        strict(
            CrossSiteScripting,
            "style_import",
            7.0,
            r"<\s*style\b[^>]*>[\s\S]{0,300}@import",
        ),
        // `while(true);`, `while(!``);`: an endless loop for a Node.js event loop
        strict(
            CodeInjection,
            "endless_loop",
            7.0,
            r"\bwhile\s*\(\s*(!\s*``|true|[+-]?infinity|-?\d+|!0|!\[\]|this|new\s+\w+|\[\]|\{\})\s*\)\s*(;|\{\s*\})",
        ),
    ]
}
