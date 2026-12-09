//! PHP code injection.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn php() -> Vec<Indicator> {
    vec![
        // ---- PHP code injection ----
        i(PhpInjection, "php_open_tag", 5.0, r"<\?(php\b|=)"),
        // Smarty's `{php}…{/php}` block (templates before 3.1 run it as PHP): a template
        // injection that needs no `<?`
        i(PhpInjection, "php_smarty_tag", 7.0, r"\{php\}"),
        i(
            PhpInjection,
            "php_tag_with_code",
            7.0,
            r"<\?(php\b|=|\s)\s*(echo\b|print\b|\$\w|[a-z_]\w*\s*\()",
        ),
        // a high-risk PHP function called with a string, variable or number, or with none,
        // comments allowed before the parenthesis (`exec/*x*/('id')`); prose puts words
        // in parentheses (`the system (as designed)`)
        i(
            PhpInjection,
            "php_high_risk_call",
            7.0,
            r#"\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|assert|create_function|call_user_func(_array)?)\s*(/\*.*?\*/\s*)*\(\s*(["'$\d]|\))"#,
        ),
        // `<?=` is PHP's echo: any expression after it (`<?= "x"`, `<?=1;echo 1;`) is code
        i(PhpInjection, "php_short_echo", 2.0, r#"<\?=\s*(["'(\[\d])"#),
        i(
            PhpInjection,
            "php_tag_with_execution",
            8.0,
            r"<\?(php\b|=|\s)[\s\S]{0,300}?(`|\b(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec|eval|assert|include|require|include_once|require_once|base64_decode|file_put_contents|fwrite|fputs)\s*\()",
        ),
        i(
            PhpInjection,
            "php_superglobal",
            3.0,
            r"\$_(get|post|request|cookie|server|files|env|session)\b",
        ),
        // PHP's own stream wrappers, every one an `include`/`fopen` accepts: `php://` I/O
        // streams, compression and archive readers (`zip://upload.jpg#shell.php`), SSH2.
        // No browser, app or other language sends these scheme names.
        i(
            PhpInjection,
            "php_stream_wrapper",
            7.0,
            r"\bphp://(filter|input|fd|memory|temp|stdin|stdout|stderr|output)|\bdata://text/plain|\b(compress\.zlib|compress\.bzip2|glob|zip|rar|ogg|ssh2\.(shell|exec|tunnel|sftp|scp))://",
        ),
        // a `data:` URI whose base64 content starts with PHP's open tag (`PD9w` is
        // `<?p`, `PD89` `<?=`, `PD8g` `<? `), with or without `//` (PHP's `include`
        // opens both, `data:text/plain;base64,PD9waHAg…`): code to run, whatever media
        // type it claims. An image, a font or a text file starts otherwise.
        i(
            PhpInjection,
            "php_data_uri",
            7.0,
            r"\bdata:(//)?[^,;\s]*(;[^,;\s]*)*;base64,(pd9w|pd89|pd8g)",
        ),
        // PHP filter-chain RCE (2022): `convert.iconv.UTF8.CSISO2022KR|convert.base64-decode…`
        // builds code out of charset conversions; the pieces mean nothing outside PHP filters
        i(
            PhpInjection,
            "php_filter_chain",
            7.0,
            r"\bconvert\.iconv\.[a-z0-9_:-]+\.[a-z0-9_:-]+|\bconvert\.(base64|quoted-printable)-(en|de)code\|",
        ),
        i(
            PhpInjection,
            "php_serialized_object",
            7.0,
            r#"\bo:\d+:"[a-z0-9_\\]+":\d+:\{"#,
        ),
        i(
            PhpInjection,
            "php_obfuscated_call",
            7.0,
            r#"["'](system|exec|passthru|shell_exec|assert|eval|popen|proc_open|pcntl_exec)["']\s*\(|\(\s*["']?(system|exec|passthru|shell_exec|assert|popen|proc_open)["']?\s*\)\s*\(|\[\s*["']?(system|exec|passthru|shell_exec|assert|popen|proc_open)["']?\s*\](\s*\[[^\]]*\])*\s*\("#,
        ),
        i(
            PhpInjection,
            "php_variable_function",
            4.0,
            r#"\$\{?[\w$]+\}?(\s*(\[[^\]]{0,40}\]|\{[^}]{0,40}\}))*\s*\(|\$\{\s*[$'"]"#,
        ),
        i(
            PhpInjection,
            "script_upload",
            7.0,
            r#"filename\s*=\s*"?[^"\r\n]*\.(php\d?|phtml|phar|pht|phps|asp|aspx|jsp|jspx|cgi)"?(\s|;|$)"#,
        ),
        i(
            PhpInjection,
            "php_dangerous_call",
            4.0,
            r"\b(eval|assert|system|passthru|shell_exec|popen|proc_open|pcntl_exec|create_function|call_user_func(_array)?)\s*\(",
        ),
    ]
}
