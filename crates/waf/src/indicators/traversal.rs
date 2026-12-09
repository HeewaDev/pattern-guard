//! Path traversal: climbing out of a directory, NTFS streams.

use super::AttackClass::*;
use super::{Indicator, i};

pub(super) fn traversal() -> Vec<Indicator> {
    vec![
        // ---- path traversal ----
        i(PathTraversal, "dotdot", 3.0, r"\.\.[/\\]"),
        // levels are counted as the file system resolves them: a run of separators is
        // one (`..//`, `..\/`) and `./` stays put (`./.././../`), so padding the steps
        // doesn't make a deep climb look shallow
        i(
            PathTraversal,
            "dotdot_multi",
            3.0,
            r"(\.\.[/\\]+(\.[/\\]+)*){2,}",
        ),
        i(
            PathTraversal,
            "dotdot_deep",
            2.0,
            r"(\.\.[/\\]+(\.[/\\]+)*){4,}",
        ),
        // a file's NTFS stream (`index.php::$DATA`, `web.config:x:$DATA`) or a
        // directory's (`admin::$INDEX_ALLOCATION`): Windows opens the file or directory
        // itself, but IIS and extension filters see another name, so the server hands out
        // a script's source or a directory it protects. No form or link names a stream;
        // PHP's static properties (`self::$data`, `\App\User::$data`) have no file
        // extension before them.
        i(
            PathTraversal,
            "ntfs_stream",
            7.0,
            r"[\w-]\.[a-z0-9]{1,8}:\w*:\$data(?-u:\b)|:\$index_allocation(?-u:\b)",
        ),
        i(
            PathTraversal,
            "sensitive_file",
            7.0,
            r"/etc/(passwd|shadow|group|hosts|issue)\b|/proc/(self|\d+)/|\bc:\\\\?windows\\|\bboot\.ini\b|\bwin\.ini\b|/\.ssh/|\bweb-inf/web\.xml|/\.env\b|/\.git/|/\.aws/",
        ),
    ]
}
