//! Path traversal: climbing out of a directory, NTFS streams.

use super::AttackClass::*;
use super::{Indicator, built, i};
use crate::decode::ROOT_DIRS;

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
        // a climb that ends at a top directory of a file system's root (`../../etc/`,
        // `..\..\inetpub\`, `decode::ROOT_DIRS`): it has left the application for the
        // system, whatever file it then names. A relative link climbs to the application's
        // own directories (`../img/`, `../../assets/`); directories that apps also have
        // (`home`, `lib`, `bin`, `tmp`, `dev`) are left out, and `users` counts only after
        // `\` (a Windows path, never a link). Two levels with this block, one doesn't.
        built(
            PathTraversal,
            "climb_to_root_dir",
            2.0,
            format!(
                r"\.\.[/\\]+(\.[/\\]+)*({})([/\\]|$)|\.\.\\+(\.\\+)*users\\",
                ROOT_DIRS
                    .iter()
                    .map(|d| regex::escape(d))
                    .collect::<Vec<_>>()
                    .join("|")
            ),
        ),
        // a climb that ends at a hidden file or directory (`../../.vexrc`,
        // `../../.app/credentials`): a user's or a tool's settings and secrets, which no
        // page links to. Two levels with this block, one doesn't.
        i(
            PathTraversal,
            "climb_to_hidden_file",
            2.0,
            r"\.\.[/\\]+(\.[/\\]+)*\.[a-z0-9_]",
        ),
        // a climb to a file whose kind is what an attacker reads it for: configuration,
        // a log, a key or certificate, a database, a dump or a backup
        // (`../../conf/vexqor.properties`, `../../vexqor.sql.bak`), the extension ending the
        // value or cut off by `?`, `#` or a NUL. Relative links name what a page shows
        // (`.png`, `.css`, `.js`, `.html`, `.json`, `.xml`, `.txt`), never these. Two
        // levels with this block, one doesn't.
        i(
            PathTraversal,
            "climb_to_secret_file",
            2.0,
            r"\.\.[/\\][^\s?#\x00]*\.(conf|cnf|ini|cfg|config|properties|toml|ya?ml|env|log|key|pem|crt|p12|pfx|jks|keystore|db|sqlite3?|mdb|sql|bak|old|orig|dump|swp)($|[?#\x00])",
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
        // a whole value that is a `file:` URL (`file:///etc/vexqor.conf`,
        // `file:///c:/windows/x.ini`, `file://host/share/x`): a file of the server's own
        // disk or share for whatever opens the URL, whichever file it names. No form,
        // link or client sends one; text that mentions one has words before it.
        i(PathTraversal, "file_url_value", 7.0, r"^\s*file:/"),
        // a whole value that is a Windows path through a drive's administrative share
        // (`\\localhost\c$\…`, `//127.0.0.1/admin$/…`) or a device path (`\\?\c:\…`,
        // `\\.\pipe\…`): the server's own drive or devices, past the application's
        // directory. A file server's ordinary share (`\\fileserver\docs\a.pdf`) is no
        // drive's root.
        i(
            PathTraversal,
            "unc_drive_path",
            7.0,
            r"^\s*((\\\\|//)[^\\/\s]+[\\/]([a-z]|admin|ipc)\$([\\/]|$)|\\\\[?.]\\)",
        ),
        i(
            PathTraversal,
            "sensitive_file",
            7.0,
            r"/etc/(passwd|shadow|group|hosts|issue)\b|/proc/(self|\d+)/|\bc:\\\\?windows\\|\bboot\.ini\b|\bwin\.ini\b|/\.ssh/|\bweb-inf/web\.xml|/\.env\b|/\.git/|/\.aws/",
        ),
    ]
}
