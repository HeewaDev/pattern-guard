#!/usr/bin/env bash
# No tracked file over 500 lines (docs/architecture/layout.md). Files that were over it when
# the rule came in are listed in scripts/file-lines-allowlist.txt ("<lines> <path>", their size
# then): a listed file may only shrink, and must leave the list once it is at or under the
# limit. New files are never listed. CHANGELOG.md is left out: a log only grows, so it is
# split by release instead (older releases move out when one ships).
#
#   scripts/check_file_lines.sh            exit 0 = every file keeps the rule
#   scripts/check_file_lines.sh --list     print the files over the limit (to seed the list)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
LIMIT=500
ALLOW=scripts/file-lines-allowlist.txt

# "<lines> <path>" for every tracked text file the rule covers.
counts() {
    git ls-files | grep -E '\.(rs|ts|tsx|js|py|sh|toml|yml|yaml|md)$' |
        grep -vE '^(tools/eval/data/|fuzz/seeds/|CHANGELOG\.md$)' |
        while IFS= read -r f; do
            [[ -f "$f" ]] && printf '%s %s\n' "$(wc -l <"$f" | tr -d ' ')" "$f"
        done
}

if [[ "${1:-}" == --list ]]; then
    counts | awk -v limit="$LIMIT" '$1 > limit' | sort -k2
    exit 0
fi

counts | awk -v limit="$LIMIT" -v allow="$ALLOW" '
    BEGIN {
        while ((getline line < allow) > 0) {
            if (line ~ /^[ \t]*(#|$)/) continue
            split(line, a, " ")
            max[a[2]] = a[1]; listed++
        }
    }
    {
        n = $1; f = $2; seen[f] = 1
        if (n > limit) {
            if (!(f in max)) {
                printf "%s: %d lines, over the %d-line limit (split it: docs/architecture/layout.md)\n", f, n, limit
                bad = 1
            } else if (n > max[f]) {
                printf "%s: %d lines, grew past the %d it is listed with (it may only shrink)\n", f, n, max[f]
                bad = 1
            }
        } else if (f in max) {
            printf "%s: %d lines, under the limit now: remove it from %s\n", f, n, allow
            bad = 1
        }
    }
    END {
        for (f in max) if (!(f in seen)) {
            printf "%s: listed in %s but gone: remove it\n", f, allow
            bad = 1
        }
        if (!bad) printf "file lines: every file within %d lines or listed (%d listed)\n", limit, listed
        exit bad
    }'
