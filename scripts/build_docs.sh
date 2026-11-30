#!/usr/bin/env bash
# Builds the documentation site (docs/ as an mdBook, book.toml) into target/book, then
# points the links that leave docs/ (CHANGELOG, example configs, deploy files) at GitHub,
# and fails if any link inside the site leads nowhere.
#
#   scripts/build_docs.sh            # mdbook from PATH, or the peaceiris/mdbook image
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_URL="https://github.com/HeewaDev/pattern-guard/blob/main"
if command -v mdbook >/dev/null; then
  mdbook build
else
  runner=$(command -v podman || command -v docker)
  "$runner" run --rm --security-opt label=disable -v "$PWD:/book" -w /book \
    docker.io/peaceiris/mdbook:v0.4.40 build
fi
python3 - "$REPO_URL" <<'PY'
import glob, os, re, sys
repo_url, root = sys.argv[1], "target/book"
broken = []
for page in glob.glob(f"{root}/**/*.html", recursive=True):
    rel_dir = os.path.relpath(os.path.dirname(page), root)
    html = open(page, encoding="utf-8").read()
    def fix(m):
        href = m.group(1)
        if re.match(r"^[a-z]+:|^//|^#", href):
            return m.group(0)
        path, _, frag = href.partition("#")
        # where the link points in the repository (the site's root is docs/)
        repo_path = os.path.normpath(os.path.join("docs", rel_dir, path))
        if repo_path.startswith("docs" + os.sep) or repo_path == "docs":
            if not os.path.exists(os.path.normpath(os.path.join(root, rel_dir, path))):
                broken.append(f"{page}: {href}")
            return m.group(0)
        if repo_path.endswith(".html") and os.path.exists(repo_path[:-5] + ".md"):
            repo_path = repo_path[:-5] + ".md"
        return f'href="{repo_url}/{repo_path}' + (f"#{frag}" if frag else "") + '"'
    out = re.sub(r'href="([^"]+)"', fix, html)
    if out != html:
        open(page, "w", encoding="utf-8").write(out)
if broken:
    print("links that lead nowhere:", *broken, sep="\n  ")
    sys.exit(1)
print("docs site built in target/book")
PY
