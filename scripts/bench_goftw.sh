#!/usr/bin/env bash
# OWASP CRS regression tests through the official runner, go-ftw, against the running
# gateway (prevent mode, WAF at its defaults, every per-client layer off). Reproduces the
# go-ftw section of docs/BENCHMARKS.md end to end and prints its numbers.
#
#   scripts/bench_goftw.sh
#
# * CRS tests: the commit pinned in scripts/fetch_eval_data.sh (run first if missing).
# * go-ftw v2.3.0 (Apache-2.0), the version that CRS commit's own CI pins; the release
#   archive for this machine (Linux x86-64 or macOS arm64) is checked against its sha256
#   below, from the release's ftw-checksums.txt.
# * Cloud mode: go-ftw judges by HTTP status (403 blocked; 200/404/405 let through).
#   tools/eval/goftw/cloud_overrides.py gives every stage without a declared status the
#   one cloud mode expects (see there why), and selects the rules crs_eval --pl 1 scores:
#   request categories 913-944, paranoia level 1.
# * Also runs a control (go-ftw straight at the stub upstream, no gateway), cloud mode as
#   shipped (no overrides: it checks almost nothing) and our own harness, crs_eval --pl 1,
#   and explains where go-ftw and crs_eval disagree.
#
# Ports 28090 (gateway), 28091 (stub upstream), 28092 (admin). Output in
# tools/eval/data/goftw/ (git-ignored). Needs curl, python3 with PyYAML, cargo.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DATA="$ROOT/tools/eval/data"
HERE="$ROOT/tools/eval/goftw"
RUN="$DATA/goftw/run"
GOFTW_VERSION=2.3.0
case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) GOFTW_OS=linux_amd64 GOFTW_SHA256=f8824b8850afae31429a8eeaf3a8c1f5178c318180b254eb3cecb1084222c26b ;;
    Darwin-arm64) GOFTW_OS=darwin_arm64 GOFTW_SHA256=9af996e076a409b35da1c139e943c28d83bff92db494b31b44da22c46f6c89cb ;;
    *) echo "no pinned go-ftw build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
GOFTW_DIR="$DATA/tools/go-ftw-$GOFTW_VERSION-$GOFTW_OS"
CRS_DIR="$DATA/sources/coreruleset"
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}

if [[ ! -d "$CRS_DIR/tests/regression/tests" || ! -s "$DATA/crs_tests.jsonl" ]]; then
    "$ROOT/scripts/fetch_eval_data.sh"
fi

# --- go-ftw, pinned and verified ----------------------------------------------------------
tarball="$DATA/sources/go-ftw/ftw_${GOFTW_VERSION}_${GOFTW_OS}.tar.gz"
if [[ ! -s "$tarball" ]]; then
    mkdir -p "$(dirname "$tarball")"
    curl -fsSL --retry 3 -A "eval-client/1.0" -o "$tarball.part" \
        "https://github.com/coreruleset/go-ftw/releases/download/v$GOFTW_VERSION/ftw_${GOFTW_VERSION}_${GOFTW_OS}.tar.gz"
    mv "$tarball.part" "$tarball"
fi
if command -v sha256sum >/dev/null; then sum=$(sha256sum "$tarball"); else sum=$(shasum -a 256 "$tarball"); fi
[[ "${sum%% *}" == "$GOFTW_SHA256" ]] || { echo "go-ftw archive: sha256 mismatch" >&2; exit 1; }
mkdir -p "$GOFTW_DIR"
tar -xzf "$tarball" -C "$GOFTW_DIR" ftw
FTW="$GOFTW_DIR/ftw"

# --- build ----------------------------------------------------------------------------------
# (two commands: with `--bin crs_eval` in one, cargo builds only that binary and the gateway
# would be whatever was built last)
cargo build -q --release -p pattern-guard-gateway
cargo build -q --release -p pattern-guard-eval --bin crs_eval
GATEWAY="$ROOT/target/release/pattern-guard-gateway"

# --- run directory: the configs, the overrides, the include list --------------------------
rm -rf "$RUN"
mkdir -p "$RUN"
cp "$HERE/gateway.toml" "$HERE/engine.toml" "$RUN/"
python3 -I "$HERE/cloud_overrides.py" "$CRS_DIR" "$DATA/crs_tests.jsonl" \
    "$RUN/cloud-overrides.yaml" "$RUN/include.txt"
sed 's/port: 28090/port: 28091/' "$HERE/ftw.yaml" >"$RUN/ftw-control.yaml"

for port in 28090 28091 28092; do
    if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
        echo "Port $port is already in use: stop what listens there first." >&2
        exit 1
    fi
done
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
python3 -I "$ROOT/tools/eval/gotestwaf/upstream.py" 28091 >"$RUN/upstream.log" 2>&1 &
pids+=($!)
(cd "$RUN" && exec "$GATEWAY" --config gateway.toml) >"$RUN/gateway.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 100); do
    curl -fs -o /dev/null -H 'Host: localhost' http://127.0.0.1:28090/ && break
    sleep 0.1
done
kill -0 "${pids[1]}" || { cat "$RUN/gateway.log" >&2; exit 1; }

ftw_run() { # CONFIG LOG [extra go-ftw flags]
    local config=$1 log=$2
    shift 2
    (cd "$RUN" && "$FTW" run --cloud --config "$config" "$@" \
        -d "$CRS_DIR/tests/regression/tests" --include "$(cat include.txt)" --debug) >"$log" 2>&1 || true
}
echo "Running go-ftw $GOFTW_VERSION against the gateway …"
ftw_run "$HERE/ftw.yaml" "$RUN/ftw.log" --overrides cloud-overrides.yaml
echo "Running go-ftw against the stub upstream (control, no gateway) …"
ftw_run "$RUN/ftw-control.yaml" "$RUN/ftw-control.log" --overrides cloud-overrides.yaml
echo "Running go-ftw's cloud mode as shipped (no status overrides) …"
ftw_run "$HERE/ftw.yaml" "$RUN/ftw-as-shipped.log"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: localhost' http://127.0.0.1:28090/)
echo "After the run, GET / answers $code (must be 200: the client was not banned)"

DUMP=1 "$ROOT/target/release/crs_eval" "$DATA/crs_tests.jsonl" --pl 1 >"$RUN/crs_eval-pl1.txt"

echo
python3 -I "$HERE/summarise.py" "$RUN/ftw.log" "$DATA/crs_tests.jsonl" "$RUN/decisions.jsonl" \
    "$RUN/crs_eval-pl1.txt" "$RUN/summary.json"
echo
echo "Control (go-ftw straight at the stub upstream, no gateway):"
python3 -I "$HERE/summarise.py" "$RUN/ftw-control.log" "$DATA/crs_tests.jsonl" /dev/null \
    "$RUN/crs_eval-pl1.txt" "$RUN/summary-control.json" | sed -n '2,3p'
echo
echo "go-ftw's cloud mode as shipped (only stages that declare a status are checked):"
python3 -I "$HERE/summarise.py" "$RUN/ftw-as-shipped.log" "$DATA/crs_tests.jsonl" /dev/null \
    "$RUN/crs_eval-pl1.txt" "$RUN/summary-as-shipped.json" | sed -n '2,3p'
echo
echo "crs_eval --pl 1 (our own harness, same tests):"
grep -v '^dump' "$RUN/crs_eval-pl1.txt" | grep -E 'attack categories|PL1:'
