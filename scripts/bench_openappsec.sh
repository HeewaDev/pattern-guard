#!/usr/bin/env bash
# open-appsec WAF Comparison Project (WCP) against the running gateway: its ~1 million
# recorded legitimate requests (false positives) and its 73 924 malicious ones (attacks
# blocked), sent and judged by the project's own code. Reproduces the results
# in docs/benchmarks/openappsec.md end to end and prints its numbers.
#
#   scripts/bench_openappsec.sh                     both data sets, [waf] paranoia 1 and 2
#   PARANOIA=1 SETS=Malicious scripts/bench_openappsec.sh
#   FAST=1 scripts/bench_openappsec.sh              the project's --fast sample (15 % of each
#                                                   file, its fixed seed 42)
#   WORKERS=4 …                                     the project's --max-workers (here 32)
#   HALF=dev PARANOIA=1 SETS=Legitimate …           only the development half of the recorded
#                                                   sites (HALF=holdout: the other half; see
#                                                   tools/eval/openappsec/split.py). Runs and
#                                                   summaries go to runs-<half>/, results-<half>/
#   PORT=28083 PARANOIA=2 …                         other ports (gateway PORT, upstream
#                                                   PORT+1, admin PORT+2): two paranoia
#                                                   levels can run side by side
#
# * Data: downloads.openappsec.io (legitimate: Apache-2.0; malicious: MGM's payload
#   collection, mostly MIT), checked against the sha256 sums below, extracted into the
#   git-ignored tools/eval/data/openappsec/. Never vendored. HOLD-OUT data: measure only.
# * Tool: the project's container image, pinned by digest. wcp_driver.py runs the project's
#   runner without its PDF step, once per data set, so each run's decision log holds one set.
# * Gateway: tools/eval/openappsec/gateway.toml (prevent mode, WAF defaults, every
#   per-client layer off, decision log masked); paranoia 2 edits only `paranoia`.
# * 27 934 recorded requests carry a Content-Length but no body: the project's client sends
#   them so, the server waits for the body, and each ends after three 0.5 s timeouts with
#   status 0, which the project leaves out of its rates. With its default 4 workers that
#   alone takes ~3.5 h per run, so this script uses 32; concurrency doesn't change a verdict.
#   The legitimate set then takes ~1 h per paranoia level (the two can run side by side).
#
# Ports 28080 (gateway), 28081 (stub upstream), 28082 (admin) unless PORT is set. Needs
# curl, podman, python3, cargo and ~23 GB of disk: 8 GB of data, and each legitimate run
# keeps the project's results database (~7 GB, the recorded requests with their cookies)
# in runs/<run>/results/db/; delete it once the summary is written.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DATA="$ROOT/tools/eval/data"
HERE="$ROOT/tools/eval/openappsec"
OA="$DATA/openappsec"
# The project's image (github.com/openappsec/waf-comparison-project, Apache-2.0). Its /app
# request loop (config, helper, wafs, runner) is that repository at commit
# 8ec8263eebba76816601f7c7052f8ffb83e31312 but for CRLF line endings (checked 2026-12-01).
WCP_IMAGE=ghcr.io/openappsec/waf-comparison-project@sha256:920aed082096b6b8d854ae7ec00257534e299cb70e1341a8f91fd9106641d0ee
declare -A URL=(
    [Legitimate]=https://downloads.openappsec.io/waf-comparison-project/legitimate.zip
    [Malicious]=https://downloads.openappsec.io/waf-comparison-project/malicious.zip
)
declare -A SHA256=(
    [Legitimate]=58faee18c54229759287a574f6f8cb1e3b951fa135e403ea9a679d2b18efd778
    [Malicious]=131314e5c13b07ec686e6b16b8010008063d977b5ff8eb552819c138c00b7b2b
)
PARANOIA=${PARANOIA:-1 2}
SETS=${SETS:-Malicious Legitimate}
# HALF: the legitimate set's sites are split in two (split.py). The development half may be
# read and tuned on; the hold-out half is only ever measured.
HALF=${HALF:-}
RUNS="$OA/runs${HALF:+-$HALF}"
WORKERS=${WORKERS:-32}
FAST=${FAST:-}
PORT=${PORT:-28080}
UP_PORT=$((PORT + 1))
ADMIN_PORT=$((PORT + 2))
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-6}

# --- data, verified ---------------------------------------------------------------------------
fetch() { # URL SHA256 OUT
    if [[ ! -s "$3" ]]; then
        mkdir -p "$(dirname "$3")"
        curl -fSL --retry 3 -A "eval-client/1.0" -o "$3.part" "$1"
        mv "$3.part" "$3"
    fi
    local sum
    if command -v sha256sum >/dev/null; then sum=$(sha256sum "$3"); else sum=$(shasum -a 256 "$3"); fi
    [[ "${sum%% *}" == "$2" ]] || { echo "$3: sha256 mismatch" >&2; exit 1; }
}
for set in $SETS; do
    zip="$DATA/sources/openappsec/zips/${set,,}.zip"
    fetch "${URL[$set]}" "${SHA256[$set]}" "$zip"
    if [[ ! -f "$OA/datasets/$set/.complete" ]]; then
        rm -rf "${OA:?}/datasets/$set"
        mkdir -p "$OA/datasets"
        python3 -I -m zipfile -e "$zip" "$OA/datasets/"
        touch "$OA/datasets/$set/.complete"
    fi
done
# The image is built for x86-64 only. On macOS podman runs containers in a Linux VM, whose
# own loopback is not the Mac's: there the container reaches the gateway through
# host.containers.internal instead of the host network, and volumes are not relabelled.
# On an Apple-silicon Mac the image runs under emulation and crashes loading DuckDB
# (2026-12-10): run this script on Linux x86-64.
if [[ "$(uname -s)" == Darwin ]]; then
    NET=(--security-opt label=disable) GW_HOST=host.containers.internal Z='' z=''
else
    NET=(--network host) GW_HOST=127.0.0.1 Z=':Z' z=',z'
fi
podman image exists "$WCP_IMAGE" || podman pull -q --platform linux/amd64 "$WCP_IMAGE" >/dev/null

# --- build ----------------------------------------------------------------------------------
cargo build -q --release -p pattern-guard-gateway
GATEWAY="$ROOT/target/release/pattern-guard-gateway"

pids=()
CONTAINER="pattern-guard-wcp-$$"
cleanup() {
    podman rm -f "$CONTAINER" >/dev/null 2>&1 || true
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
}
trap cleanup EXIT

run_one() { # PARANOIA SET
    local pl=$1 set=$2 run="$RUNS/pl$1-$2" data="$OA/datasets/$2"
    if [[ -n "$HALF" && "$set" == Legitimate ]]; then
        data="$OA/datasets-$HALF/Legitimate"
        python3 -I "$HERE/split.py" "$OA/datasets/Legitimate" "$HALF" "$data"
    fi
    for port in "$PORT" "$UP_PORT" "$ADMIN_PORT"; do
        if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
            echo "Port $port is already in use: stop what listens there first." >&2
            exit 1
        fi
    done
    rm -rf "$run"
    mkdir -p "$run/results/datasets/Legitimate" "$run/results/datasets/Malicious"
    cp "$HERE/gateway.toml" "$HERE/engine.toml" "$run/"
    sed -e "s/^paranoia = 1\$/paranoia = $pl/" -e "s/127.0.0.1:28080/127.0.0.1:$PORT/" \
        -e "s/127.0.0.1:28081/127.0.0.1:$UP_PORT/" -e "s/127.0.0.1:28082/127.0.0.1:$ADMIN_PORT/" \
        "$HERE/gateway.toml" >"$run/gateway.toml"
    grep -q "^paranoia = $pl\$" "$run/gateway.toml"
    python3 -I "$ROOT/tools/eval/gotestwaf/upstream.py" "$UP_PORT" >"$run/upstream.log" 2>&1 &
    local up=$!
    (cd "$run" && exec "$GATEWAY" --config gateway.toml) >"$run/gateway.log" 2>&1 &
    local gw=$!
    pids=("$up" "$gw")
    for _ in $(seq 1 100); do
        curl -fs -o /dev/null "http://127.0.0.1:$PORT/" && break
        sleep 0.1
    done
    kill -0 "$gw" || { cat "$run/gateway.log" >&2; exit 1; }
    kill -0 "$up" || { cat "$run/upstream.log" >&2; exit 1; }
    code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/")
    [[ "$code" == 200 ]] || { echo "GET / through the gateway answers $code, not 200" >&2; exit 1; }
    echo "== [waf] paranoia = $pl, $set: running the WCP image ($WORKERS workers${FAST:+, --fast}) …"
    local start=$SECONDS
    podman run --rm --name "$CONTAINER" "${NET[@]}" --userns=keep-id --platform linux/amd64 \
        -v "$run/results:/app/results$Z" \
        -v "$data:/app/results/datasets/$set:ro$z" \
        -v "$HERE/wcp_driver.py:/opt/wcp/wcp_driver.py:ro$z" \
        --entrypoint python "$WCP_IMAGE" /opt/wcp/wcp_driver.py \
        "pattern-guard paranoia $pl" "http://$GW_HOST:$PORT" "$WORKERS" ${FAST:+--fast} \
        >"$run/wcp.log" 2>&1 || { tail -n 20 "$run/wcp.log"; exit 1; }
    echo "   $((SECONDS - start)) s"
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/")
    echo "   after the run, GET / answers $code (must be 200: the client was not banned)"
    sleep 2 # let the decision log drain
    kill "$gw" "$up"
    wait "$gw" "$up" 2>/dev/null || true
    pids=()
    python3 -I "$HERE/causes.py" "$run/decisions.jsonl" 20 --json "$run/causes.json" >"$run/causes.txt"
}

for pl in $PARANOIA; do
    for set in $SETS; do
        run_one "$pl" "$set"
    done
done

echo
mkdir -p "$OA/results${HALF:+-$HALF}"
python3 -I "$HERE/summarise.py" "$RUNS" --json "$OA/results${HALF:+-$HALF}/run" # counts and causes, no values
for pl in $PARANOIA; do
    if [[ -s "$RUNS/pl$pl-Legitimate/causes.txt" ]]; then
        echo
        echo "## Legitimate requests the gateway refused, [waf] paranoia = $pl (decision log, masked)"
        cat "$RUNS/pl$pl-Legitimate/causes.txt"
    fi
done
