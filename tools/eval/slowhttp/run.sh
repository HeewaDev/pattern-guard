#!/usr/bin/env bash
# Slow-connection attacks against the release gateway, measured with slowhttptest
# (Apache-2.0, Debian bookworm 1.8.2-1+b1, in a podman image built from Containerfile).
#
# For each run: a fresh gateway (gateway.toml: default [limits], detect mode) in front of
# upstream.py, slowhttptest from one loopback address or spread over many (srcbind.so),
# and meanwhile, once a second: the gateway's RSS, open client connections and fds, and a
# request from another address (127.0.0.254) that must get a 200 within 1 s. Prints a
# summary table (summarize.py); raw files stay in $OUT.
#
#   tools/eval/slowhttp/run.sh                 # every run
#   RUNS="X:1 X:250" tools/eval/slowhttp/run.sh
#   GATEWAY_BIN=/path/to/old/pattern-guard-gateway tools/eval/slowhttp/run.sh   # a "before"
#
# Mode S is not slowhttptest's (tested by us only): stall_client.py asks S_CONNS (1200)
# times for an answer the upstream sends 240 KiB of and then stalls in, with
# [response_inspection] on (gateway-inspect.toml), so each holds 240 KiB of
# limits.max_buffered_response_bytes (256 MiB) while the gateway waits for the rest.
#
# Settings (environment): RUNS ("<mode>:<addresses>[:<fd limit>] ..."; modes H slow
# headers, B slow body, R range, X slow read, S stalled answer; the fd limit overrides
# NOFILE), CONNS (1000), DURATION (90 s, slowhttptest -l), AFTER
# (15 s sampled after the tool exits), OUT (results directory), CONFIG (gateway config),
# NOFILE (65536: the gateway's fd limit, as deploy/systemd sets it), GATEWAY_BIN (default:
# this tree's release build).
# Localhost only: the gateway, its admin port and the upstream listen on 127.0.0.3
# (38080, 38081, 38090); slowhttptest connects from 127.1.0.x, the probe from 127.0.0.254.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
IMAGE=localhost/pg-slowhttptest:1.8.2
RUNS=${RUNS:-"H:1 H:250 B:1 B:250 R:1 R:250 X:1 X:250 X:250:1024 S:250"}
CONNS=${CONNS:-1000}
DURATION=${DURATION:-90}
AFTER=${AFTER:-15}
NOFILE=${NOFILE:-65536}
CONFIG=${CONFIG:-$HERE/gateway.toml}
INSPECT_CONFIG=${INSPECT_CONFIG:-$HERE/gateway-inspect.toml}
S_CONNS=${S_CONNS:-1200}
OUT=${OUT:-${TMPDIR:-/tmp}/pg-slowhttp-$(date +%Y%m%d-%H%M%S)}
HOST=127.0.0.3
GW=$HOST:38080
ADMIN=$HOST:38081
UP_PORT=38090
PROBE_FROM=127.0.0.254
mkdir -p "$OUT"

UP_PID= GW_PID= SAMPLER_PID= PROBE_PID= CONTAINER=
cleanup() {
    for p in $PROBE_PID $SAMPLER_PID $GW_PID $UP_PID; do
        kill "$p" 2>/dev/null || true
    done
    if [ -n "$CONTAINER" ]; then podman rm -f "$CONTAINER" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

if ! podman image exists "$IMAGE"; then
    podman build -t "$IMAGE" -f "$HERE/Containerfile" "$HERE"
fi
podman image inspect "$IMAGE" --format 'image {{.Id}}' | tee "$OUT/image.txt"
if [ -z "${GATEWAY_BIN:-}" ]; then
    (cd "$ROOT" && CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-5} cargo build --release -q -p pattern-guard-gateway)
    BIN=$ROOT/target/release/pattern-guard-gateway
    echo "commit $(git -C "$ROOT" rev-parse HEAD)$(git -C "$ROOT" diff --quiet HEAD || echo ' + changes')" >"$OUT/gateway.txt"
else
    BIN=$GATEWAY_BIN
    echo "binary $BIN" >"$OUT/gateway.txt"
fi
sha256sum "$BIN" | cut -c1-16 | sed 's/^/sha256 /' >>"$OUT/gateway.txt"

port_free() { # port on HOST (another program's socket can hold one for a while)
    for _ in $(seq 1 120); do
        if python3 -I -c "import socket,sys; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2])))" "$HOST" "$1" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    echo "run.sh: port $HOST:$1 stayed busy" >&2
    return 1
}

port_free "$UP_PORT"
python3 -I "$HERE/upstream.py" "$UP_PORT" "$HOST" >"$OUT/upstream.log" 2>&1 &
UP_PID=$!

wait_for() { # url, from-address
    for _ in $(seq 1 100); do
        if curl -s -o /dev/null --interface "$2" --max-time 1 "$1"; then return 0; fi
        sleep 0.1
    done
    echo "run.sh: $1 did not answer" >&2
    return 1
}

sampler() { # pid, file: one line a second until killed
    # swap too: under memory pressure from other programs, part of the RSS goes there
    echo "t,rss_kb,hwm_kb,swap_kb,client_conns,upstream_conns,fds" >"$2"
    local t=0
    while kill -0 "$1" 2>/dev/null; do
        local rss hwm swap cc uc fds
        rss=$(awk '/^VmRSS/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0)
        hwm=$(awk '/^VmHWM/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0)
        swap=$(awk '/^VmSwap/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0)
        cc=$(ss -Htn state established "( src $GW )" 2>/dev/null | wc -l)
        uc=$(ss -Htn state established "( dst $HOST:$UP_PORT )" 2>/dev/null | wc -l)
        fds=$(find "/proc/$1/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
        echo "$t,${rss:-0},${hwm:-0},${swap:-0},$cc,$uc,$fds" >>"$2"
        t=$((t + 1))
        sleep 1
    done
}

prober() { # file: one request a second from PROBE_FROM, code and seconds
    while true; do
        # on a timeout or a refusal curl still prints its line, with code 000
        curl -s -o /dev/null --interface "$PROBE_FROM" --max-time 1 \
            -w '%{http_code} %{time_total}\n' "http://$GW/" >>"$1" 2>/dev/null || true
        sleep 1
    done
}

for run in $RUNS; do
    IFS=: read -r mode addrs fds <<<"$run"
    fds=${fds:-$NOFILE}
    name="$mode-$addrs"
    if [ "$fds" != "$NOFILE" ]; then name="$name-nofile$fds"; fi
    config=$CONFIG
    case $mode in
        H) args=(-H -i 10 -x 24 -u "http://$GW/") ;;
        B) args=(-B -i 10 -x 24 -s 8192 -u "http://$GW/") ;;
        R) args=(-R -a 10 -b 3000 -t GET -u "http://$GW/") ;;
        X) args=(-X -w 512 -y 1024 -n 5 -z 32 -k 3 -u "http://$GW/big") ;;
        S) config=$INSPECT_CONFIG ;;
        *) echo "run.sh: unknown mode $mode" >&2; exit 2 ;;
    esac
    if [ "$mode" = S ]; then
        echo "== $name: $S_CONNS answers the upstream stalls in, [response_inspection] on, from $addrs address(es), ${DURATION}s (stall_client.py, tested by us only)"
    else
        echo "== $name: slowhttptest -$mode, $CONNS connections from $addrs address(es), ${DURATION}s, gateway fd limit $fds"
    fi
    port_free 38080
    port_free 38081
    (ulimit -n "$fds" && exec "$BIN" --config "$config") >"$OUT/$name.gateway.log" 2>&1 &
    GW_PID=$!
    wait_for "http://$GW/" "$PROBE_FROM"
    wait_for "http://$ADMIN/metrics" 127.0.0.1
    curl -s "http://$ADMIN/metrics" >"$OUT/$name.metrics.before"
    sampler "$GW_PID" "$OUT/$name.samples.csv" &
    SAMPLER_PID=$!
    : >"$OUT/$name.probe.txt"
    prober "$OUT/$name.probe.txt" &
    PROBE_PID=$!
    if [ "$mode" = S ]; then
        (ulimit -n 65536 && exec python3 -I "$HERE/stall_client.py" "$HOST" 38080 /stall \
            "$S_CONNS" "$addrs" "$DURATION") >"$OUT/$name.tool.txt" 2>&1 || true
    else
        CONTAINER="pg-slowhttp-$name-$$"
        podman run --rm --name "$CONTAINER" --network host --ulimit nofile=65536:65536 \
            -e LD_PRELOAD=/usr/local/lib/srcbind.so -e SRCBIND_N="$addrs" \
            -v "$OUT:/out:Z" "$IMAGE" "${args[@]}" -c "$CONNS" -r 200 -p 3 -l "$DURATION" \
            -g -o "/out/$name" >"$OUT/$name.tool.txt" 2>&1 || true
        CONTAINER=
    fi
    sleep "$AFTER"
    curl -s "http://$ADMIN/metrics" >"$OUT/$name.metrics.after"
    kill "$PROBE_PID" "$SAMPLER_PID" 2>/dev/null || true
    wait "$PROBE_PID" "$SAMPLER_PID" 2>/dev/null || true
    PROBE_PID= SAMPLER_PID=
    kill "$GW_PID" 2>/dev/null || true
    wait "$GW_PID" 2>/dev/null || true
    GW_PID=
done

echo
echo "results: $OUT ($(tr '\n' ' ' <"$OUT/gateway.txt"))"
python3 -I "$HERE/summarize.py" "$OUT"
