#!/usr/bin/env python3
"""Summary table of the slow-connection runs in OUT (written by run.sh).

Per run (<name> = <mode>-<addresses>): <name>.tool.txt (slowhttptest's output, or
stall_client.py's in mode S), <name>.csv (slowhttptest's per-second statistics),
<name>.samples.csv (gateway RSS and swap, connections, fds, once a second), <name>.probe.txt (one request a second from another address),
<name>.metrics.before / .after (the admin /metrics). Usage: summarize.py OUT
"""
import csv
import os
import re
import sys

# counters whose change is shown: the connection-level refusals (every reason label),
# and answers passed on uninspected (every reader)
COUNTERS = re.compile(
    r"^pattern_guard_(connections_rejected_total|requests_rejected_total\{reason=\"(\w+)\"\}"
    r"|upstream_errors_total|body_too_large_total"
    r"|unread_responses_total\{reader=\"(\w+)\"\})$"
)


def short(key):
    m = COUNTERS.match(key)
    if m.group(3):
        return f"unread_{m.group(3)}"
    return m.group(2) or m.group(1).removesuffix("_total")


def metrics(path):
    out = {}
    try:
        with open(path) as f:
            for line in f:
                if line.startswith("#") or " " not in line:
                    continue
                k, v = line.rsplit(" ", 1)
                try:
                    out[k] = float(v)
                except ValueError:
                    pass
    except OSError:
        pass
    return out


def tool(path):
    """(service available at the end, seconds reported unavailable, exit status)."""
    try:
        text = open(path, errors="replace").read()
    except OSError:
        return "?", "?", "no output"
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    avail = re.findall(r"service available:\s*(\w+)", text)
    status = re.findall(r"Exit status:\s*(.+)", text) or re.findall(r"^end: (.+)$", text, re.M)
    return (
        avail[-1] if avail else "?",
        sum(1 for a in avail if a.upper() != "YES"),
        status[-1].strip() if status else "?",
    )


def tool_csv(path):
    """(peak connected, seconds the tool saw the service unavailable)."""
    try:
        rows = list(csv.reader(open(path)))
    except OSError:
        return "?", "?"
    head = [h.strip().lower() for h in rows[0]] if rows else []
    try:
        ic, ia = head.index("connected"), head.index("service available")
    except ValueError:
        return "?", "?"
    peak, down = 0, 0
    for r in rows[1:]:
        try:
            peak = max(peak, int(float(r[ic])))
            down += int(float(r[ia])) == 0
        except (ValueError, IndexError):
            pass
    return peak, down


def samples(path):
    rss, conns, fds = [], [], []
    try:
        for r in csv.DictReader(open(path)):
            rss.append(int(r["rss_kb"]) + int(r.get("swap_kb") or 0))
            conns.append(int(r["client_conns"]))
            fds.append(int(r["fds"]))
    except (OSError, KeyError, ValueError):
        pass
    return rss, conns, fds


def probe(path):
    ok, total, slowest = 0, 0, 0.0
    try:
        for line in open(path):
            parts = line.split()
            if len(parts) < 2:
                continue
            total += 1
            code, t = parts[0], float(parts[1])
            slowest = max(slowest, t)
            ok += code == "200" and t <= 1.0
    except (OSError, ValueError):
        pass
    return ok, total, slowest


def mib(kb):
    return f"{kb / 1024:.0f}"


def main():
    out = sys.argv[1]
    names = sorted(
        {f[: -len(".tool.txt")] for f in os.listdir(out) if f.endswith(".tool.txt")},
        key=lambda n: (os.path.getmtime(os.path.join(out, n + ".tool.txt"))),
    )
    print(
        "| run | tool: available at end / s unavailable / exit | tool peak connected |"
        " probe 200 in 1 s | probe slowest s | RSS + swap MiB before / peak / after |"
        " client conns peak / held ≥ half the peak / after | fds peak | counters (delta) |"
    )
    print("|---|---|---|---|---|---|---|---|---|")
    for n in names:
        p = lambda ext: os.path.join(out, n + ext)
        avail, down_lines, status = tool(p(".tool.txt"))
        peak_conn, down_csv = tool_csv(p(".csv"))
        rss, conns, fds = samples(p(".samples.csv"))
        ok, total, slowest = probe(p(".probe.txt"))
        before, after = metrics(p(".metrics.before")), metrics(p(".metrics.after"))
        deltas = []
        for key in sorted(k for k in after if COUNTERS.match(k)):
            d = after[key] - before.get(key, 0)
            if d:
                deltas.append(f"{short(key)} {d:.0f}")
        rss_s = (
            f"{mib(rss[0])} / {mib(max(rss))} / {mib(rss[-1])}" if rss else "?"
        )
        # how long the attack held the connections: seconds with at least half the peak
        held = sum(1 for c in conns if conns and c * 2 >= max(conns) > 0)
        conn_s = f"{max(conns)} / {held} s / {conns[-1]}" if conns else "?"
        print(
            f"| {n} | {avail} / {down_csv if down_csv != '?' else down_lines} / {status} |"
            f" {peak_conn} | {ok}/{total} | {slowest:.2f} | {rss_s} | {conn_s} |"
            f" {max(fds) if fds else '?'} | {', '.join(deltas) or '-'} |"
        )


if __name__ == "__main__":
    main()
